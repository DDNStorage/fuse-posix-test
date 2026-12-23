// SPDX-License-Identifier: GPL-2.0
/*
 * Other I/O paths (preadv2, native and POSIX AIO, splice, sendfile,
 * copy_file_range, fallocate, reflink), statx and exec, on one node and
 * across two nodes.
 */
#include "fp.h"
#include <aio.h>
#include <sys/ioctl.h>

#ifndef FICLONE
struct file_clone_range {
	int64_t src_fd;
	uint64_t src_offset, src_length, dest_offset;
};
#define FICLONE _IOW(0x94, 9, int)
#define FICLONERANGE _IOW(0x94, 13, struct file_clone_range)
#endif

void *amalloc(size_t n)
{
	void *p;

	if (posix_memalign(&p, 65536, n ? n : 1))
		abort();
	return memset(p, 0, n);
}

int map_check(const char *what, const unsigned char *map, const unsigned char *model, size_t len)
{
	unsigned char *b = malloc(len ? len : 1);
	int s = safe_copy(b, map, len);
	long d;

	if (s) {
		setmsg("%s: %s reading the mapping inside the file", what, strsignal(s));
		free(b);
		return -1;
	}
	d = memdiff(b, model, len);
	if (d >= 0)
		setmsg("%s: the mapping shows 0x%02x at offset %ld, want 0x%02x", what, b[d], d, model[d]);
	free(b);
	return d >= 0 ? -1 : 0;
}

static bool unsup(int e)
{
	return e == ENOSYS || e == EOPNOTSUPP || e == EINVAL || e == EXDEV || e == ENOTTY;
}

static const char *kerr(ssize_t k)
{
	return k < 0 ? en(errno) : "short";
}

/* ------------------------------------------------------------ I/O paths */

static int iopath(int m, bool direct)
{
	size_t al = g_ps > 4096 ? g_ps : 4096;
	size_t n = 4 * al + (direct ? 0 : 123), cap = n + 8 * al;
	unsigned char *model = amalloc(cap), *b = amalloc(cap), *rb = amalloc(cap), *map;
	off_t woff = direct ? (off_t)al : 1000, doff = direct ? 3 * (off_t)al : 3 * (off_t)al + 50;
	size_t wlen = direct ? 2 * al : 2 * al + 333, dlen = direct ? al : 70;
	off_t xoff = direct ? (off_t)(n + al) : (off_t)n + 5000;
	size_t xlen = direct ? al : 777;
	const char *nm = iom_name[m];
	char what[128];
	struct stat s0, s1;
	ssize_t k;
	long d;
	int pf, mf;

	pattern(model, n, 1);
	TRY(mkfile("f", model, n));
	pf = TRY(open("f", O_RDWR));
	mf = open("f", O_RDWR | (direct ? O_DIRECT : 0));
	if (mf < 0) {
		if (direct && errno == EINVAL)
			SKIP("O_DIRECT not supported");
		FAIL("open: %s", en(errno));
	}

	k = io_rw(m, mf, rb, n + al, 0, false);
	if (k < 0 && unsup(errno))
		SKIP("%s read: %s", nm, en(errno));
	CHECK(k == (ssize_t)n, "%s read of a %zu byte file returned %zd (%s)", nm, n, k, kerr(k));
	d = memdiff(rb, model, n);
	CHECK(d < 0, "%s read: byte %ld is 0x%02x, want 0x%02x", nm, d, rb[d], model[d]);
	k = io_rw(m, mf, rb, al, n, false);
	CHECK(k == 0, "%s read at EOF returned %zd, want 0", nm, k);
	if (!direct) {
		k = io_rw(m, mf, rb, 1000, n - 100, false);
		CHECK(k == 100, "%s read across EOF returned %zd, want the 100 bytes before EOF", nm, k);
	}

	/* a write through the path over cached and mapped pages */
	CHECK(pread_full(pf, rb, n, 0) == (ssize_t)n, "read");
	map = mmap(NULL, n, PROT_READ, MAP_SHARED, pf, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (map_check("before the write", map, model, n))
		return R_FAIL;
	TRY(fstat(pf, &s0));
	tsleep();
	fill_rnd(b, wlen);
	k = io_rw(m, mf, b, wlen, woff, true);
	if (k < 0 && unsup(errno))
		SKIP("%s write: %s", nm, en(errno));
	CHECK(k == (ssize_t)wlen, "%s write returned %zd (%s)", nm, k, kerr(k));
	memcpy(model + woff, b, wlen);
	CHECK(pread_full(pf, rb, n, 0) == (ssize_t)n, "read");
	d = memdiff(rb, model, n);
	CHECK(d < 0, "read() after a %s write [%lld,+%zu) returns stale 0x%02x at offset %ld",
	      nm, (long long)woff, wlen, rb[d], d);
	snprintf(what, sizeof(what), "after a %s write", nm);
	if (map_check(what, map, model, n))
		return R_FAIL;
	TRY(fstat(pf, &s1));
	TS_NEWER(s0, s1, st_mtim, what);
	TS_NEWER(s0, s1, st_ctim, what);

	/* data written with write(), still dirty, is what the path reads */
	fill_rnd(b, dlen);
	CHECK(pwrite(pf, b, dlen, doff) == (ssize_t)dlen, "pwrite: %s", en(errno));
	memcpy(model + doff, b, dlen);
	k = io_rw(m, mf, rb, n, 0, false);
	CHECK(k == (ssize_t)n, "%s read returned %zd (%s)", nm, k, kerr(k));
	d = memdiff(rb, model, n);
	CHECK(d < 0, "%s read misses data just written with write() (dirty page cache): byte %ld is 0x%02x, want 0x%02x",
	      nm, d, rb[d], model[d]);

	/* a write through the path beyond EOF */
	fill_rnd(b, xlen);
	k = io_rw(m, mf, b, xlen, xoff, true);
	CHECK(k == (ssize_t)xlen, "%s write beyond EOF returned %zd (%s)", nm, k, kerr(k));
	memset(model + n, 0, xoff - n);
	memcpy(model + xoff, b, xlen);
	TRY(fstat(pf, &s1));
	CHECK(s1.st_size == xoff + (off_t)xlen, "size %lld after a %s write ending at %lld",
	      (long long)s1.st_size, nm, (long long)(xoff + xlen));
	k = pread_full(pf, rb, cap, 0);
	CHECK(k == xoff + (ssize_t)xlen, "read returned %zd", k);
	d = memdiff(rb, model, k);
	CHECK(d < 0, "after a %s write beyond EOF: byte %ld is 0x%02x, want 0x%02x (the gap must read zero)",
	      nm, d, rb[d], model[d]);
	munmap(map, n);
	return R_PASS;
}

static int t_io_preadv2(void) { return iopath(IOM_VEC2, false); }
static int t_io_aio(void) { return iopath(IOM_AIO, false); }
static int t_io_aio_direct(void) { return iopath(IOM_AIO, true); }
static int t_io_splice(void) { return iopath(IOM_SPLICE, false); }
static int t_io_sendfile(void) { return iopath(IOM_SENDFILE, false); }

static int aio_wait(struct aiocb *cb)
{
	const struct aiocb *l[1] = { cb };
	struct timespec ts = { g_timeout, 0 };
	int e;

	while ((e = aio_error(cb)) == EINPROGRESS)
		if (aio_suspend(l, 1, &ts) && errno != EINTR)
			return errno;
	return e;
}

static void aio_set(struct aiocb *cb, int fd, void *b, size_t n, off_t off, int op)
{
	memset(cb, 0, sizeof(*cb));
	cb->aio_fildes = fd;
	cb->aio_buf = b;
	cb->aio_nbytes = n;
	cb->aio_offset = off;
	cb->aio_lio_opcode = op;
	cb->aio_sigevent.sigev_notify = SIGEV_NONE;
}

static int t_io_posix_aio(void)
{
	unsigned char a[5000], b[3000], c[50], d[70], model[16384], rb[16384];
	struct aiocb w1, w2, r1, l1, l2, f, ap, bad, *lst[2] = { &l1, &l2 };
	size_t size = 8192 + sizeof(b);
	struct stat st;
	ssize_t k;
	int fd, af, ro, e;

	memset(model, 0, sizeof(model));
	fill_rnd(a, sizeof(a));
	fill_rnd(b, sizeof(b));
	memcpy(model, a, sizeof(a));
	memcpy(model + 8192, b, sizeof(b));
	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	aio_set(&w1, fd, a, sizeof(a), 0, LIO_WRITE);
	aio_set(&w2, fd, b, sizeof(b), 8192, LIO_WRITE);
	TRY(aio_write(&w1));
	TRY(aio_write(&w2));
	e = aio_wait(&w1);
	CHECK(e == 0, "aio_error of the first aio_write: %s", en(e));
	k = aio_return(&w1);
	CHECK(k == (ssize_t)sizeof(a), "aio_return of the first aio_write: %zd, want %zu", k, sizeof(a));
	e = aio_wait(&w2);
	CHECK(e == 0, "aio_error of the second aio_write: %s", en(e));
	k = aio_return(&w2);
	CHECK(k == (ssize_t)sizeof(b), "aio_return of the second aio_write: %zd", k);
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)size, "size %lld after two aio_writes, want %zu", (long long)st.st_size, size);

	aio_set(&r1, fd, rb, sizeof(rb), 0, LIO_READ);
	TRY(aio_read(&r1));
	e = aio_wait(&r1);
	CHECK(e == 0, "aio_read: %s", en(e));
	k = aio_return(&r1);
	CHECK(k == (ssize_t)size, "aio_read of the whole file returned %zd, want %zu", k, size);
	CHECK(memdiff(rb, model, size) < 0, "aio_read data differs from what aio_write wrote (or the gap is not zero)");
	aio_set(&r1, fd, rb, 100, size, LIO_READ);
	TRY(aio_read(&r1));
	e = aio_wait(&r1);
	CHECK(e == 0 && aio_return(&r1) == 0, "aio_read at EOF must complete with 0 bytes");

	fill_rnd(c, sizeof(c));
	fill_rnd(d, sizeof(d));
	aio_set(&l1, fd, c, sizeof(c), 100, LIO_WRITE);
	aio_set(&l2, fd, d, sizeof(d), 9000, LIO_WRITE);
	TRY(lio_listio(LIO_WAIT, lst, 2, NULL));
	CHECK(aio_error(&l1) == 0 && aio_return(&l1) == (ssize_t)sizeof(c), "lio_listio first write");
	CHECK(aio_error(&l2) == 0 && aio_return(&l2) == (ssize_t)sizeof(d), "lio_listio second write");
	memcpy(model + 100, c, sizeof(c));
	memcpy(model + 9000, d, sizeof(d));
	CHECK(pread_full(fd, rb, sizeof(rb), 0) == (ssize_t)size && memdiff(rb, model, size) < 0,
	      "read() after lio_listio(LIO_WAIT) does not show both writes");

	aio_set(&f, fd, NULL, 0, 0, 0);
	if (aio_fsync(O_SYNC, &f)) {	/* [FSC] is an option */
		CHECK(errno == EINVAL, "aio_fsync: %s", en(errno));
		SOFT("aio_fsync(O_SYNC): EINVAL (no File Synchronization support for this file)");
	} else {
		e = aio_wait(&f);
		CHECK(e == 0 && aio_return(&f) == 0, "aio_fsync: %s", en(e));
	}
	k = aio_cancel(fd, &w1);
	CHECK(k == AIO_ALLDONE, "aio_cancel of a completed request returned %zd, want AIO_ALLDONE", k);

	af = TRY(open("f", O_WRONLY | O_APPEND));
	aio_set(&ap, af, "TAIL", 4, 0, LIO_WRITE);
	TRY(aio_write(&ap));
	e = aio_wait(&ap);
	CHECK(e == 0 && aio_return(&ap) == 4, "aio_write with O_APPEND: %s", en(e));
	memcpy(model + size, "TAIL", 4);
	size += 4;
	CHECK(pread_full(fd, rb, sizeof(rb), 0) == (ssize_t)size && memdiff(rb, model, size) < 0,
	      "aio_write on an O_APPEND fd must append, not write at aio_offset 0");

	ro = TRY(open("f", O_RDONLY));
	aio_set(&bad, ro, "x", 1, 0, LIO_WRITE);
	if (aio_write(&bad) == 0) {
		e = aio_wait(&bad);
		CHECK(e == EBADF, "aio_write on a read-only fd completed with %s, want EBADF", en(e));
	} else {
		CHECK(errno == EBADF, "aio_write on a read-only fd: %s, want EBADF", en(errno));
	}
	DONE();
}

/* ------------------------------------------------------------ copy_file_range */

static ssize_t cfr_full(int fi, off_t *oi, int fo, off_t *oo, size_t len, bool remote)
{
	size_t done = 0;

	while (done < len) {
		ssize_t k = remote ? r_copy_file_range(fi, oi, fo, oo, len - done, 0)
				   : copy_file_range(fi, oi, fo, oo, len - done, 0);

		if (k < 0)
			return -1;
		if (k == 0)
			break;
		done += k;
	}
	return done;
}

static int t_io_copy_file_range(void)
{
	size_t ps = g_ps, n = 3 * ps + 500, dn = 2 * ps, len = 2 * ps + 50, cap = 6 * ps;
	unsigned char *S = amalloc(cap), *Z = amalloc(cap), *rb = amalloc(cap), *b = amalloc(cap), *map;
	off_t oi = 100, oo = ps + 7, dend = ps + 7 + len;
	struct stat s0, s1;
	ssize_t k;
	long d;
	int sf, df, ro, af;

	pattern(S, n, 21);
	pattern(Z, dn, 22);
	TRY(mkfile("src", S, n));
	TRY(mkfile("dst", Z, dn));
	sf = TRY(open("src", O_RDWR));
	df = TRY(open("dst", O_RDWR));
	fill_rnd(b, 200);
	CHECK(pwrite(sf, b, 200, ps + 10) == 200, "pwrite: %s", en(errno));
	memcpy(S + ps + 10, b, 200);
	CHECK(pread_full(df, rb, dn, 0) == (ssize_t)dn, "read");
	map = mmap(NULL, dn, PROT_READ, MAP_SHARED, df, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (map_check("destination before the copy", map, Z, dn))
		return R_FAIL;
	TRY(fstat(df, &s0));
	tsleep();
	k = cfr_full(sf, &oi, df, &oo, len, false);
	if (k < 0 && unsup(errno))
		SKIP("copy_file_range: %s", en(errno));
	CHECK(k == (ssize_t)len, "copy_file_range copied %zd of %zu bytes (%s)", k, len, kerr(k));
	CHECK(oi == 100 + (off_t)len && oo == dend, "offsets after the copy: in %lld out %lld, want %lld and %lld",
	      (long long)oi, (long long)oo, (long long)(100 + len), (long long)dend);
	CHECK(lseek(sf, 0, SEEK_CUR) == 0 && lseek(df, 0, SEEK_CUR) == 0,
	      "copy_file_range with offset pointers moved the file offsets");
	memcpy(Z + ps + 7, S + 100, len);
	TRY(fstat(df, &s1));
	CHECK(s1.st_size == dend, "destination size %lld after the copy, want %lld", (long long)s1.st_size,
	      (long long)dend);
	CHECK(pread_full(df, rb, cap, 0) == dend, "read");
	d = memdiff(rb, Z, dend);
	if (d >= 0) {
		long so = d - (long)(ps + 7) + 100;

		FAIL("destination byte %ld is 0x%02x, want 0x%02x%s", d, rb[d], Z[d],
		     so >= (long)ps + 10 && so < (long)ps + 210 ?
		     " (data still dirty in the source page cache was not copied)" : "");
	}
	if (map_check("destination after the copy", map, Z, dn))
		return R_FAIL;
	TS_NEWER(s0, s1, st_mtim, "destination after copy_file_range");

	TRY(lseek(sf, 50, SEEK_SET));
	TRY(lseek(df, 0, SEEK_SET));
	k = cfr_full(sf, NULL, df, NULL, 30, false);
	CHECK(k == 30, "copy without offset pointers returned %zd (%s)", k, kerr(k));
	CHECK(lseek(sf, 0, SEEK_CUR) == 80 && lseek(df, 0, SEEK_CUR) == 30,
	      "a copy without offset pointers must advance both file offsets");
	memcpy(Z, S + 50, 30);
	oi = n;
	oo = 0;
	k = copy_file_range(sf, &oi, df, &oo, 100, 0);
	CHECK(k == 0, "copy at the source EOF returned %zd, want 0", k);
	oi = n - 10;
	k = cfr_full(sf, &oi, df, &oo, 100, false);
	CHECK(k == 10, "copy across the source EOF returned %zd, want 10", k);
	memcpy(Z, S + n - 10, 10);
	CHECK(pread_full(df, rb, cap, 0) == dend && memdiff(rb, Z, dend) < 0,
	      "destination content after the small copies");

	oi = 0;
	oo = 100;
	EXPECT_ERR(copy_file_range(sf, &oi, sf, &oo, 1000, 0), EINVAL);
	oi = 0;
	oo = 2 * ps;
	k = cfr_full(sf, &oi, sf, &oo, 100, false);
	CHECK(k == 100, "copy between disjoint ranges of one file returned %zd (%s)", k, kerr(k));
	memcpy(S + 2 * ps, S, 100);
	CHECK(pread_full(sf, rb, cap, 0) == (ssize_t)n && memdiff(rb, S, n) < 0,
	      "source content after a copy within the file");

	ro = TRY(open("dst", O_RDONLY));
	af = TRY(open("dst", O_WRONLY | O_APPEND));
	oi = 0;
	oo = 0;
	EXPECT_ERR(copy_file_range(sf, &oi, ro, &oo, 10, 0), EBADF);
	EXPECT_ERR(copy_file_range(sf, &oi, af, &oo, 10, 0), EBADF);
	EXPECT_ERR(copy_file_range(sf, &oi, df, &oo, 10, 1), EINVAL);
	munmap(map, dn);
	return R_PASS;
}

/* ------------------------------------------------------------ fallocate */

int read_cmp(int fd, const unsigned char *model, size_t size, size_t cap, const char *what)
{
	unsigned char *rb = amalloc(cap);
	ssize_t k = pread_full(fd, rb, cap, 0);
	long d;

	if (k != (ssize_t)size) {
		setmsg("%s: read returned %zd bytes, want %zu", what, k, size);
		return -1;
	}
	d = memdiff(rb, model, size);
	if (d >= 0) {
		setmsg("%s: byte %ld is 0x%02x, want 0x%02x", what, d, rb[d], model[d]);
		return -1;
	}
	free(rb);
	return 0;
}

static int t_io_fallocate_modes(void)
{
	size_t ps = g_ps, n = 3 * ps + 100, cap = 10 * ps, size;
	unsigned char *model = amalloc(cap);
	struct stat st;
	int fd, ro;

	pattern(model, n, 31);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	if (fallocate(fd, 0, 100, ps)) {
		if (errno == EOPNOTSUPP)
			SKIP("fallocate not supported");
		FAIL("fallocate inside the file: %s", en(errno));
	}
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)n, "fallocate inside the file changed the size to %lld", (long long)st.st_size);
	if (read_cmp(fd, model, n, cap, "after fallocate inside the file"))
		return R_FAIL;
	TRY(fallocate(fd, 0, n + 50, ps));
	size = n + 50 + ps;
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)size, "size %lld after fallocate to %zu", (long long)st.st_size, size);
	if (read_cmp(fd, model, size, cap, "after fallocate beyond EOF (the new range must read zero)"))
		return R_FAIL;
	if (fallocate(fd, FALLOC_FL_KEEP_SIZE, size, 2 * ps) == 0) {
		TRY(fstat(fd, &st));
		CHECK(st.st_size == (off_t)size, "FALLOC_FL_KEEP_SIZE beyond EOF changed the size to %lld",
		      (long long)st.st_size);
	} else {
		CHECK(errno == EOPNOTSUPP, "FALLOC_FL_KEEP_SIZE: %s", en(errno));
		SOFT("FALLOC_FL_KEEP_SIZE not supported");
	}
	TRY(fallocate(fd, 0, 0, 10));
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)size, "fallocate of a range before EOF shrank the file to %lld",
	      (long long)st.st_size);
	EXPECT_ERR(fallocate(fd, 0, 0, 0), EINVAL);
	EXPECT_ERR(fallocate(fd, 0, -1, 10), EINVAL);
	EXPECT_ERR(fallocate(fd, FALLOC_FL_PUNCH_HOLE, 0, 10), EOPNOTSUPP);
	ro = TRY(open("f", O_RDONLY));
	EXPECT_ERR(fallocate(ro, 0, 0, 10), EBADF);
	DONE();
}

static int t_io_fallocate_punch(void)
{
	size_t ps = g_ps, n = 4 * ps, cap = 8 * ps;
	unsigned char *model = amalloc(cap), *b = amalloc(ps), *map;
	struct stat st;
	int fd;

	pattern(model, n, 32);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	if (read_cmp(fd, model, n, cap, "before"))
		return R_FAIL;
	map = mmap(NULL, n, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (map_check("before", map, model, n))
		return R_FAIL;
	if (fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, ps + 100, 2 * ps - 100)) {
		if (errno == EOPNOTSUPP)
			SKIP("FALLOC_FL_PUNCH_HOLE not supported");
		FAIL("punch hole: %s", en(errno));
	}
	memset(model + ps + 100, 0, 2 * ps - 100);
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)n, "punching a hole changed the size to %lld", (long long)st.st_size);
	if (read_cmp(fd, model, n, cap, "read() after the punch") ||
	    map_check("after the punch", map, model, n))
		return R_FAIL;

	fill_rnd(b, 500);
	CHECK(pwrite(fd, b, 500, ps + 200) == 500, "pwrite: %s", en(errno));
	TRY(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, ps, ps));
	memset(model + ps, 0, ps);
	TRY(fsync(fd));
	if (read_cmp(fd, model, n, cap, "data written just before the punch came back"))
		return R_FAIL;
	close(fd);
	fd = TRY(open("f", O_RDWR));
	if (read_cmp(fd, model, n, cap, "after reopening"))
		return R_FAIL;

	TRY(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, n + ps, ps));
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)n, "punching beyond EOF changed the size to %lld", (long long)st.st_size);
	TRY(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, n - 10, 10));
	memset(model + n - 10, 0, 10);
	if (read_cmp(fd, model, n, cap, "after punching the last 10 bytes") ||
	    map_check("after punching the last 10 bytes", map, model, n))
		return R_FAIL;
	munmap(map, n);
	return R_PASS;
}

static int t_io_fallocate_zero(void)
{
	size_t ps = g_ps, n = 4 * ps, cap = 8 * ps, size;
	unsigned char *model = amalloc(cap), *b = amalloc(ps), *map;
	struct stat st;
	int fd;

	pattern(model, n, 33);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	if (read_cmp(fd, model, n, cap, "before"))
		return R_FAIL;
	map = mmap(NULL, n, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (fallocate(fd, FALLOC_FL_ZERO_RANGE, ps - 10, ps + 20)) {
		if (errno == EOPNOTSUPP)
			SKIP("FALLOC_FL_ZERO_RANGE not supported");
		FAIL("zero range: %s", en(errno));
	}
	memset(model + ps - 10, 0, ps + 20);
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)n, "zero range inside the file changed the size to %lld", (long long)st.st_size);
	if (read_cmp(fd, model, n, cap, "read() after zero range") ||
	    map_check("after zero range", map, model, n))
		return R_FAIL;
	fill_rnd(b, 300);
	CHECK(pwrite(fd, b, 300, 2 * ps + 100) == 300, "pwrite: %s", en(errno));
	TRY(fallocate(fd, FALLOC_FL_ZERO_RANGE, 2 * ps, ps));
	memset(model + 2 * ps, 0, ps);
	TRY(fsync(fd));
	if (read_cmp(fd, model, n, cap, "data written just before the zero range came back"))
		return R_FAIL;
	TRY(fallocate(fd, FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE, n, ps));
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)n, "ZERO_RANGE|KEEP_SIZE beyond EOF changed the size to %lld", (long long)st.st_size);
	TRY(fallocate(fd, FALLOC_FL_ZERO_RANGE, n + 100, ps));
	size = n + 100 + ps;
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)size, "ZERO_RANGE beyond EOF: size %lld, want %zu", (long long)st.st_size, size);
	if (read_cmp(fd, model, size, cap, "after ZERO_RANGE beyond EOF"))
		return R_FAIL;
	munmap(map, n);
	return R_PASS;
}

static int t_io_fallocate_collapse_insert(void)
{
	size_t u = 65536, n = 4 * u, cap = 6 * u;
	unsigned char *model = amalloc(cap), *map;
	struct stat st;
	int fd, s;

	pattern(model, n, 34);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	if (read_cmp(fd, model, n, cap, "before"))
		return R_FAIL;
	map = mmap(NULL, n, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (fallocate(fd, FALLOC_FL_COLLAPSE_RANGE, u, u)) {
		if (errno == EOPNOTSUPP || errno == EINVAL)
			SKIP("FALLOC_FL_COLLAPSE_RANGE: %s", en(errno));
		FAIL("collapse range: %s", en(errno));
	}
	memmove(model + u, model + 2 * u, 2 * u);
	memset(model + 3 * u, 0, u);
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)(3 * u), "size %lld after collapsing 64 KiB of 256 KiB", (long long)st.st_size);
	if (read_cmp(fd, model, 3 * u, cap, "read() after collapse") ||
	    map_check("after collapse", map, model, 3 * u))
		return R_FAIL;
	s = probe_access((char *)map + 3 * u, 0);
	CHECK(s == SIGBUS, "the mapping beyond the collapsed EOF gives %s, want SIGBUS", s ? strsignal(s) : "no signal");
	if (fallocate(fd, FALLOC_FL_INSERT_RANGE, u, u)) {
		CHECK(errno == EOPNOTSUPP || errno == EINVAL, "insert range: %s", en(errno));
		SOFT("FALLOC_FL_INSERT_RANGE: %s", en(errno));
		DONE();
	}
	memmove(model + 2 * u, model + u, 2 * u);
	memset(model + u, 0, u);
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)n, "size %lld after inserting 64 KiB", (long long)st.st_size);
	if (read_cmp(fd, model, n, cap, "read() after insert") || map_check("after insert", map, model, n))
		return R_FAIL;
	EXPECT_ERR(fallocate(fd, FALLOC_FL_COLLAPSE_RANGE, 3 * u, u), EINVAL);
	EXPECT_ERR(fallocate(fd, FALLOC_FL_COLLAPSE_RANGE, 1, u), EINVAL);
	munmap(map, n);
	DONE();
}

static int t_io_reflink(void)
{
	size_t u = 65536, n = 4 * u, cap = 5 * u;
	unsigned char *S = amalloc(cap), *D = amalloc(cap), *b = amalloc(4096);
	struct file_clone_range fcr;
	struct stat st;
	int sf, df;

	pattern(S, n, 35);
	pattern(D, 2 * u, 36);
	TRY(mkfile("src", S, n));
	TRY(mkfile("dst", D, 2 * u));
	sf = TRY(open("src", O_RDWR));
	df = TRY(open("dst", O_RDWR));
	fill_rnd(b, 300);
	CHECK(pwrite(sf, b, 300, 1000) == 300, "pwrite: %s", en(errno));
	memcpy(S + 1000, b, 300);
	if (read_cmp(df, D, 2 * u, cap, "destination before"))
		return R_FAIL;
	if (ioctl(df, FICLONE, sf)) {
		if (unsup(errno) || errno == EPERM)
			SKIP("FICLONE: %s", en(errno));
		FAIL("FICLONE: %s", en(errno));
	}
	memcpy(D, S, n);
	TRY(fstat(df, &st));
	CHECK(st.st_size == (off_t)n, "clone size %lld, want %zu", (long long)st.st_size, n);
	if (read_cmp(df, D, n, cap, "clone (including the source's unflushed data)"))
		return R_FAIL;
	memset(b, 'D', 100);
	CHECK(pwrite(df, b, 100, 5000) == 100, "pwrite: %s", en(errno));
	memcpy(D + 5000, b, 100);
	memset(b, 'E', 100);
	CHECK(pwrite(sf, b, 100, u + 7) == 100, "pwrite: %s", en(errno));
	memcpy(S + u + 7, b, 100);
	if (read_cmp(sf, S, n, cap, "source after writing the clone") ||
	    read_cmp(df, D, n, cap, "clone after writing the source"))
		return R_FAIL;
	fcr = (struct file_clone_range){ .src_fd = sf, .src_offset = u, .src_length = u, .dest_offset = 2 * u };
	if (ioctl(df, FICLONERANGE, &fcr)) {
		SOFT("FICLONERANGE: %s", en(errno));
		DONE();
	}
	memcpy(D + 2 * u, S + u, u);
	if (read_cmp(df, D, n, cap, "after FICLONERANGE"))
		return R_FAIL;
	fcr.src_offset = 1;
	EXPECT_ERR(ioctl(df, FICLONERANGE, &fcr), EINVAL);
	DONE();
}

/* ------------------------------------------------------------ statx */

static int ts_sx(struct statx_timestamp a, struct timespec b)
{
	return a.tv_sec != b.tv_sec || a.tv_nsec != (uint32_t)b.tv_nsec;
}

static int sx_vs_stat(const struct statx *sx, const struct stat *st, const char *what)
{
#define SXC(bit, a, b, name) do {						\
	if ((sx->stx_mask & (bit)) && (uint64_t)(a) != (uint64_t)(b)) {		\
		setmsg("%s: statx " name " %llu, stat %llu", what,		\
		       (unsigned long long)(a), (unsigned long long)(b));	\
		return -1;							\
	}									\
} while (0)
	SXC(STATX_TYPE | STATX_MODE, sx->stx_mode, st->st_mode, "mode");
	SXC(STATX_NLINK, sx->stx_nlink, st->st_nlink, "nlink");
	SXC(STATX_UID, sx->stx_uid, st->st_uid, "uid");
	SXC(STATX_GID, sx->stx_gid, st->st_gid, "gid");
	SXC(STATX_INO, sx->stx_ino, st->st_ino, "ino");
	SXC(STATX_SIZE, sx->stx_size, st->st_size, "size");
	SXC(STATX_BLOCKS, sx->stx_blocks, st->st_blocks, "blocks");
	SXC(~0u, sx->stx_blksize, st->st_blksize, "blksize");
	SXC(~0u, makedev(sx->stx_dev_major, sx->stx_dev_minor), st->st_dev, "dev");
#undef SXC
	if ((sx->stx_mask & STATX_MTIME) && ts_sx(sx->stx_mtime, st->st_mtim)) {
		setmsg("%s: statx mtime %lld.%09u, stat " TSF, what, (long long)sx->stx_mtime.tv_sec,
		       sx->stx_mtime.tv_nsec, TSA(st->st_mtim));
		return -1;
	}
	if ((sx->stx_mask & STATX_CTIME) && ts_sx(sx->stx_ctime, st->st_ctim)) {
		setmsg("%s: statx ctime differs from stat", what);
		return -1;
	}
	if ((sx->stx_mask & STATX_ATIME) && ts_sx(sx->stx_atime, st->st_atim)) {
		setmsg("%s: statx atime differs from stat", what);
		return -1;
	}
	if (sx->stx_attributes & ~sx->stx_attributes_mask) {
		setmsg("%s: stx_attributes 0x%llx has bits outside stx_attributes_mask 0x%llx", what,
		       (unsigned long long)sx->stx_attributes, (unsigned long long)sx->stx_attributes_mask);
		return -1;
	}
	return 0;
}

static int t_stat_statx(void)
{
	const unsigned basic = STATX_BASIC_STATS;
	struct statx sx, sx2, b0;
	struct stat st;
	int fd;

	TRY(mkfile_c("f", 'x', 5000));
	TRY(symlink("f", "l"));
	TRY(mkdir("d", 0755));
	if (statx(AT_FDCWD, "f", 0, basic | STATX_BTIME, &sx)) {
		if (errno == ENOSYS)
			SKIP("statx not available");
		FAIL("statx: %s", en(errno));
	}
	TRY(stat("f", &st));
	if ((sx.stx_mask & basic) != basic)
		SOFT("stx_mask 0x%x lacks basic stats 0x%x", sx.stx_mask, basic & ~sx.stx_mask);
	if (sx_vs_stat(&sx, &st, "path"))
		return R_FAIL;
	b0 = sx;
	fd = TRY(open("f", O_RDWR));
	TRY(statx(fd, "", AT_EMPTY_PATH, basic, &sx2));
	TRY(fstat(fd, &st));
	if (sx_vs_stat(&sx2, &st, "fd with AT_EMPTY_PATH"))
		return R_FAIL;
	TRY(statx(AT_FDCWD, "l", AT_SYMLINK_NOFOLLOW, basic, &sx2));
	CHECK(S_ISLNK(sx2.stx_mode) && sx2.stx_size == 1, "AT_SYMLINK_NOFOLLOW: mode 0%o size %llu, want the link",
	      sx2.stx_mode, (unsigned long long)sx2.stx_size);
	TRY(statx(AT_FDCWD, "l", 0, basic, &sx2));
	CHECK(S_ISREG(sx2.stx_mode) && sx2.stx_size == 5000, "statx follows the symlink: mode 0%o size %llu",
	      sx2.stx_mode, (unsigned long long)sx2.stx_size);
	TRY(statx(AT_FDCWD, "d", 0, basic, &sx2));
	CHECK(S_ISDIR(sx2.stx_mode), "statx of a directory: mode 0%o", sx2.stx_mode);
	TRY(statx(AT_FDCWD, "f", AT_STATX_FORCE_SYNC, basic, &sx2));
	CHECK(sx2.stx_size == 5000, "AT_STATX_FORCE_SYNC size %llu", (unsigned long long)sx2.stx_size);
	TRY(statx(AT_FDCWD, "f", AT_STATX_DONT_SYNC, basic, &sx2));
	EXPECT_ERR(statx(AT_FDCWD, "f", AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC, basic, &sx2), EINVAL);
#ifdef STATX__RESERVED
	EXPECT_ERR(statx(AT_FDCWD, "f", 0, STATX__RESERVED, &sx2), EINVAL);
#endif
	EXPECT_ERR(statx(AT_FDCWD, "missing", 0, basic, &sx2), ENOENT);

	if (b0.stx_mask & STATX_BTIME) {
		tsleep();
		CHECK(pwrite(fd, "y", 1, 10) == 1, "pwrite");
		TRY(fchmod(fd, 0600));
		TRY(statx(AT_FDCWD, "f", AT_STATX_FORCE_SYNC, basic | STATX_BTIME, &sx2));
		CHECK(sx2.stx_btime.tv_sec == b0.stx_btime.tv_sec && sx2.stx_btime.tv_nsec == b0.stx_btime.tv_nsec,
		      "btime changed after a write and chmod (%lld.%09u -> %lld.%09u)",
		      (long long)b0.stx_btime.tv_sec, b0.stx_btime.tv_nsec,
		      (long long)sx2.stx_btime.tv_sec, sx2.stx_btime.tv_nsec);
		if (b0.stx_btime.tv_sec > b0.stx_mtime.tv_sec)
			SOFT("btime is after mtime (statx(2) promises no order; a server clock may set btime)");
	} else {
		addmsg("no btime");
	}
#ifdef STATX_DIOALIGN
	TRY(statx(AT_FDCWD, "f", 0, STATX_DIOALIGN, &sx2));
	if ((sx2.stx_mask & STATX_DIOALIGN) && sx2.stx_dio_offset_align) {
		size_t oa = sx2.stx_dio_offset_align, ma = sx2.stx_dio_mem_align ? sx2.stx_dio_mem_align : 1;
		void *buf;
		ssize_t k;
		int dfd = open("f", O_RDONLY | O_DIRECT);

		CHECK(dfd >= 0, "statx reports O_DIRECT alignment %zu but O_DIRECT open fails: %s", oa, en(errno));
		CHECK(!posix_memalign(&buf, ma < sizeof(void *) ? sizeof(void *) : ma, oa), "posix_memalign");
		k = pread(dfd, buf, oa, 0);
		CHECK(k == (ssize_t)(oa < 5000 ? oa : 5000),
		      "O_DIRECT read with the alignment statx reports (offset %zu, memory %zu) returned %zd (%s)",
		      oa, ma, k, kerr(k));
	}
#endif
	DONE();
}

static int t_stat_statx_no_side_effects(void)
{
	size_t ps = g_ps, n = 5 * ps;
	unsigned char *model = amalloc(n), *rb = amalloc(n), *b = amalloc(512), *map;
	unsigned mask = STATX_BASIC_STATS | STATX_BTIME;
	struct statx sx;
	struct stat st;
	int fd;

#ifdef STATX_DIOALIGN
	mask |= STATX_DIOALIGN;
#endif
	pattern(model, n, 37);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	TRY(fstat(fd, &st));
	map = mmap(NULL, n, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	for (int i = 0; i < 400; i++) {
		size_t off = rnd() % (n - 1), len = 1 + rnd() % 300;

		if (off + len > n)
			len = n - off;
		switch (rnd() % 4) {
		case 0:
			fill_rnd(b, len);
			CHECK(pwrite(fd, b, len, off) == (ssize_t)len, "pwrite: %s", en(errno));
			memcpy(model + off, b, len);
			break;
		case 1:
			TRY(statx(fd, "", AT_EMPTY_PATH | ((rnd() & 1) ? AT_STATX_FORCE_SYNC : 0), mask, &sx));
			CHECK(sx.stx_blksize == st.st_blksize, "op %d: stx_blksize %u, st_blksize was %ld", i,
			      sx.stx_blksize, (long)st.st_blksize);
			CHECK(sx.stx_size == n, "op %d: statx size %llu", i, (unsigned long long)sx.stx_size);
			break;
		case 2:
			TRY(statx(AT_FDCWD, "f", 0, mask, &sx));
			break;
		case 3:
			CHECK(pread_full(fd, rb, n, 0) == (ssize_t)n, "read");
			if (memdiff(rb, model, n) >= 0) {
				long d = memdiff(rb, model, n);

				FAIL("op %d: byte %ld is 0x%02x, want 0x%02x: data changed between statx calls",
				     i, d, rb[d], model[d]);
			}
			break;
		}
	}
	TRY(fstat(fd, &st));
	CHECK(st.st_blksize == (blksize_t)sx.stx_blksize, "st_blksize changed to %ld", (long)st.st_blksize);
	if (read_cmp(fd, model, n, n, "after the statx loop") || map_check("after the statx loop", map, model, n))
		return R_FAIL;
	munmap(map, n);
	return R_PASS;
}

/* ------------------------------------------------------------ exec */

static unsigned char *load_file(const char *p, size_t *len)
{
	int fd = open(p, O_RDONLY);
	unsigned char *b;
	struct stat st;

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
		close(fd);
		return NULL;
	}
	b = malloc(st.st_size + 1);
	if (pread_full(fd, b, st.st_size, 0) != st.st_size) {
		free(b);
		close(fd);
		return NULL;
	}
	close(fd);
	*len = st.st_size;
	return b;
}

static unsigned char *load_true(size_t *len)
{
	const char *c[] = { "/usr/bin/true", "/bin/true" };

	for (unsigned i = 0; i < ARRAY_SIZE(c); i++) {
		unsigned char *b = load_file(c[i], len);

		if (b && *len > 4 && !memcmp(b, "\177ELF", 4))
			return b;
		free(b);
	}
	return NULL;
}

static int put_prog(const char *name, const void *b, size_t n)
{
	if (mkfile(name, b, n))
		return -1;
	return chmod(name, 0755);
}

static int rewrite(const char *name, const unsigned char *b, size_t n)
{
	int fd = open(name, O_WRONLY | O_TRUNC);
	size_t done = 0;

	if (fd < 0)
		return -1;
	while (done < n) {
		ssize_t k = write(fd, b + done, n - done);

		if (k <= 0) {
			close(fd);
			return -1;
		}
		done += k;
	}
	return close(fd);
}

static int r_rewrite(const char *name, const unsigned char *b, size_t n)
{
	int fd = r_open(name, O_WRONLY | O_TRUNC, 0);

	if (fd < 0)
		return -1;
	for (size_t off = 0; off < n; off += 1 << 20) {
		size_t c = n - off < (1u << 20) ? n - off : (1u << 20);

		if (r_pwrite(fd, b + off, c, off) != (ssize_t)c) {
			r_close(fd);
			return -1;
		}
	}
	return r_close(fd);
}

/*
 * Run ./name --probe code ms.  Returns the exit status, 128 + signal, or -1
 * with errno when exec failed.  With bg, returns 0 once the program runs and
 * stores its pid.
 */
static int run_prog(const char *name, int code, int ms, pid_t *bg)
{
	char path[300], cs[16], mss[16], c;
	int ep[2], rp[2], e = 0, st;
	pid_t pid;

	snprintf(path, sizeof(path), "./%s", name);
	snprintf(cs, sizeof(cs), "%d", code);
	snprintf(mss, sizeof(mss), "%d", ms);
	if (pipe2(ep, O_CLOEXEC))
		return -1;
	if (pipe(rp)) {
		close(ep[0]);
		close(ep[1]);
		return -1;
	}
	fflush(NULL);
	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		int nul = open("/dev/null", O_RDWR);
		int efd = fcntl(ep[1], F_DUPFD_CLOEXEC, 10), rfd = fcntl(rp[1], F_DUPFD, 10);

		dup2(nul, 0);
		dup2(nul, 1);
		dup2(rfd, 3);
		dup2(efd, 4);
		fcntl(4, F_SETFD, FD_CLOEXEC);
		close_range(5, ~0U, 0);
		alarm(0);
		execv(path, (char *[]){ path, "--probe", cs, mss, NULL });
		e = errno;
		(void)!write(4, &e, sizeof(e));
		_exit(127);
	}
	close(ep[1]);
	close(rp[1]);
	if (read(ep[0], &e, sizeof(e)) == sizeof(e)) {
		close(ep[0]);
		close(rp[0]);
		waitpid(pid, &st, 0);
		errno = e;
		return -1;
	}
	close(ep[0]);
	if (bg && read(rp[0], &c, 1) == 1) {
		close(rp[0]);
		*bg = pid;
		return 0;
	}
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	close(rp[0]);
	if (bg) {
		errno = ECHILD;
		return -1;
	}
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static void stop_prog(pid_t pid)
{
	int st;

	kill(pid, SIGKILL);
	waitpid(pid, &st, 0);
}

static int noexec_skip(void)
{
	struct statvfs sv;

	if (!statvfs(".", &sv) && (sv.f_flag & ST_NOEXEC))
		SKIP("the file system is mounted noexec");
	FAIL("exec of a mode 0755 program fails with EACCES");
}

static const char *status_str(int r)
{
	static char b[64];

	if (r < 0)
		snprintf(b, sizeof(b), "exec failed: %s", en(errno));
	else if (r >= 128)
		snprintf(b, sizeof(b), "killed by %s", strsignal(r - 128));
	else
		snprintf(b, sizeof(b), "exit status %d", r);
	return b;
}

static int t_exec_run(void)
{
	size_t n;
	unsigned char *self = load_file("/proc/self/exe", &n);
	int r;

	CHECK(self, "cannot read /proc/self/exe");
	TRY(put_prog("prog", self, n));
	r = run_prog("prog", 42, 0, NULL);
	if (r < 0 && errno == EACCES)
		return noexec_skip();
	CHECK(r == 42, "running a program stored on the fs: %s, want exit status 42", status_str(r));
	TRY(chmod("prog", 0644));
	r = run_prog("prog", 42, 0, NULL);
	CHECK(r < 0 && errno == EACCES, "exec of a file without execute permission: %s, want EACCES", status_str(r));
	TRY(mkdir("d", 0755));
	r = run_prog("d", 0, 0, NULL);
	CHECK(r < 0 && errno == EACCES, "exec of a directory: %s, want EACCES", status_str(r));
	TRY(mkfile("text", "hello\n", 6));
	TRY(chmod("text", 0755));
	r = run_prog("text", 0, 0, NULL);
	CHECK(r < 0 && errno == ENOEXEC, "execv of a text file without #!: %s, want ENOEXEC", status_str(r));
	r = run_prog("missing", 0, 0, NULL);
	CHECK(r < 0 && errno == ENOENT, "exec of a missing file: %s, want ENOENT", status_str(r));
	return R_PASS;
}

static int t_exec_rewrite(void)
{
	size_t sn, tn;
	unsigned char *self = load_file("/proc/self/exe", &sn), *tru = load_true(&tn);
	int r;

	CHECK(self, "cannot read /proc/self/exe");
	if (!tru)
		SKIP("no ELF true(1) binary to switch to");
	TRY(put_prog("prog", self, sn));
	r = run_prog("prog", 42, 0, NULL);
	if (r < 0 && errno == EACCES)
		return noexec_skip();
	CHECK(r == 42, "first run: %s", status_str(r));
	TRY(rewrite("prog", tru, tn));
	r = run_prog("prog", 42, 0, NULL);
	CHECK(r == 0, "after rewriting the program in place with true(1): %s, want 0%s", status_str(r),
	      r == 42 ? " (the old program ran)" : r >= 128 ? " (old and new pages mixed)" : "");
	TRY(rewrite("prog", self, sn));
	r = run_prog("prog", 42, 0, NULL);
	CHECK(r == 42, "after rewriting it back: %s, want 42%s", status_str(r),
	      r == 0 ? " (true(1) ran: stale program text)" : "");
	return R_PASS;
}

static int t_exec_etxtbsy(void)
{
	size_t n;
	unsigned char *self = load_file("/proc/self/exe", &n);
	pid_t pid;
	int r, fd, wfd;

	CHECK(self, "cannot read /proc/self/exe");
	TRY(put_prog("prog", self, n));
	r = run_prog("prog", 0, 10000, &pid);
	if (r < 0 && errno == EACCES)
		return noexec_skip();
	CHECK(r == 0, "starting the program: %s", status_str(r));
	fd = open("prog", O_WRONLY);
	if (fd >= 0) {
		SOFT("open(O_WRONLY) of a running program succeeded (no ETXTBSY)");
		close(fd);
	} else if (errno != ETXTBSY) {
		stop_prog(pid);
		FAIL("open(O_WRONLY) of a running program: %s, want ETXTBSY", en(errno));
	}
	fd = open("prog", O_RDWR);
	if (fd >= 0) {
		SOFT("open(O_RDWR) of a running program succeeded");
		close(fd);
	}
	fd = open("prog", O_RDONLY);
	if (fd < 0) {
		stop_prog(pid);
		FAIL("open(O_RDONLY) of a running program: %s", en(errno));
	}
	close(fd);
	if (truncate("prog", 0) == 0) {
		SOFT("truncate() of a running program succeeded");
	} else if (errno != ETXTBSY) {
		stop_prog(pid);
		FAIL("truncate() of a running program: %s, want ETXTBSY", en(errno));
	}
	stop_prog(pid);
	fd = open("prog", O_WRONLY);
	CHECK(fd >= 0, "open(O_WRONLY) after the program exited: %s", en(errno));
	close(fd);

	TRY(put_prog("prog2", self, n));
	wfd = TRY(open("prog2", O_WRONLY));
	r = run_prog("prog2", 42, 0, NULL);
	if (r == 42)
		SOFT("exec of a file open for writing succeeded (no ETXTBSY)");
	else
		CHECK(r < 0 && errno == ETXTBSY, "exec of a file open for writing: %s, want ETXTBSY", status_str(r));
	close(wfd);
	r = run_prog("prog2", 42, 0, NULL);
	CHECK(r == 42, "exec after the writer closed the file: %s", status_str(r));
	DONE();
}

/* ------------------------------------------------------------ two nodes */

static int riopath(int m, bool direct)
{
	size_t al = g_ps > 4096 ? g_ps : 4096;
	size_t n = 4 * al + (direct ? 0 : 123), cap = n + 8 * al;
	unsigned char *model = amalloc(cap), *b = amalloc(cap), *rb = amalloc(cap);
	off_t woff = direct ? (off_t)al : 1000, aoff = direct ? 3 * (off_t)al : 3 * (off_t)al + 40;
	size_t wlen = direct ? 2 * al : 2 * al + 333, alen = direct ? al : 900;
	off_t xoff = direct ? (off_t)(n + al) : (off_t)n + 5000;
	size_t xlen = direct ? al : 777;
	const char *nm = iom_name[m];
	char what[160];
	struct stat s0, s1;
	ssize_t k;
	long d;
	int pf, rf;

	pattern(model, n, 3);
	TRY(mkfile("f", model, n));
	pf = TRY(open("f", O_RDWR));
	rf = r_open("f", O_RDWR | (direct ? O_DIRECT : 0), 0);
	if (rf < 0) {
		if (direct && errno == EINVAL)
			SKIP("node B: O_DIRECT not supported");
		FAIL("node B open: %s", en(errno));
	}
	k = r_iorw(m, rf, rb, n + al, 0, false);
	if (k < 0 && unsup(errno))
		SKIP("node B %s read: %s", nm, en(errno));
	CHECK(k == (ssize_t)n, "node B %s read returned %zd of %zu bytes (%s)", nm, k, n, kerr(k));
	d = memdiff(rb, model, n);
	CHECK(d < 0, "node B %s read: byte %ld is 0x%02x, want 0x%02x", nm, d, rb[d], model[d]);

	fill_rnd(b, alen);
	CHECK(pwrite(pf, b, alen, aoff) == (ssize_t)alen, "node A pwrite: %s", en(errno));
	memcpy(model + aoff, b, alen);
	k = r_iorw(m, rf, rb, n, 0, false);
	CHECK(k == (ssize_t)n, "node B %s read returned %zd (%s)", nm, k, kerr(k));
	d = memdiff(rb, model, n);
	CHECK(d < 0, "node B's %s read returns stale 0x%02x at offset %ld after node A's write [%lld,+%zu) returned",
	      nm, rb[d], d, (long long)aoff, alen);

	CHECK(pread_full(pf, rb, n, 0) == (ssize_t)n, "node A read");
	TRY(fstat(pf, &s0));
	tsleep();
	fill_rnd(b, wlen);
	k = r_iorw(m, rf, b, wlen, woff, true);
	if (k < 0 && unsup(errno))
		SKIP("node B %s write: %s", nm, en(errno));
	CHECK(k == (ssize_t)wlen, "node B %s write returned %zd (%s)", nm, k, kerr(k));
	memcpy(model + woff, b, wlen);
	CHECK(pread_full(pf, rb, n, 0) == (ssize_t)n, "node A read");
	d = memdiff(rb, model, n);
	CHECK(d < 0, "node A reads stale 0x%02x at offset %ld after node B's %s write [%lld,+%zu) returned",
	      rb[d], d, nm, (long long)woff, wlen);
	TRY(fstat(pf, &s1));
	snprintf(what, sizeof(what), "node A fstat after node B's %s write", nm);
	TS_NEWER_X(s0, s1, st_mtim, what);

	fill_rnd(b, xlen);
	k = r_iorw(m, rf, b, xlen, xoff, true);
	CHECK(k == (ssize_t)xlen, "node B %s write beyond EOF returned %zd (%s)", nm, k, kerr(k));
	memset(model + n, 0, xoff - n);
	memcpy(model + xoff, b, xlen);
	TRY(fstat(pf, &s1));
	CHECK(s1.st_size == xoff + (off_t)xlen, "node A size %lld after node B's %s write extended the file to %lld",
	      (long long)s1.st_size, nm, (long long)(xoff + xlen));
	k = pread_full(pf, rb, cap, 0);
	CHECK(k == xoff + (ssize_t)xlen, "node A read returned %zd", k);
	d = memdiff(rb, model, k);
	CHECK(d < 0, "node A: byte %ld is 0x%02x, want 0x%02x after node B's %s write beyond EOF",
	      d, rb[d], model[d], nm);
	return R_PASS;
}

static int t_remote_io_preadv2(void) { return riopath(IOM_VEC2, false); }
static int t_remote_io_aio(void) { return riopath(IOM_AIO, false); }
static int t_remote_io_aio_direct(void) { return riopath(IOM_AIO, true); }
static int t_remote_io_splice(void) { return riopath(IOM_SPLICE, false); }
static int t_remote_io_sendfile(void) { return riopath(IOM_SENDFILE, false); }

static int t_remote_copy_file_range(void)
{
	size_t ps = g_ps, n = 3 * ps + 500, dn = 2 * ps, cap = 8 * ps;
	unsigned char *S = amalloc(cap), *Z = amalloc(cap), *rb = amalloc(cap), *b = amalloc(ps);
	off_t oi, oo, dend = 100 + n;
	struct stat st;
	ssize_t k;
	long d;
	int sf, df, rs, rd;

	pattern(S, n, 41);
	pattern(Z, dn, 42);
	TRY(mkfile("src", S, n));
	TRY(mkfile("dst", Z, dn));
	sf = TRY(open("src", O_RDWR));
	df = TRY(open("dst", O_RDWR));
	rs = TRY(r_open("src", O_RDWR, 0));
	rd = TRY(r_open("dst", O_RDWR, 0));
	fill_rnd(b, 200);
	CHECK(pwrite(sf, b, 200, ps + 10) == 200, "node A pwrite: %s", en(errno));
	memcpy(S + ps + 10, b, 200);
	CHECK(pread_full(df, rb, dn, 0) == (ssize_t)dn, "node A read");
	oi = 0;
	oo = 100;
	k = cfr_full(rs, &oi, rd, &oo, n, true);
	if (k < 0 && unsup(errno))
		SKIP("node B copy_file_range: %s", en(errno));
	CHECK(k == (ssize_t)n, "node B copy_file_range copied %zd of %zu bytes (%s)", k, n, kerr(k));
	memcpy(Z + 100, S, n);
	TRY(fstat(df, &st));
	CHECK(st.st_size == dend, "node A size %lld after node B's copy extended the file to %lld",
	      (long long)st.st_size, (long long)dend);
	CHECK(pread_full(df, rb, cap, 0) == dend, "node A read");
	d = memdiff(rb, Z, dend);
	if (d >= 0) {
		long so = d - 100;

		FAIL("node A reads 0x%02x at offset %ld after node B's copy_file_range, want 0x%02x%s", rb[d], d, Z[d],
		     so >= (long)ps + 10 && so < (long)ps + 210 ? " (node A's unflushed source data was not copied)" :
		     " (node A's cached destination is stale)");
	}

	fill_rnd(b, 300);
	CHECK(pwrite(df, b, 300, 200) == 300, "node A pwrite: %s", en(errno));
	memcpy(Z + 200, b, 300);
	oi = 1000;
	oo = 150;
	k = cfr_full(rs, &oi, rd, &oo, 500, true);
	CHECK(k == 500, "node B copy_file_range: %zd (%s)", k, kerr(k));
	memcpy(Z + 150, S + 1000, 500);
	TRY(fsync(df));
	usleep(100000);
	CHECK(pread_full(df, rb, cap, 0) == dend, "node A read");
	d = memdiff(rb, Z, dend);
	CHECK(d < 0, "node A reads 0x%02x at offset %ld, want 0x%02x%s", rb[d], d, Z[d],
	      d >= 200 && d < 500 ? ": node A's write from before node B's copy came back (late writeback)" : "");
	CHECK(r_pread_full(rd, rb, cap, 0) == dend && memdiff(rb, Z, dend) < 0,
	      "node B's destination after its copy over node A's write");

	fill_rnd(b, 400);
	CHECK(r_pwrite(rs, b, 400, 2 * ps) == 400, "node B pwrite: %s", en(errno));
	memcpy(S + 2 * ps, b, 400);
	CHECK(r_pread_full(rd, rb, cap, 0) == dend, "node B read");
	oi = 2 * ps;
	oo = 0;
	k = cfr_full(sf, &oi, df, &oo, 400, false);
	CHECK(k == 400, "node A copy_file_range: %zd (%s)", k, kerr(k));
	memcpy(Z, S + 2 * ps, 400);
	CHECK(r_pread_full(rd, rb, cap, 0) == dend, "node B read");
	d = memdiff(rb, Z, dend);
	CHECK(d < 0, "node B reads 0x%02x at offset %ld after node A copied node B's unflushed data, want 0x%02x",
	      rb[d], d, Z[d]);
	CHECK(pread_full(df, rb, cap, 0) == dend && memdiff(rb, Z, dend) < 0, "node A's destination after its copy");
	return R_PASS;
}

int r_read_cmp(int rf, const unsigned char *model, size_t size, size_t cap, const char *what)
{
	unsigned char *rb = amalloc(cap);
	ssize_t k = r_pread_full(rf, rb, cap, 0);
	long d;

	if (k != (ssize_t)size) {
		setmsg("%s: node B reads %zd bytes, want %zu", what, k, size);
		return -1;
	}
	d = memdiff(rb, model, size);
	if (d >= 0) {
		setmsg("%s: node B reads 0x%02x at offset %ld, want 0x%02x", what, rb[d], d, model[d]);
		return -1;
	}
	free(rb);
	return 0;
}

static int t_remote_fallocate(void)
{
	const int PH = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE;
	size_t ps = g_ps, n = 4 * ps, cap = 8 * ps, size = n;
	unsigned char *model = amalloc(cap), *b = amalloc(ps), *map;
	struct stat st;
	int pf, rf;

	pattern(model, n, 43);
	TRY(mkfile("f", model, n));
	pf = TRY(open("f", O_RDWR));
	rf = TRY(r_open("f", O_RDWR, 0));
	if (r_read_cmp(rf, model, n, cap, "before"))
		return R_FAIL;
	if (fallocate(pf, PH, ps + 100, ps)) {
		if (errno == EOPNOTSUPP)
			SKIP("punch hole not supported");
		FAIL("punch hole: %s", en(errno));
	}
	memset(model + ps + 100, 0, ps);
	if (r_read_cmp(rf, model, n, cap, "after node A punched a hole"))
		return R_FAIL;
	TRY(r_fstat(rf, &st));
	CHECK(st.st_size == (off_t)n, "node B size %lld after node A's punch, want %zu", (long long)st.st_size, n);

	fill_rnd(b, 300);
	CHECK(r_pwrite(rf, b, 300, 2 * ps + 50) == 300, "node B pwrite: %s", en(errno));
	TRY(fallocate(pf, PH, 2 * ps, ps));
	memset(model + 2 * ps, 0, ps);
	TRY(r_fsync(rf));
	usleep(100000);
	if (read_cmp(pf, model, n, cap, "node A: node B's write from before node A's punch came back") ||
	    r_read_cmp(rf, model, n, cap, "node B's own write from before node A's punch came back"))
		return R_FAIL;

	CHECK(pread_full(pf, b, ps, 0) == (ssize_t)ps, "node A read");
	map = mmap(NULL, n, PROT_READ, MAP_SHARED, pf, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (map_check("node A before node B's punch", map, model, n))
		return R_FAIL;
	TRY(r_fallocate(rf, PH, 0, 200));
	memset(model, 0, 200);
	if (read_cmp(pf, model, n, cap, "node A read() after node B's punch"))
		return R_FAIL;
	if (map_check("node A after node B's punch", map, model, n)) {
		msync(map, n, MS_INVALIDATE);
		if (map_check("node A after node B's punch (also after MS_INVALIDATE)", map, model, n))
			return R_FAIL;
		SOFT("node A's mapping showed node B's punch only after msync(MS_INVALIDATE)");
	}

	if (fallocate(pf, FALLOC_FL_ZERO_RANGE, 3 * ps + 10, 100) == 0) {
		memset(model + 3 * ps + 10, 0, 100);
		if (r_read_cmp(rf, model, n, cap, "after node A's ZERO_RANGE"))
			return R_FAIL;
	} else {
		CHECK(errno == EOPNOTSUPP, "zero range: %s", en(errno));
		addmsg("ZERO_RANGE not supported; ");
	}
	if (fallocate(pf, 0, n, 2 * ps) == 0) {
		size = n + 2 * ps;
		TRY(r_fstat(rf, &st));
		CHECK(st.st_size == (off_t)size, "node B size %lld after node A's fallocate to %zu",
		      (long long)st.st_size, size);
		if (r_read_cmp(rf, model, size, cap, "after node A's fallocate beyond EOF"))
			return R_FAIL;
	} else {
		CHECK(errno == EOPNOTSUPP, "fallocate: %s", en(errno));
	}
	if (r_fallocate(rf, FALLOC_FL_KEEP_SIZE, size, ps) == 0) {
		TRY(fstat(pf, &st));
		CHECK(st.st_size == (off_t)size, "node A size %lld after node B's KEEP_SIZE fallocate, want %zu",
		      (long long)st.st_size, size);
	}
	munmap(map, n);

	/* collapse, where the file system has it */
	{
		size_t u = 65536, gn = 4 * u;
		unsigned char *gm = amalloc(5 * u);
		int gf, rg;

		pattern(gm, gn, 44);
		TRY(mkfile("g", gm, gn));
		gf = TRY(open("g", O_RDWR));
		rg = TRY(r_open("g", O_RDWR, 0));
		if (r_read_cmp(rg, gm, gn, 5 * u, "g before"))
			return R_FAIL;
		if (fallocate(gf, FALLOC_FL_COLLAPSE_RANGE, u, u) == 0) {
			memmove(gm + u, gm + 2 * u, 2 * u);
			TRY(r_fstat(rg, &st));
			CHECK(st.st_size == (off_t)(3 * u), "node B size %lld after node A collapsed 64 KiB of 256 KiB",
			      (long long)st.st_size);
			if (r_read_cmp(rg, gm, 3 * u, 5 * u, "after node A's COLLAPSE_RANGE"))
				return R_FAIL;
		}
	}
	DONE();
}

static int t_remote_statx(void)
{
	const unsigned m = STATX_BASIC_STATS | STATX_BTIME;
	const int fl[] = { AT_STATX_FORCE_SYNC, AT_STATX_SYNC_AS_STAT };
	const char *fln[] = { "AT_STATX_FORCE_SYNC", "AT_STATX_SYNC_AS_STAT" };
	struct timespec ts[2] = { { 0, UTIME_OMIT }, { 1200000000, 0 } };
	struct statx a, b, b0;
	int lf, rf, rw;

	TRY(mkfile_c("f", 'a', 100));
	if (r_statx("f", -1, AT_STATX_FORCE_SYNC, m, &b0)) {
		if (errno == ENOSYS)
			SKIP("statx not available on node B");
		FAIL("node B statx: %s", en(errno));
	}
	TRY(statx(AT_FDCWD, "f", 0, m, &a));
	if ((a.stx_mask & b0.stx_mask & STATX_BTIME) &&
	    (a.stx_btime.tv_sec != b0.stx_btime.tv_sec || a.stx_btime.tv_nsec != b0.stx_btime.tv_nsec))
		SOFT("btime differs between the nodes (%lld.%09u vs %lld.%09u)", (long long)a.stx_btime.tv_sec,
		     a.stx_btime.tv_nsec, (long long)b0.stx_btime.tv_sec, b0.stx_btime.tv_nsec);
	if (a.stx_ino != b0.stx_ino)
		SOFT("stx_ino differs between the nodes");
	rf = TRY(r_open("f", O_RDONLY, 0));
	lf = TRY(open("f", O_WRONLY));
	CHECK(pwrite(lf, "Z", 1, 5000) == 1, "node A pwrite");
	TRY(fchmod(lf, 0600));
	TRY(link("f", "g"));
	TRY(utimensat(AT_FDCWD, "f", ts, 0));
	for (unsigned i = 0; i < ARRAY_SIZE(fl); i++) {
		TRY(r_statx("f", -1, fl[i], m, &b));
		CHECK(b.stx_size == 5001, "node B statx(%s) size %llu after node A extended the file to 5001", fln[i],
		      (unsigned long long)b.stx_size);
		CHECK((b.stx_mode & 07777) == 0600, "node B statx(%s) mode %o after node A's chmod 0600", fln[i],
		      b.stx_mode & 07777);
		CHECK(b.stx_nlink == 2, "node B statx(%s) nlink %u after node A's link", fln[i], b.stx_nlink);
		CHECK(b.stx_mtime.tv_sec == 1200000000, "node B statx(%s) mtime %lld after node A set 1200000000",
		      fln[i], (long long)b.stx_mtime.tv_sec);
		if ((b0.stx_mask & b.stx_mask & STATX_BTIME) &&
		    (b.stx_btime.tv_sec != b0.stx_btime.tv_sec || b.stx_btime.tv_nsec != b0.stx_btime.tv_nsec))
			FAIL("node B's btime changed after node A's write, chmod and link");
	}
	TRY(r_statx(NULL, rf, AT_EMPTY_PATH | AT_STATX_FORCE_SYNC, m, &b));
	CHECK(b.stx_size == 5001, "node B statx of its open fd: size %llu, want 5001", (unsigned long long)b.stx_size);
	TRY(r_statx("f", -1, AT_STATX_DONT_SYNC, m, &b));
	rw = TRY(r_open("f", O_WRONLY, 0));
	CHECK(r_pwrite(rw, "Y", 1, 9000) == 1, "node B pwrite: %s", en(errno));
	TRY(statx(AT_FDCWD, "f", AT_STATX_FORCE_SYNC, m, &a));
	CHECK(a.stx_size == 9001, "node A statx(AT_STATX_FORCE_SYNC) size %llu after node B extended the file to 9001",
	      (unsigned long long)a.stx_size);
	TRY(statx(AT_FDCWD, "f", 0, m, &a));
	CHECK(a.stx_size == 9001, "node A statx size %llu after node B extended the file to 9001",
	      (unsigned long long)a.stx_size);
	DONE();
}

static int t_remote_exec_rewrite(void)
{
	size_t sn, tn;
	unsigned char *self = load_file("/proc/self/exe", &sn), *tru = load_true(&tn);
	int r;

	CHECK(self, "cannot read /proc/self/exe");
	if (!tru)
		SKIP("no ELF true(1) binary to switch to");
	TRY(put_prog("prog", self, sn));
	r = run_prog("prog", 42, 0, NULL);
	if (r < 0 && errno == EACCES)
		return noexec_skip();
	CHECK(r == 42, "node A first run: %s", status_str(r));
	r = r_exec("prog", 42, 0);
	if (r < 0 && (errno == ENOEXEC || errno == EACCES))
		SKIP("node B cannot run node A's binary (%s): other architecture or noexec", en(errno));
	CHECK(r == 42, "node B first run: %s", status_str(r));
	TRY(r_rewrite("prog", tru, tn));
	r = run_prog("prog", 42, 0, NULL);
	CHECK(r == 0, "node A runs %s after node B rewrote the program in place with true(1)%s", status_str(r),
	      r == 42 ? ": the old program ran (stale cached text)" : r >= 128 ? ": old and new pages mixed" : "");
	r = r_exec("prog", 42, 0);
	CHECK(r == 0, "node B, after its own rewrite: %s", status_str(r));
	TRY(rewrite("prog", self, sn));
	r = r_exec("prog", 42, 0);
	CHECK(r == 42, "node B runs %s after node A rewrote the program back in place%s", status_str(r),
	      r == 0 ? ": true(1) ran (stale cached text)" : r >= 128 ? ": old and new pages mixed" : "");
	r = run_prog("prog", 42, 0, NULL);
	CHECK(r == 42, "node A, after its own rewrite: %s", status_str(r));
	return R_PASS;
}

static int t_remote_exec_etxtbsy(void)
{
	size_t n;
	unsigned char *self = load_file("/proc/self/exe", &n);
	long seq, r;
	pid_t pid;
	int fd, rf, k;

	CHECK(self, "cannot read /proc/self/exe");
	TRY(put_prog("prog", self, n));
	r = run_prog("prog", 0, 0, NULL);
	if (r < 0 && errno == EACCES)
		return noexec_skip();
	seq = r_exec_send("prog", 0, 3000);
	CHECK(seq >= 0, "send: %s", en(errno));
	k = r_note_wait(seq, NOTE_RUNNING, 5000);
	if (k < 0) {
		r = r_wait(seq, NULL);
		if (r < 0 && (errno == ENOEXEC || errno == EACCES))
			SKIP("node B cannot run node A's binary (%s)", en(errno));
		FAIL("node B's run ended (%s) before it reported that the program runs", status_str(r));
	}
	if (!k)
		SOFT("node B did not report within 5 s that the program runs, so node A's open may have come first");
	fd = open("prog", O_WRONLY);
	if (fd >= 0) {
		SOFT("node A opened a program node B is running for writing (no ETXTBSY across nodes)");
		close(fd);
	} else {
		CHECK(errno == ETXTBSY, "node A open(O_WRONLY) of a program node B runs: %s", en(errno));
	}
	r = r_wait(seq, NULL);
	if (r < 0 && (errno == ENOEXEC || errno == EACCES))
		SKIP("node B cannot run node A's binary (%s)", en(errno));
	CHECK(r == 0, "node B's run: %s", status_str(r));

	r = run_prog("prog", 0, 10000, &pid);
	CHECK(r == 0, "node A start: %s", status_str(r));
	rf = r_open("prog", O_WRONLY, 0);
	if (rf >= 0) {
		SOFT("node B opened a program node A is running for writing (no ETXTBSY across nodes)");
		r_close(rf);
	} else if (errno != ETXTBSY) {
		stop_prog(pid);
		FAIL("node B open(O_WRONLY) of a program node A runs: %s", en(errno));
	}
	stop_prog(pid);
	DONE();
}

/* ------------------------------------------------------------ tables */

#define F(x) "functions/" x ".html"
#define IOREQ(p) "Reads through " p " see the same data as read(), write() and mmap, including dirty pages; " \
	"writes through it update cached and mapped pages, mark mtime and extend the file with a zero gap."
#define RIOREQ(p) "Reads through " p " on one node see the other node's completed writes; writes through it " \
	"are seen there at once (data, size, mtime)."

const struct test io_tests[] = {
	{ "io.preadv2", t_io_preadv2, T_LINUX, "preadv2(2), pwritev2(2) RWF_DSYNC", "man2/readv.2.html",
	  IOREQ("preadv2/pwritev2") },
	{ "io.aio", t_io_aio, T_LINUX, "io_submit(2) IOCB_CMD_PREAD/PWRITE", "man2/io_submit.2.html",
	  IOREQ("native AIO") },
	{ "io.aio_direct", t_io_aio_direct, T_LINUX, "io_submit(2) with O_DIRECT", "man2/io_submit.2.html",
	  IOREQ("native AIO with O_DIRECT") },
	{ "io.splice", t_io_splice, T_LINUX, "splice(2)", "man2/splice.2.html", IOREQ("splice") },
	{ "io.sendfile", t_io_sendfile, T_LINUX, "sendfile(2)", "man2/sendfile.2.html", IOREQ("sendfile") },
	{ "io.posix_aio", t_io_posix_aio, 0, "XSH aio_write(), aio_read(), lio_listio(), aio_fsync(), aio_cancel()",
	  F("aio_write"),
	  "Asynchronous writes and reads complete with the data and results of write() and read(); lio_listio, "
	  "aio_fsync, aio_cancel and O_APPEND behave as specified." },
	{ "io.copy_file_range", t_io_copy_file_range, T_LINUX, "copy_file_range(2)", "man2/copy_file_range.2.html",
	  "Copies include data still dirty in the source page cache, update the destination's cached and mapped "
	  "pages, offsets and mtime, and fail on overlap (EINVAL) or a bad destination (EBADF)." },
	{ "io.reflink", t_io_reflink, T_LINUX, "ioctl_ficlone(2) FICLONE, FICLONERANGE", "man2/ioctl_ficlone.2.html",
	  "A clone has the source's data, including unflushed data, and later writes to either file do not show "
	  "in the other." },
	{ "io.fallocate_modes", t_io_fallocate_modes, T_LINUX, "fallocate(2) mode 0, FALLOC_FL_KEEP_SIZE",
	  "man2/fallocate.2.html",
	  "Mode 0 beyond EOF grows the file with zeros, KEEP_SIZE does not, a range before EOF never shrinks it; "
	  "EINVAL, EBADF, EOPNOTSUPP." },
	{ "io.fallocate_punch", t_io_fallocate_punch, T_LINUX, "fallocate(2) FALLOC_FL_PUNCH_HOLE",
	  "man2/fallocate.2.html",
	  "Punching zeroes the range in read(), cached and mapped pages, also over dirty data, and keeps the size." },
	{ "io.fallocate_zero", t_io_fallocate_zero, T_LINUX, "fallocate(2) FALLOC_FL_ZERO_RANGE",
	  "man2/fallocate.2.html",
	  "ZERO_RANGE zeroes the range, also over dirty data; without KEEP_SIZE it extends the file." },
	{ "io.fallocate_collapse_insert", t_io_fallocate_collapse_insert, T_LINUX,
	  "fallocate(2) FALLOC_FL_COLLAPSE_RANGE, FALLOC_FL_INSERT_RANGE", "man2/fallocate.2.html",
	  "Collapse and insert shift data and size, as seen through read() and existing mappings." },
	{ "stat.statx", t_stat_statx, T_LINUX, "statx(2)", "man2/statx.2.html",
	  "statx agrees with stat for every field it reports, honours AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW and the "
	  "sync flags, rejects bad flags, keeps btime, and its O_DIRECT alignment works." },
	{ "stat.statx_no_side_effects", t_stat_statx_no_side_effects, T_LINUX, "statx(2)", "man2/statx.2.html",
	  "statx never changes file data or st_blksize, however often it runs between unaligned writes." },
	{ "exec.run", t_exec_run, 0, "XSH exec [EACCES], [ENOEXEC], [ENOENT]", F("exec"),
	  "A program stored on the file system runs; no execute permission, a directory, an unknown format and a "
	  "missing file fail as specified." },
	{ "exec.rewrite", t_exec_rewrite, 0, "XSH exec", F("exec"),
	  "exec runs the current content of a program file that was rewritten in place." },
	{ "exec.etxtbsy", t_exec_etxtbsy, T_LINUX, "open(2), truncate(2), execve(2) ETXTBSY (XSH open(), exec: may fail)",
	  "man2/open.2.html",
	  "A running program cannot be opened for writing or truncated, and a file open for writing cannot be "
	  "executed (ETXTBSY: optional in POSIX, done by Linux)." },
};
const int n_io_tests = ARRAY_SIZE(io_tests);

const struct test remote_io_tests[] = {
	{ "remote.io_preadv2", t_remote_io_preadv2, T_REMOTE | T_LINUX, "preadv2(2), pwritev2(2)",
	  "man2/readv.2.html", RIOREQ("preadv2/pwritev2") },
	{ "remote.io_aio", t_remote_io_aio, T_REMOTE | T_LINUX, "io_submit(2)", "man2/io_submit.2.html",
	  RIOREQ("native AIO") },
	{ "remote.io_aio_direct", t_remote_io_aio_direct, T_REMOTE | T_LINUX, "io_submit(2) with O_DIRECT",
	  "man2/io_submit.2.html", RIOREQ("native AIO with O_DIRECT") },
	{ "remote.io_splice", t_remote_io_splice, T_REMOTE | T_LINUX, "splice(2)", "man2/splice.2.html",
	  RIOREQ("splice") },
	{ "remote.io_sendfile", t_remote_io_sendfile, T_REMOTE | T_LINUX, "sendfile(2)", "man2/sendfile.2.html",
	  RIOREQ("sendfile") },
	{ "remote.copy_file_range", t_remote_copy_file_range, T_REMOTE | T_LINUX, "copy_file_range(2)",
	  "man2/copy_file_range.2.html",
	  "A copy on one node includes the other node's unflushed source data, replaces its cached destination "
	  "pages, and is not undone by its late writeback." },
	{ "remote.fallocate", t_remote_fallocate, T_REMOTE | T_LINUX, "fallocate(2)", "man2/fallocate.2.html",
	  "Punch, zero range, allocation and collapse on one node are seen at once by read(), size and mappings on "
	  "the other; dirty data from before a punch never comes back." },
	{ "remote.statx", t_remote_statx, T_REMOTE | T_LINUX, "statx(2) AT_STATX_FORCE_SYNC", "man2/statx.2.html",
	  "statx on one node, with AT_STATX_FORCE_SYNC or SYNC_AS_STAT, reports the other node's completed changes; "
	  "btime and ino agree between the nodes." },
	{ "remote.exec_rewrite", t_remote_exec_rewrite, T_REMOTE, "XSH exec", F("exec"),
	  "Each node runs the current content of a program the other node rewrote in place (no stale cached text)." },
	{ "remote.exec_etxtbsy", t_remote_exec_etxtbsy, T_REMOTE | T_LINUX, "open(2) ETXTBSY (XSH open(): may fail)",
	  "man2/open.2.html",
	  "Whether a program running on one node can be opened for writing on the other; POSIX allows it, a WARN "
	  "means there is no ETXTBSY across nodes." },
};
const int n_remote_io_tests = ARRAY_SIZE(remote_io_tests);
