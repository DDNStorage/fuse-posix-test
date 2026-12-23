// SPDX-License-Identifier: GPL-2.0
/*
 * Two-node checks.  Node A is this process on DIR, node B is the peer on its
 * own mount of the same directory.  Every call on B returns before the next
 * call on A starts (unless a test runs both sides concurrently), so POSIX
 * gives one answer: the one a single system would give.  A distributed fs
 * must make the second node see the first node's completed operation: XBD
 * 4.11 File System Cache applies every file requirement to a cache too.
 */
#include "fp.h"

static int rd_count(struct rdent *de, int n, char prefix)
{
	int c = 0;

	for (int i = 0; i < n; i++)
		c += de[i].name[0] == prefix;
	return c;
}

/* ------------------------------------------------------------ data */

static int t_remote_sanity(void)
{
	char tok[64], b[64];
	ssize_t k;
	int fd;

	snprintf(tok, sizeof(tok), "token-%d-%u", getpid(), (unsigned)rnd());
	TRY(mkfile("marker", tok, strlen(tok)));
	fd = r_open("marker", O_RDONLY, 0);
	CHECK(fd >= 0, "node B cannot open a file created on node A: %s", en(errno));
	k = r_pread(fd, b, sizeof(b), 0);
	CHECK(k == (ssize_t)strlen(tok) && !memcmp(b, tok, k),
	      "node B reads %zd bytes instead of the %zu node A wrote", k, strlen(tok));
	r_close(fd);
	TRY(r_mkfile("rmarker", tok, strlen(tok)));
	k = readfile("rmarker", b, sizeof(b));
	CHECK(k == (ssize_t)strlen(tok) && !memcmp(b, tok, k),
	      "node A reads %zd bytes of a file node B created", k);
	return R_PASS;
}

static int t_remote_write_read(void)
{
	size_t n = (256 << 10) + 123;
	unsigned char *w = malloc(n), *r = malloc(n + 16);
	ssize_t k;
	long d;
	int rf, wf;

	pattern(w, n, 11);
	TRY(mkfile("a", w, n));
	rf = TRY(r_open("a", O_RDONLY, 0));
	k = r_pread_full(rf, r, n + 16, 0);
	CHECK(k == (ssize_t)n, "node B reads %zd bytes of a %zu byte file written and closed on node A", k, n);
	d = memdiff(w, r, n);
	CHECK(d < 0, "node B reads wrong data at offset %ld", d);
	pattern(w, n, 12);
	wf = TRY(r_open("b", O_CREAT | O_RDWR | O_TRUNC, 0644));
	CHECK(r_pwrite(wf, w, n, 0) == (ssize_t)n, "node B pwrite: %s", en(errno));
	k = readfile("b", r, n + 16);
	CHECK(k == (ssize_t)n, "node A reads %zd bytes after node B's %zu byte write returned (B keeps it open)", k, n);
	d = memdiff(w, r, n);
	CHECK(d < 0, "node A reads wrong data at offset %ld while node B keeps the file open", d);
	TRY(r_close(wf));
	return R_PASS;
}

static int t_remote_cached_overwrite(void)
{
	size_t n = 4 * g_ps + 100;
	unsigned char *model = malloc(n), *rb = malloc(n), w[64];
	int lf, rf;

	memset(model, 'a', n);
	TRY(mkfile("f", model, n));
	lf = TRY(open("f", O_RDWR));
	rf = TRY(r_open("f", O_RDWR, 0));
	CHECK(r_pread_full(rf, rb, n, 0) == (ssize_t)n, "node B read");
	CHECK(pread_full(lf, rb, n, 0) == (ssize_t)n, "node A read");
	for (int it = 0; it < 24; it++) {
		bool a_writes = it < 12;
		size_t off = (it * 997 + 13) % (n - 64), len = 1 + (it * 5) % 60;
		ssize_t k;
		long d;

		memset(w, 'A' + it, len);
		if (a_writes)
			CHECK(pwrite(lf, w, len, off) == (ssize_t)len, "node A pwrite: %s", en(errno));
		else
			CHECK(r_pwrite(rf, w, len, off) == (ssize_t)len, "node B pwrite: %s", en(errno));
		memcpy(model + off, w, len);
		k = a_writes ? r_pread_full(rf, rb, n, 0) : pread_full(lf, rb, n, 0);
		CHECK(k == (ssize_t)n, "node %c read %zd bytes", a_writes ? 'B' : 'A', k);
		d = memdiff(rb, model, n);
		CHECK(d < 0, "round %d: node %c reads 0x%02x at offset %ld, want 0x%02x: stale cache after node %c's write [%zu,+%zu) returned",
		      it, a_writes ? 'B' : 'A', rb[d], d, model[d], a_writes ? 'A' : 'B', off, len);
	}
	return R_PASS;
}

static int t_remote_same_page_pingpong(void)
{
	unsigned char *model = calloc(1, g_ps), *rb = malloc(g_ps);
	int lf, rf;

	TRY(mkfile_c("f", 0, g_ps));
	lf = TRY(open("f", O_RDWR));
	rf = TRY(r_open("f", O_RDWR, 0));
	for (int i = 0; i < 64; i++) {
		bool b_writes = i & 1;
		size_t off = (i * 72) % (g_ps - 8);
		char w[9];
		ssize_t k;
		long d;

		snprintf(w, sizeof(w), "%c%07d", 'A' + b_writes, i);
		if (b_writes)
			CHECK(r_pwrite(rf, w, 8, off) == 8, "node B pwrite: %s", en(errno));
		else
			CHECK(pwrite(lf, w, 8, off) == 8, "node A pwrite: %s", en(errno));
		memcpy(model + off, w, 8);
		k = b_writes ? pread_full(lf, rb, g_ps, 0) : r_pread_full(rf, rb, g_ps, 0);
		CHECK(k == g_ps, "short read");
		d = memdiff(rb, model, g_ps);
		CHECK(d < 0, "round %d: after node %c wrote 8 bytes at %zu, node %c reads 0x%02x at offset %ld, want 0x%02x (page-sized cache merged stale bytes)",
		      i, b_writes ? 'B' : 'A', off, b_writes ? 'A' : 'B', rb[d], d, model[d]);
	}
	TRY(fsync(lf));
	TRY(r_fsync(rf));
	CHECK(pread_full(lf, rb, g_ps, 0) == g_ps && memdiff(rb, model, g_ps) < 0, "node A content after both fsynced");
	CHECK(r_pread_full(rf, rb, g_ps, 0) == g_ps && memdiff(rb, model, g_ps) < 0, "node B content after both fsynced");
	return R_PASS;
}

/* ------------------------------------------------------------ size */

static int t_remote_extend_size(void)
{
	char b[16384];
	struct stat st;
	off_t size;
	int lf, rf;

	TRY(mkfile_c("f", 'a', 1000));
	rf = TRY(r_open("f", O_RDWR, 0));
	TRY(r_fstat(rf, &st));
	CHECK(r_pread_full(rf, b, 1000, 0) == 1000, "node B read");
	lf = TRY(open("f", O_RDWR));
	CHECK(pwrite(lf, "Z", 1, 5000) == 1, "node A pwrite: %s", en(errno));
	TRY(r_fstat(rf, &st));
	CHECK(st.st_size == 5001, "node B fstat size %lld after node A extended the file to 5001 (write returned, no fsync)",
	      (long long)st.st_size);
	TRY(r_stat("f", &st));
	CHECK(st.st_size == 5001, "node B stat size %lld after node A extended the file to 5001", (long long)st.st_size);
	CHECK(r_pread_full(rf, b, sizeof(b), 0) == 5001, "node B does not read up to the new EOF 5001");
	CHECK(b[5000] == 'Z' && first_not(b + 1000, 0, 4000) < 0, "node B reads wrong data in the extension");
	CHECK(r_pwrite(rf, "Y", 1, 9000) == 1, "node B pwrite: %s", en(errno));
	TRY(fstat(lf, &st));
	CHECK(st.st_size == 9001, "node A fstat size %lld after node B extended the file to 9001", (long long)st.st_size);
	CHECK(pread_full(lf, b, sizeof(b), 0) == 9001 && b[9000] == 'Y' && first_not(b + 5001, 0, 3999) < 0,
	      "node A reads wrong data after node B's extension");
	size = 9001;
	for (int i = 0; i < 60; i++) {
		bool a = i & 1;
		char c = 'a' + i % 26;

		if (a)
			CHECK(pwrite(lf, &c, 1, size + 99) == 1, "node A pwrite: %s", en(errno));
		else
			CHECK(r_pwrite(rf, &c, 1, size + 99) == 1, "node B pwrite: %s", en(errno));
		size += 100;
		if (a)
			TRY(r_fstat(rf, &st));
		else
			TRY(fstat(lf, &st));
		CHECK(st.st_size == size, "round %d: node %c sees size %lld after node %c grew the file to %lld",
		      i, a ? 'B' : 'A', (long long)st.st_size, a ? 'A' : 'B', (long long)size);
	}
	return R_PASS;
}

static int t_remote_truncate_down(void)
{
	size_t n = 3 * g_ps, cut = g_ps / 2 + 10;
	char *b = malloc(n);
	struct stat st;
	ssize_t k;
	int lf, rf;
	long d;

	TRY(mkfile_c("f", 'X', n));
	rf = TRY(r_open("f", O_RDWR, 0));
	lf = TRY(open("f", O_RDWR));
	CHECK(r_pread_full(rf, b, n, 0) == (ssize_t)n, "node B read");
	TRY(ftruncate(lf, cut));
	TRY(r_fstat(rf, &st));
	CHECK(st.st_size == (off_t)cut, "node B size %lld after node A truncated to %zu", (long long)st.st_size, cut);
	k = r_pread_full(rf, b, n, 0);
	CHECK(k == (ssize_t)cut, "node B reads %zd bytes after node A truncated to %zu", k, cut);
	TRY(ftruncate(lf, n));
	CHECK(r_pread_full(rf, b, n, 0) == (ssize_t)n, "node B short read after node A extended again");
	d = first_not(b + cut, 0, n - cut);
	CHECK(d < 0, "node B reads stale 0x%02x at offset %ld after node A truncated down and up", b[cut + d], cut + d);
	CHECK(first_not(b, 'X', cut) < 0, "data before the cut changed");

	TRY(mkfile_c("g", 'Y', n));
	lf = TRY(open("g", O_RDWR));
	rf = TRY(r_open("g", O_RDWR, 0));
	CHECK(pread_full(lf, b, n, 0) == (ssize_t)n, "node A read");
	TRY(r_ftruncate(rf, cut));
	TRY(fstat(lf, &st));
	CHECK(st.st_size == (off_t)cut, "node A size %lld after node B truncated to %zu", (long long)st.st_size, cut);
	k = pread_full(lf, b, n, 0);
	CHECK(k == (ssize_t)cut, "node A reads %zd bytes after node B truncated to %zu", k, cut);
	TRY(r_ftruncate(rf, n));
	CHECK(pread_full(lf, b, n, 0) == (ssize_t)n, "node A short read");
	d = first_not(b + cut, 0, n - cut);
	CHECK(d < 0, "node A reads stale 0x%02x at offset %ld after node B truncated down and up", b[cut + d], cut + d);
	return R_PASS;
}

static int t_remote_truncate_mmap(void)
{
	size_t n = 3 * g_ps, cut = g_ps / 2 + 10;
	char *b = malloc(n), *p;
	ssize_t k;
	int lf, rf, id, s;

	TRY(mkfile_c("f", 'M', n));
	rf = TRY(r_open("f", O_RDWR, 0));
	id = TRY(r_mmap(rf, n, 0, 0));
	CHECK(r_mread(id, 0, b, n) == (ssize_t)n, "node B mapped read: %s", en(errno));
	lf = TRY(open("f", O_RDWR));
	TRY(ftruncate(lf, cut));
	k = r_mread(id, 2 * g_ps, b, 16);
	CHECK(k < 0 && errno == EFAULT,
	      "node B still reads a page beyond the new EOF through its mapping after node A truncated to %zu (want SIGBUS)%s",
	      cut, k == 16 && b[0] == 'M' ? ", and sees the old data" : "");
	CHECK(r_mread(id, cut, b, g_ps - cut) == (ssize_t)(g_ps - cut), "node B mapped read of the EOF page: %s", en(errno));
	if (first_not(b, 0, g_ps - cut) >= 0) {
		/* the removed part is unspecified in a mapping made before; a new one is zero-filled */
		r_munmap(id);
		id = TRY(r_mmap(rf, g_ps, 0, 0));
		CHECK(r_mread(id, cut, b, g_ps - cut) == (ssize_t)(g_ps - cut), "node B mapped read: %s", en(errno));
		CHECK(first_not(b, 0, g_ps - cut) < 0, "node B's new mapping shows stale bytes beyond the EOF node A set");
		SOFT("node B's old mapping showed the bytes node A's truncate removed (unspecified); a new one is zero");
	}
	r_munmap(id);

	TRY(mkfile_c("g", 'N', n));
	lf = TRY(open("g", O_RDWR));
	rf = TRY(r_open("g", O_RDWR, 0));
	p = mmap(NULL, n, PROT_READ, MAP_SHARED, lf, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(first_not(p, 'N', n) < 0, "node A mapping");
	TRY(r_ftruncate(rf, cut));
	s = probe_access(p + 2 * g_ps, 0);
	CHECK(s == SIGBUS, "node A reading a page beyond the EOF node B set: %s (want SIGBUS)", s ? strsignal(s) : "no signal");
	if (first_not(p + cut, 0, g_ps - cut) >= 0) {
		char *q = mmap(NULL, g_ps, PROT_READ, MAP_SHARED, lf, 0);

		CHECK(q != MAP_FAILED, "mmap: %s", en(errno));
		CHECK(first_not(q + cut, 0, g_ps - cut) < 0, "node A's new mapping shows stale bytes beyond the EOF node B set");
		munmap(q, g_ps);
		SOFT("node A's old mapping showed the bytes node B's truncate removed (unspecified); a new one is zero");
	}
	munmap(p, n);
	DONE();
}

static int t_remote_truncate_vs_dirty(void)
{
	char *b = malloc(1 << 20);
	struct stat st;
	int lf, rf;

	TRY(mkfile_c("f", 'a', 100));
	rf = TRY(r_open("f", O_RDWR, 0));
	lf = TRY(open("f", O_RDWR));
	memset(b, 'b', 65536);
	CHECK(r_pwrite(rf, b, 65536, 0) == 65536, "node B pwrite: %s", en(errno));
	TRY(ftruncate(lf, 0));
	TRY(r_fsync(rf));
	usleep(200000);
	TRY(fstat(lf, &st));
	CHECK(st.st_size == 0, "node A size %lld after it truncated to 0 following node B's write (B's data came back)",
	      (long long)st.st_size);
	TRY(r_fstat(rf, &st));
	CHECK(st.st_size == 0, "node B size %lld after node A truncated to 0 following B's write", (long long)st.st_size);
	CHECK(pread_full(lf, b, 65536, 0) == 0, "node A still reads data node B wrote before the truncate");
	CHECK(r_pread(rf, b, 65536, 0) == 0, "node B still reads its own data after node A's truncate");

	memset(b, 'c', 100);
	CHECK(r_pwrite(rf, b, 100, 1 << 20) == 100, "node B pwrite: %s", en(errno));
	TRY(ftruncate(lf, 4096));
	TRY(r_fsync(rf));
	usleep(200000);
	TRY(stat("f", &st));
	CHECK(st.st_size == 4096, "node A size %lld, want 4096: it truncated node B's extension", (long long)st.st_size);
	TRY(r_stat("f", &st));
	CHECK(st.st_size == 4096, "node B size %lld, want 4096 after node A truncated its extension", (long long)st.st_size);
	CHECK(r_pread_full(rf, b, 1 << 20, 0) == 4096 && first_not(b, 0, 4096) < 0, "node B content after the truncate");

	memset(b, 'd', 65536);
	CHECK(pwrite(lf, b, 65536, 0) == 65536, "node A pwrite: %s", en(errno));
	TRY(r_ftruncate(rf, 10));
	TRY(fsync(lf));
	usleep(200000);
	TRY(fstat(lf, &st));
	CHECK(st.st_size == 10, "node A size %lld after node B truncated to 10 following A's write", (long long)st.st_size);
	CHECK(pread_full(lf, b, 65536, 0) == 10 && first_not(b, 'd', 10) < 0, "node A content after node B's truncate");
	TRY(r_fstat(rf, &st));
	CHECK(st.st_size == 10, "node B size %lld after its truncate to 10", (long long)st.st_size);
	return R_PASS;
}

static int t_remote_write_after_truncate(void)
{
	size_t n = 2 * g_ps;
	char *b = malloc(n + 16);
	ssize_t k;
	int lf, rf;
	long d;

	TRY(mkfile_c("f", 'X', n));
	rf = TRY(r_open("f", O_RDWR, 0));
	CHECK(r_pread_full(rf, b, n, 0) == (ssize_t)n, "node B read");
	lf = TRY(open("f", O_RDWR));
	TRY(ftruncate(lf, 100));
	CHECK(r_pwrite(rf, "Y", 1, g_ps + 10) == 1, "node B pwrite: %s", en(errno));
	k = pread_full(lf, b, n, 0);
	CHECK(k == g_ps + 11, "node A reads %zd bytes, want %ld", k, g_ps + 11);
	d = first_not(b + 100, 0, g_ps + 10 - 100);
	CHECK(d < 0, "node A reads stale 0x%02x at offset %ld: node B wrote past the EOF node A had cut, the gap must be zero",
	      b[100 + d], 100 + d);
	CHECK(b[g_ps + 10] == 'Y' && first_not(b, 'X', 100) < 0, "node A content");
	k = r_pread_full(rf, b, n, 0);
	CHECK(k == g_ps + 11, "node B reads %zd bytes, want %ld", k, g_ps + 11);
	d = first_not(b + 100, 0, g_ps + 10 - 100);
	CHECK(d < 0, "node B reads its own stale 0x%02x at offset %ld after node A's truncate", b[100 + d], 100 + d);

	TRY(mkfile_c("g", 'X', n));
	lf = TRY(open("g", O_RDWR));
	rf = TRY(r_open("g", O_RDWR, 0));
	CHECK(pread_full(lf, b, n, 0) == (ssize_t)n, "node A read");
	TRY(r_ftruncate(rf, 100));
	CHECK(pwrite(lf, "Y", 1, g_ps + 10) == 1, "node A pwrite: %s", en(errno));
	k = r_pread_full(rf, b, n, 0);
	d = k == g_ps + 11 ? first_not(b + 100, 0, g_ps + 10 - 100) : 0;
	CHECK(k == g_ps + 11 && d < 0, "node B reads %zd bytes / stale data at %ld after node A wrote past node B's cut", k, 100 + d);
	k = pread_full(lf, b, n, 0);
	d = k == g_ps + 11 ? first_not(b + 100, 0, g_ps + 10 - 100) : 0;
	CHECK(k == g_ps + 11 && d < 0, "node A reads %zd bytes / its own stale data at %ld after node B's truncate", k, 100 + d);
	return R_PASS;
}

static int t_remote_open_trunc(void)
{
	size_t n = 3 * g_ps;
	char *b = malloc(n);
	struct stat st;
	ssize_t k;
	int lf, rf;

	TRY(mkfile_c("f", 'a', n));
	rf = TRY(r_open("f", O_RDONLY, 0));
	CHECK(r_pread_full(rf, b, n, 0) == (ssize_t)n, "node B read");
	lf = TRY(open("f", O_WRONLY | O_TRUNC));
	CHECK(write(lf, "short", 5) == 5, "node A write");
	TRY(r_fstat(rf, &st));
	CHECK(st.st_size == 5, "node B size %lld after node A's O_TRUNC and 5 byte write", (long long)st.st_size);
	k = r_pread_full(rf, b, n, 0);
	CHECK(k == 5 && !memcmp(b, "short", 5), "node B reads %zd bytes after node A's O_TRUNC and 5 byte write", k);

	TRY(mkfile_c("g", 'a', n));
	lf = TRY(open("g", O_RDONLY));
	CHECK(pread_full(lf, b, n, 0) == (ssize_t)n, "node A read");
	rf = TRY(r_open("g", O_WRONLY | O_TRUNC, 0));
	CHECK(r_write(rf, "short", 5) == 5, "node B write");
	k = pread_full(lf, b, n, 0);
	CHECK(k == 5 && !memcmp(b, "short", 5), "node A reads %zd bytes after node B's O_TRUNC and 5 byte write", k);
	return R_PASS;
}

/* ------------------------------------------------------------ concurrency */

#define SR 16

static int t_remote_append_sequential(void)
{
	char *b = malloc(60 * SR + 16), rec[SR + 1];
	ssize_t k;
	int lf, rf;

	close(TRY(open("f", O_CREAT | O_WRONLY | O_TRUNC, 0644)));
	lf = TRY(open("f", O_WRONLY | O_APPEND));
	rf = TRY(r_open("f", O_WRONLY | O_APPEND, 0));
	for (int i = 0; i < 60; i++) {
		snprintf(rec, sizeof(rec), "%c%014d\n", 'A' + (i & 1), i);
		k = (i & 1) ? r_write(rf, rec, SR) : write(lf, rec, SR);
		CHECK(k == SR, "append %d on node %c: %s", i, 'A' + (i & 1), k < 0 ? en(errno) : "short");
	}
	k = readfile("f", b, 60 * SR + 16);
	CHECK(k == 60 * SR, "size %zd after 60 alternating appends of %d bytes, want %d (an append overwrote data)",
	      k, SR, 60 * SR);
	for (int i = 0; i < 60; i++) {
		snprintf(rec, sizeof(rec), "%c%014d\n", 'A' + (i & 1), i);
		CHECK(!memcmp(b + i * SR, rec, SR), "append %d (node %c) is not at offset %d: found '%.15s'",
		      i, 'A' + (i & 1), i * SR, b + i * SR);
	}
	return R_PASS;
}

#define CR_N 500
#define CR_L 128

/* a loop op's result: its -errno, or a failed exchange with node B (errno) */
static const char *loop_err(long r)
{
	return en(r == -1 && errno ? errno : -r);
}

/*
 * The concurrent tests below send node B a loop and run node A's until node
 * B's reply is there, so all of node B's loop runs while node A's does.
 */
static int t_remote_append_concurrent(void)
{
	struct stat st;
	long seq, lr, rr, runs;
	int lf, rf, r;

	close(TRY(open("f", O_CREAT | O_WRONLY | O_TRUNC, 0644)));
	lf = TRY(open("f", O_WRONLY | O_APPEND));
	rf = TRY(r_open("f", O_WRONLY | O_APPEND, 0));
	seq = r_append_loop_send(rf, CR_N, CR_L, 1);
	CHECK(seq >= 0, "send: %s", en(errno));
	lr = append_run(lf, CR_N, CR_L, 0, r_running, &seq);
	rr = r_wait(seq, NULL);
	CHECK(lr >= CR_N, "node A append loop: %s", loop_err(lr));
	CHECK(rr == CR_N, "node B append loop: %s", loop_err(rr));
	r = verify_appends("f", 2, (long[]){ lr, rr }, CR_L, &runs);
	if (r != R_PASS)
		return r;
	TRY(r_stat("f", &st));
	CHECK(st.st_size == (lr + rr) * CR_L, "node B sees size %lld, want %ld", (long long)st.st_size,
	      (lr + rr) * CR_L);
	if (runs < 3)
		SOFT("the nodes' appends did not interleave (%ld runs of one node's records): the race was not tested",
		     runs);
	addmsg("node A %ld, node B %ld appends in %ld runs", lr, rr, runs);
	DONE();
}

static int interleave(const char *name, long nb, long bs, long iters)
{
	size_t n = nb * bs;
	char *b = malloc(n);
	long seq, lr, rr;
	int lf, rf;

	TRY(mkfile_c(name, 0, n));
	lf = TRY(open(name, O_RDWR));
	rf = TRY(r_open(name, O_RDWR, 0));
	seq = r_block_loop_send(rf, nb, bs, 1, iters, 0x80);
	CHECK(seq >= 0, "send: %s", en(errno));
	lr = block_run(lf, nb, bs, 0, iters, 0x10, r_running, &seq);
	rr = r_wait(seq, NULL);
	CHECK(lr >= iters, "node A write loop: %s", loop_err(lr));
	CHECK(rr == iters, "node B write loop: %s", loop_err(rr));
	for (int node = 0; node < 2; node++) {
		ssize_t k = node ? r_pread_full(rf, b, n, 0) : pread_full(lf, b, n, 0);

		CHECK(k == (ssize_t)n, "node %c reads %zd bytes, want %zu", "AB"[node], k, n);
		for (long blk = 0; blk < nb; blk++) {
			int want = (blk & 1 ? 0x80 + rr - 1 : 0x10 + lr - 1) & 0xff;
			long d = first_not(b + blk * bs, want, bs);

			if (d >= 0)
				FAIL("%ld byte blocks: node %c reads 0x%02x in block %ld (+%ld), last written by node %c as 0x%02x: a write was lost or overwritten with stale data",
				     bs, "AB"[node], (unsigned char)b[blk * bs + d], blk, d, blk & 1 ? 'B' : 'A', want);
		}
	}
	return R_PASS;
}

static int t_remote_block_interleave(void)
{
	int r = interleave("f512", 64, 512, 40);

	if (r != R_PASS)
		return r;
	return interleave("fpage", 16, g_ps, 20);
}

static int t_remote_same_range_concurrent(void)
{
	size_t len = 256 << 10;
	char *b = malloc(len), c[2];
	long seq, lr, rr;
	int lf, rf;

	TRY(mkfile_c("f", 0, len));
	lf = TRY(open("f", O_RDWR));
	rf = TRY(r_open("f", O_RDWR, 0));
	seq = r_write_loop_send(rf, 0, len, 40, 'R');
	CHECK(seq >= 0, "send: %s", en(errno));
	lr = write_run(lf, 0, len, 40, 'L', r_running, &seq);
	rr = r_wait(seq, NULL);
	CHECK(lr >= 40, "node A write loop: %s", loop_err(lr));
	CHECK(rr == 40, "node B write loop: %s", loop_err(rr));
	for (int node = 0; node < 2; node++) {
		ssize_t k = node ? r_pread_full(rf, b, len, 0) : pread_full(lf, b, len, 0);
		long d;

		CHECK(k == (ssize_t)len, "node %c short read", "AB"[node]);
		c[node] = b[0];
		CHECK(c[node] == 'L' || c[node] == 'R', "node %c reads 0x%02x, neither writer's byte", "AB"[node], b[0]);
		d = first_not(b, c[node], len);
		CHECK(d < 0, "node %c: the final content mixes both writers ('%c' up to offset %ld, then '%c'): two nodes' writes to one range interleaved",
		      "AB"[node], c[node], d, b[d]);
	}
	CHECK(c[0] == c[1], "the nodes disagree about the final content (node A '%c', node B '%c')", c[0], c[1]);
	return R_PASS;
}

static int t_remote_read_torn(void)
{
	size_t len = 256 << 10;
	char *a = malloc(len), *b = malloc(len);
	long seq, reads, writes = 0;
	int64_t v[16];
	int lf, rf;

	memset(a, 'A', len);
	memset(b, 'B', len);
	TRY(mkfile("f", a, len));
	lf = TRY(open("f", O_WRONLY));
	rf = TRY(r_open("f", O_RDONLY, 0));
	seq = r_read_torn_send(rf, 0, len, 1000);
	CHECK(seq >= 0, "send: %s", en(errno));
	while (!r_done(seq)) {
		CHECK(pwrite(lf, (writes & 1) ? b : a, len, 0) == (ssize_t)len, "node A pwrite: %s", en(errno));
		writes++;
	}
	reads = r_wait(seq, v);
	CHECK(reads > 0, "node B read loop: %s", en(errno));
	if (v[0])
		SOFT("%lld of %ld reads on node B returned parts of two of node A's %ld writes of %zu bytes: XSH 2.9.7 requires read() and write() to be atomic with respect to each other (local ext4 and tmpfs tear too)",
		     (long long)v[0], reads, writes, len);
	DONE();
}

/* ------------------------------------------------------------ namespace */

static int t_remote_create_visible(void)
{
	struct rdent *de;
	struct stat st;
	char n[32], c[16], b[32];
	int cl, cnt, rf;

	for (int i = 0; i < 20; i++) {
		snprintf(n, sizeof(n), "a%d", i);
		EXPECT_ERR(r_stat(n, &st), ENOENT);
		cl = snprintf(c, sizeof(c), "A%d", i);
		TRY(mkfile(n, c, cl));
		CHECK(r_stat(n, &st) == 0, "node B still gets %s for %s after node A created it (negative lookup cached)",
		      en(errno), n);
		CHECK(st.st_size == cl, "node B sees size %lld for the new %s, want %d", (long long)st.st_size, n, cl);
		rf = TRY(r_open(n, O_RDONLY, 0));
		CHECK(r_pread(rf, b, sizeof(b), 0) == cl && !memcmp(b, c, cl), "node B reads wrong content of %s", n);
		r_close(rf);
		snprintf(n, sizeof(n), "b%d", i);
		EXPECT_ERR(stat(n, &st), ENOENT);
		cl = snprintf(c, sizeof(c), "B%d", i);
		TRY(r_mkfile(n, c, cl));
		CHECK(stat(n, &st) == 0, "node A still gets %s for %s after node B created it (negative lookup cached)",
		      en(errno), n);
		CHECK(readfile(n, b, sizeof(b)) == cl && !memcmp(b, c, cl), "node A reads wrong content of %s", n);
	}
	cnt = TRY(r_readdir(".", &de));
	CHECK(rd_count(de, cnt, 'a') == 20 && rd_count(de, cnt, 'b') == 20,
	      "node B lists %d a* and %d b* files, want 20 each", rd_count(de, cnt, 'a'), rd_count(de, cnt, 'b'));
	free(de);
	EXPECT_ERR(r_stat("d", &st), ENOENT);
	TRY(mkdir("d", 0755));
	CHECK(r_stat("d", &st) == 0 && S_ISDIR(st.st_mode), "node B does not see the directory node A created");
	CHECK(r_mkfile("d/x", "x", 1) == 0, "node B cannot create a file in the directory node A just created: %s", en(errno));
	TRY(stat("d/x", &st));
	return R_PASS;
}

static int t_remote_unlink_visible(void)
{
	struct stat st, lst;
	char b[8];
	int rf;

	TRY(mkfile("f", "one", 3));
	TRY(r_stat("f", &st));
	TRY(unlink("f"));
	EXPECT_ERR(r_stat("f", &st), ENOENT);
	EXPECT_ERR(r_open("f", O_RDONLY, 0), ENOENT);
	TRY(mkfile("f", "two", 3));
	rf = TRY(r_open("f", O_RDONLY, 0));
	CHECK(r_pread(rf, b, 8, 0) == 3 && !memcmp(b, "two", 3),
	      "node B opens the old file after node A unlinked and recreated the name");
	TRY(r_stat("f", &st));
	TRY(stat("f", &lst));
	if (st.st_ino != lst.st_ino)
		SOFT("st_ino of the same file differs between the nodes (%llu vs %llu)",
		     (unsigned long long)lst.st_ino, (unsigned long long)st.st_ino);
	TRY(mkfile("g", "x", 1));
	TRY(stat("g", &lst));
	TRY(r_unlink("g"));
	EXPECT_ERR(stat("g", &lst), ENOENT);
	EXPECT_ERR(open("g", O_RDONLY), ENOENT);
	DONE();
}

static int t_remote_unlink_open(void)
{
	struct stat st;
	char b[16];
	ssize_t k;
	int rf, lf, r2;

	TRY(mkfile("f", "hello", 5));
	rf = TRY(r_open("f", O_RDWR, 0));
	CHECK(r_pread(rf, b, 16, 0) == 5, "node B read");
	TRY(unlink("f"));
	k = r_pread(rf, b, 16, 0);
	CHECK(k == 5 && !memcmp(b, "hello", 5), "node B's open file became unreadable after node A unlinked it: %s",
	      k < 0 ? en(errno) : "wrong data");
	CHECK(r_pwrite(rf, "world", 5, 5) == 5, "node B cannot write its open file after node A unlinked it: %s", en(errno));
	CHECK(r_pread(rf, b, 16, 0) == 10 && !memcmp(b, "helloworld", 10), "node B content of the unlinked file");
	CHECK(r_fstat(rf, &st) == 0, "node B fstat of the unlinked open file: %s", en(errno));
	if (st.st_nlink)
		SOFT("node B fstat st_nlink %lu after node A unlinked the file, want 0", (unsigned long)st.st_nlink);
	CHECK(r_fsync(rf) == 0, "node B fsync of the unlinked open file: %s", en(errno));
	TRY(mkfile("f", "new", 3));
	CHECK(r_pread(rf, b, 16, 0) == 10, "node B's fd switched to the new file of the same name");

	TRY(mkfile("g", "abc", 3));
	lf = TRY(open("g", O_RDWR));
	TRY(r_unlink("g"));
	CHECK(pread(lf, b, 16, 0) == 3, "node A's open file unreadable after node B unlinked it: %s", en(errno));
	CHECK(pwrite(lf, "d", 1, 3) == 1, "node A cannot write its open file after node B unlinked it: %s", en(errno));

	TRY(mkdir("d", 0755));
	r2 = TRY(r_open("d/h", O_CREAT | O_RDWR, 0644));
	TRY(unlink("d/h"));
	CHECK(rmdir("d") == 0, "node A cannot rmdir (%s) after unlinking the only file, which node B still has open",
	      en(errno));
	CHECK(r_pwrite(r2, "x", 1, 0) == 1, "node B write after the directory was removed: %s", en(errno));
	DONE();
}

static int t_remote_rename_visible(void)
{
	struct stat st;
	char b[8];
	int rf, rc, rc2;

	TRY(mkfile("a", "AAA", 3));
	rf = TRY(r_open("a", O_RDONLY, 0));
	TRY(r_stat("a", &st));
	TRY(rename("a", "b"));
	EXPECT_ERR(r_stat("a", &st), ENOENT);
	TRY(r_stat("b", &st));
	CHECK(r_pread(rf, b, 8, 0) == 3 && !memcmp(b, "AAA", 3), "node B's fd lost the file node A renamed: %s", en(errno));
	TRY(mkfile("c", "CCC", 3));
	TRY(mkfile("d", "DDD", 3));
	rc = TRY(r_open("c", O_RDONLY, 0));
	CHECK(r_pread(rc, b, 8, 0) == 3, "node B read");
	TRY(rename("d", "c"));
	CHECK(r_pread(rc, b, 8, 0) == 3 && !memcmp(b, "CCC", 3), "node B's open fd of the replaced file does not read its old content");
	rc2 = TRY(r_open("c", O_RDONLY, 0));
	CHECK(r_pread(rc2, b, 8, 0) == 3 && !memcmp(b, "DDD", 3), "node B opens the replaced file instead of the renamed one");
	EXPECT_ERR(r_stat("d", &st), ENOENT);
	TRY(mkdir("p", 0755));
	TRY(mkfile("p/x", "x", 1));
	TRY(r_stat("p/x", &st));
	TRY(rename("p", "q"));
	EXPECT_ERR(r_stat("p/x", &st), ENOENT);
	CHECK(r_stat("q/x", &st) == 0, "node B does not find q/x after node A renamed directory p to q: %s", en(errno));
	TRY(r_rename("q/x", "y"));
	EXPECT_ERR(stat("q/x", &st), ENOENT);
	CHECK(stat("y", &st) == 0, "node A does not see y after node B's rename: %s", en(errno));
	return R_PASS;
}

static int t_remote_rename_atomic(void)
{
	char tmp[32], val[16];
	long seq, opens, i = 0, n, renames, en_, ot, bad;
	int64_t v[16];

	TRY(mkfile("target", "V0000000", 8));
	seq = r_open_loop_send("target", 1500, 8);
	CHECK(seq >= 0, "send: %s", en(errno));
	while (!r_done(seq)) {
		snprintf(tmp, sizeof(tmp), "tmp%ld", i);
		snprintf(val, sizeof(val), "V%07ld", i % 10000000);
		TRY(mkfile(tmp, val, 8));
		TRY(rename(tmp, "target"));
		i++;
	}
	opens = r_wait(seq, v);
	CHECK(opens > 0, "node B open loop: %s", en(errno));
	CHECK(v[0] == 0, "node B got ENOENT %lld times in %ld opens while node A renamed %ld files over the target",
	      (long long)v[0], opens, i);
	CHECK(v[1] == 0, "node B's open failed with %s while node A renamed over the target", en(v[1]));
	CHECK(v[2] == 0, "node B read a wrong size %lld times", (long long)v[2]);
	seq = r_rename_loop_send("rtmp", "target", 1500);
	CHECK(seq >= 0, "send: %s", en(errno));
	n = en_ = ot = bad = 0;
	do {
		long e1, o1, b1;

		n += open_loop("target", 50, 8, &e1, &o1, &b1);
		en_ += e1;
		bad += b1;
		if (o1 && !ot)
			ot = o1;
	} while (!ot && r_running(&seq));
	renames = r_wait(seq, NULL);
	CHECK(renames > 0, "node B rename loop: %s", en(errno));
	CHECK(en_ == 0, "node A got ENOENT %ld times in %ld opens while node B renamed %ld files over the target",
	      en_, n, renames);
	CHECK(ot == 0, "node A's open failed with %s while node B renamed over the target", en(ot));
	CHECK(bad == 0, "node A read a wrong size %ld times", bad);
	return R_PASS;
}

static int t_remote_dir_ops(void)
{
	struct rdent *de;
	struct stat st;
	char n[32];
	int cnt;

	TRY(mkdir("d", 0755));
	for (int i = 0; i < 10; i++) {
		snprintf(n, sizeof(n), "d/f%d", i);
		TRY(mkfile(n, "x", 1));
	}
	cnt = TRY(r_readdir("d", &de));
	CHECK(rd_count(de, cnt, 'f') == 10, "node B lists %d of the 10 files node A created", rd_count(de, cnt, 'f'));
	free(de);
	TRY(r_mkfile("d/remote", "x", 1));
	for (int i = 0; i < 10; i++) {
		snprintf(n, sizeof(n), "d/f%d", i);
		TRY(unlink(n));
	}
	if (rmdir("d") == 0)
		FAIL("node A removed directory d although node B had created d/remote in it");
	CHECK(errno == ENOTEMPTY || errno == EEXIST, "rmdir of a non-empty directory: %s", en(errno));
	TRY(r_unlink("d/remote"));
	CHECK(rmdir("d") == 0, "node A cannot remove d after node B removed its last entry: %s", en(errno));
	EXPECT_ERR(r_stat("d", &st), ENOENT);
	TRY(r_mkdir("d", 0755));
	CHECK(stat("d", &st) == 0 && S_ISDIR(st.st_mode), "node A does not see the directory node B created");
	TRY(mkfile("d/a", "x", 1));
	EXPECT_ERR(r_rmdir("d"), ENOTEMPTY, EEXIST);
	return R_PASS;
}

static int t_remote_readdir_coherence(void)
{
	bool seen[60];
	struct rdent *de;
	struct dirent *e;
	struct stat st;
	char n[32];
	int cnt, idx;
	DIR *d;

	TRY(mkdir("d", 0755));
	for (int i = 0; i < 30; i++) {
		snprintf(n, sizeof(n), "d/f%02d", i);
		TRY(mkfile(n, "x", 1));
	}
	cnt = TRY(r_readdir("d", &de));
	free(de);
	for (int i = 30; i < 50; i++) {
		snprintf(n, sizeof(n), "d/f%02d", i);
		TRY(mkfile(n, "x", 1));
	}
	for (int i = 0; i < 10; i++) {
		snprintf(n, sizeof(n), "d/f%02d", i);
		TRY(unlink(n));
	}
	cnt = TRY(r_readdir("d", &de));
	memset(seen, 0, sizeof(seen));
	for (int i = 0; i < cnt; i++) {
		if (sscanf(de[i].name, "f%d", &idx) == 1 && idx >= 0 && idx < 60) {
			seen[idx] = true;
			snprintf(n, sizeof(n), "d/%s", de[i].name);
			if (lstat(n, &st) == 0 && st.st_ino != de[i].ino && !g_soft)
				SOFT("node B d_ino %llu for %s, node A st_ino %llu", (unsigned long long)de[i].ino,
				     de[i].name, (unsigned long long)st.st_ino);
		}
	}
	free(de);
	for (int i = 0; i < 10; i++)
		CHECK(!seen[i], "node B still lists d/f%02d after node A removed it", i);
	for (int i = 10; i < 50; i++)
		CHECK(seen[i], "node B does not list d/f%02d that node A created", i);
	for (int i = 50; i < 60; i++) {
		snprintf(n, sizeof(n), "d/f%02d", i);
		TRY(r_mkfile(n, "x", 1));
	}
	for (int i = 10; i < 20; i++) {
		snprintf(n, sizeof(n), "d/f%02d", i);
		TRY(r_unlink(n));
	}
	memset(seen, 0, sizeof(seen));
	d = opendir("d");
	CHECK(d, "opendir: %s", en(errno));
	while ((e = readdir(d)))
		if (sscanf(e->d_name, "f%d", &idx) == 1 && idx >= 0 && idx < 60)
			seen[idx] = true;
	closedir(d);
	for (int i = 10; i < 20; i++)
		CHECK(!seen[i], "node A still lists d/f%02d after node B removed it", i);
	for (int i = 20; i < 60; i++)
		CHECK(seen[i], "node A does not list d/f%02d", i);
	DONE();
}

/*
 * Node B gets its request about half a round trip after it was sent: node A
 * starts its own call at a random point of one round trip, so that either
 * node can come first.  One node winning every round: the race never met.
 */
static int excl_race(bool use_mkdir, int rounds)
{
	int both = 0, none = 0, a = 0, b = 0;
	char first[32] = "";
	double rtt = 0;

	for (int i = 0; i < 5; i++) {
		double t = now_s();

		TRY(r_getpid());
		rtt += (now_s() - t) / 5;
	}
	for (int i = 0; i < rounds; i++) {
		char n[32];
		long seq, rr;
		int lr, le, re;

		snprintf(n, sizeof(n), "%c%d", use_mkdir ? 'd' : 'f', i);
		if (use_mkdir)
			seq = r_mkdir_send(n, 0755);
		else
			seq = r_open_send(n, O_CREAT | O_EXCL | O_WRONLY, 0644);
		usleep(rnd() % ((long)(rtt * 1e6) + 1));
		if (use_mkdir)
			lr = mkdir(n, 0755);
		else
			lr = open(n, O_CREAT | O_EXCL | O_WRONLY, 0644);
		le = errno;
		rr = r_wait(seq, NULL);
		re = errno;
		if (!use_mkdir && lr >= 0)
			close(lr);
		if (!use_mkdir && rr >= 0)
			r_close(rr);
		if (lr >= 0 && rr >= 0) {
			if (!both++)
				snprintf(first, sizeof(first), "%s", n);
		} else if (lr < 0 && rr < 0) {
			none++;
		} else if (lr >= 0) {
			a++;
		} else {
			b++;
		}
		CHECK(lr >= 0 || le == EEXIST, "node A %s %s: %s", use_mkdir ? "mkdir" : "create", n, en(le));
		CHECK(rr >= 0 || re == EEXIST, "node B %s %s: %s", use_mkdir ? "mkdir" : "create", n, en(re));
	}
	CHECK(!both, "%d of %d %s races were won by BOTH nodes (first: %s)", both, rounds,
	      use_mkdir ? "mkdir" : "O_CREAT|O_EXCL", first);
	CHECK(!none, "%d of %d %s races were won by neither node", none, rounds, use_mkdir ? "mkdir" : "O_CREAT|O_EXCL");
	if (!a || !b)
		SOFT("node %c won all %d %s races (round trip %.2f ms): the requests never met, so the race was not tested",
		     a ? 'A' : 'B', rounds, use_mkdir ? "mkdir" : "O_CREAT|O_EXCL", rtt * 1000);
	addmsg("%s: node A won %d, node B won %d", use_mkdir ? "mkdir" : "O_EXCL", a, b);
	DONE();
}

static int t_remote_excl_race(void)
{
	int r = excl_race(false, 300);

	if (r == R_FAIL)
		return r;
	return excl_race(true, 300);
}

static int t_remote_link_count(void)
{
	struct stat st, g;
	int rf, lf;

	TRY(mkfile("f", "x", 1));
	rf = TRY(r_open("f", O_RDONLY, 0));
	TRY(r_fstat(rf, &st));
	CHECK(st.st_nlink == 1, "node B nlink %lu", (unsigned long)st.st_nlink);
	TRY(link("f", "g"));
	TRY(r_stat("f", &st));
	CHECK(st.st_nlink == 2, "node B stat nlink %lu after node A added a link, want 2", (unsigned long)st.st_nlink);
	TRY(r_fstat(rf, &st));
	CHECK(st.st_nlink == 2, "node B fstat nlink %lu after node A added a link, want 2", (unsigned long)st.st_nlink);
	TRY(r_stat("g", &g));
	CHECK(g.st_ino == st.st_ino, "node B: the new link is a different inode");
	TRY(unlink("g"));
	TRY(r_fstat(rf, &st));
	CHECK(st.st_nlink == 1, "node B fstat nlink %lu after node A removed the second link", (unsigned long)st.st_nlink);
	lf = TRY(open("f", O_RDONLY));
	TRY(r_link("f", "h"));
	TRY(fstat(lf, &st));
	CHECK(st.st_nlink == 2, "node A fstat nlink %lu after node B added a link", (unsigned long)st.st_nlink);
	TRY(r_unlink("h"));
	TRY(stat("f", &st));
	CHECK(st.st_nlink == 1, "node A nlink %lu after node B removed the link", (unsigned long)st.st_nlink);
	return R_PASS;
}

static int t_remote_symlink_visible(void)
{
	struct stat st;
	char b[64];
	ssize_t k;

	TRY(symlink("target-x", "l"));
	k = r_readlink("l", b, sizeof(b));
	CHECK(k == 8 && !memcmp(b, "target-x", 8), "node B readlink returned %zd", k);
	TRY(r_lstat("l", &st));
	CHECK(S_ISLNK(st.st_mode) && st.st_size == 8, "node B lstat mode %o size %lld", st.st_mode, (long long)st.st_size);
	TRY(r_symlink("other", "m"));
	k = readlink("m", b, sizeof(b));
	CHECK(k == 5 && !memcmp(b, "other", 5), "node A readlink of node B's symlink returned %zd", k);
	TRY(unlink("l"));
	TRY(symlink("newer", "l"));
	k = r_readlink("l", b, sizeof(b));
	CHECK(k == 5 && !memcmp(b, "newer", 5), "node B readlink returns '%.*s' after node A replaced the symlink with 'newer'",
	      (int)(k > 0 ? k : 0), b);
	return R_PASS;
}

static int t_remote_ino_consistent(void)
{
	const char *names[] = { "f", "g", "d", "l" };
	struct stat l, r;

	TRY(mkfile("f", "x", 1));
	TRY(link("f", "g"));
	TRY(mkdir("d", 0755));
	TRY(symlink("f", "l"));
	for (unsigned i = 0; i < ARRAY_SIZE(names); i++) {
		TRY(lstat(names[i], &l));
		TRY(r_lstat(names[i], &r));
		if (l.st_ino != r.st_ino)
			SOFT("%s: st_ino %llu on node A, %llu on node B", names[i], (unsigned long long)l.st_ino,
			     (unsigned long long)r.st_ino);
		if ((l.st_mode & S_IFMT) != (r.st_mode & S_IFMT))
			FAIL("%s: file type differs between the nodes", names[i]);
	}
	DONE();
}

/* ------------------------------------------------------------ attributes */

static int t_remote_attr_visible(void)
{
	struct timespec ts[2] = { { 1000000000, 5000 }, { 1100000000, 7000 } };
	struct timespec t2[2] = { { 1200000000, 0 }, { 1300000000, 0 } };
	struct stat st, l;
	int rf;

	TRY(mkfile("f", "x", 1));
	rf = TRY(r_open("f", O_RDONLY, 0));
	TRY(r_stat("f", &st));
	TRY(chmod("f", 0600));
	TRY(r_stat("f", &st));
	CHECK((st.st_mode & 07777) == 0600, "node B mode %o after node A chmod 0600", st.st_mode & 07777);
	TRY(r_fstat(rf, &st));
	CHECK((st.st_mode & 07777) == 0600, "node B fstat mode %o after node A chmod 0600", st.st_mode & 07777);
	TRY(r_chmod("f", 0640));
	TRY(stat("f", &l));
	CHECK((l.st_mode & 07777) == 0640, "node A mode %o after node B chmod 0640", l.st_mode & 07777);
	TRY(utimensat(AT_FDCWD, "f", ts, 0));
	TRY(stat("f", &l));
	TRY(r_stat("f", &st));
	CHECK(!tscmp(l.st_atim, st.st_atim) && !tscmp(l.st_mtim, st.st_mtim),
	      "after node A set the times, node A sees " TSF "/" TSF ", node B " TSF "/" TSF,
	      TSA(l.st_atim), TSA(l.st_mtim), TSA(st.st_atim), TSA(st.st_mtim));
	TRY(r_utimens("f", t2));
	TRY(stat("f", &l));
	CHECK(l.st_atim.tv_sec == 1200000000 && l.st_mtim.tv_sec == 1300000000,
	      "node A sees atime " TSF " mtime " TSF " after node B set 1200000000/1300000000",
	      TSA(l.st_atim), TSA(l.st_mtim));
	if (geteuid() == 0) {
		TRY(chown("f", NOBODY, NOBODY2));
		TRY(r_stat("f", &st));
		CHECK(st.st_uid == NOBODY && st.st_gid == NOBODY2, "node B owner %u:%u after node A chown %d:%d",
		      st.st_uid, st.st_gid, NOBODY, NOBODY2);
	}
	TRY(stat("f", &l));
	TRY(r_stat("f", &st));
	if (tscmp(l.st_ctim, st.st_ctim))
		SOFT("nodes disagree on st_ctime: node A " TSF ", node B " TSF, TSA(l.st_ctim), TSA(st.st_ctim));
	DONE();
}

static int t_remote_mtime_coherence(void)
{
	struct stat a, b, la, lb;
	int rf, lf, rw;

	TRY(mkfile_c("f", 'a', 100));
	rf = TRY(r_open("f", O_RDONLY, 0));
	TRY(r_fstat(rf, &a));
	tsleep();
	lf = TRY(open("f", O_WRONLY));
	CHECK(pwrite(lf, "b", 1, 50) == 1, "node A pwrite: %s", en(errno));
	TRY(r_fstat(rf, &b));
	TS_NEWER(a, b, st_mtim, "node B fstat after node A's write");
	TS_NEWER(a, b, st_ctim, "node B fstat after node A's write");
	TRY(fstat(lf, &la));
	TRY(r_stat("f", &b));
	if (tscmp(la.st_mtim, b.st_mtim) || tscmp(la.st_ctim, b.st_ctim)) {
		TRY(fsync(lf));
		TRY(fstat(lf, &la));
		TRY(r_stat("f", &b));
		CHECK(!tscmp(la.st_mtim, b.st_mtim), "nodes disagree on st_mtime even after fsync: node A " TSF ", node B " TSF,
		      TSA(la.st_mtim), TSA(b.st_mtim));
		SOFT("nodes disagreed on st_mtime/st_ctime until node A called fsync");
	}
	tsleep();
	usleep(200000);
	TRY(fstat(lf, &lb));
	TRY(r_stat("f", &a));
	if (tscmp(la.st_mtim, lb.st_mtim) || tscmp(b.st_mtim, a.st_mtim))
		SOFT("st_mtime changed later without a write: node A " TSF " -> " TSF ", node B " TSF " -> " TSF,
		     TSA(la.st_mtim), TSA(lb.st_mtim), TSA(b.st_mtim), TSA(a.st_mtim));
	TRY(fstat(lf, &la));
	tsleep();
	rw = TRY(r_open("f", O_WRONLY, 0));
	CHECK(r_pwrite(rw, "c", 1, 60) == 1, "node B pwrite: %s", en(errno));
	TRY(fstat(lf, &lb));
	TS_NEWER_X(la, lb, st_mtim, "node A fstat after node B's write");
	TS_NEWER_X(la, lb, st_ctim, "node A fstat after node B's write");
	DONE();
}

static int t_remote_xattr_visible(void)
{
	char v[16];
	ssize_t k;

	TRY(mkfile("f", "x", 1));
	if (setxattr("f", "user.fp", "one", 3, 0)) {
		if (errno == ENOTSUP)
			SKIP("user xattrs not supported");
		FAIL("setxattr: %s", en(errno));
	}
	k = r_getxattr("f", "user.fp", v, sizeof(v));
	CHECK(k == 3 && !memcmp(v, "one", 3), "node B getxattr returned %zd (%s)", k, k < 0 ? en(errno) : "");
	TRY(setxattr("f", "user.fp", "two!", 4, 0));
	k = r_getxattr("f", "user.fp", v, sizeof(v));
	CHECK(k == 4 && !memcmp(v, "two!", 4), "node B sees the old value after node A changed the xattr");
	TRY(removexattr("f", "user.fp"));
	EXPECT_ERR(r_getxattr("f", "user.fp", v, sizeof(v)), ENODATA);
	TRY(r_setxattr("f", "user.r", "rem", 3, 0));
	k = getxattr("f", "user.r", v, sizeof(v));
	CHECK(k == 3 && !memcmp(v, "rem", 3), "node A getxattr of node B's xattr returned %zd", k);
	return R_PASS;
}

/* ------------------------------------------------------------ mmap */

static int t_remote_mmap_remote_write(void)
{
	size_t n = 2 * g_ps;
	char *buf = malloc(n), b[16], *p;
	int rf, id, lf;

	TRY(mkfile_c("f", 'a', n));
	rf = TRY(r_open("f", O_RDWR, 0));
	id = TRY(r_mmap(rf, n, 0, 0));
	CHECK(r_mread(id, 0, buf, n) == (ssize_t)n, "node B mapped read: %s", en(errno));
	lf = TRY(open("f", O_RDWR));
	CHECK(pwrite(lf, "LOCAL", 5, 100) == 5, "node A pwrite");
	CHECK(r_mread(id, 100, b, 5) == 5, "node B mapped read: %s", en(errno));
	if (memcmp(b, "LOCAL", 5)) {
		/* XBD 4.11: in storage after fsync; MS_INVALIDATE then refreshes the mapping */
		TRY(fsync(lf));
		TRY(r_msync(id, MS_ASYNC | MS_INVALIDATE));
		CHECK(r_mread(id, 100, b, 5) == 5, "node B mapped read: %s", en(errno));
		CHECK(!memcmp(b, "LOCAL", 5),
		      "node B's mapping still shows stale data after node A's write (also after node A's fsync and msync(MS_INVALIDATE))");
		SOFT("node B's mapping showed node A's write only after fsync and msync(MS_INVALIDATE) (POSIX allows this)");
	}
	memset(b, 'Z', 10);
	CHECK(pwrite(lf, b, 10, g_ps - 5) == 10, "node A pwrite");
	CHECK(r_mread(id, g_ps - 5, b, 10) == 10, "node B mapped read: %s", en(errno));
	if (first_not(b, 'Z', 10) >= 0) {
		TRY(fsync(lf));
		TRY(r_msync(id, MS_ASYNC | MS_INVALIDATE));
		CHECK(r_mread(id, g_ps - 5, b, 10) == 10 && first_not(b, 'Z', 10) < 0,
		      "node B's mapping stale across a page boundary after node A's write (also after fsync and msync(MS_INVALIDATE))");
		SOFT("node B's mapping needed fsync and msync(MS_INVALIDATE) for a write across a page boundary (POSIX allows this)");
	}
	p = mmap(NULL, n, PROT_READ, MAP_SHARED, lf, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(p[300] == 'a', "node A mapping");
	CHECK(r_pwrite(rf, "REMOTE", 6, 300) == 6, "node B pwrite: %s", en(errno));
	if (memcmp(p + 300, "REMOTE", 6)) {
		TRY(r_fsync(rf));
		msync(p, n, MS_ASYNC | MS_INVALIDATE);
		CHECK(!memcmp(p + 300, "REMOTE", 6),
		      "node A's mapping stale after node B's write (also after node B's fsync and msync(MS_INVALIDATE))");
		SOFT("node A's mapping showed node B's write only after fsync and msync(MS_INVALIDATE) (POSIX allows this)");
	}
	munmap(p, n);
	r_munmap(id);
	DONE();
}

static int t_remote_mmap_store_remote_read(void)
{
	size_t n = 2 * g_ps;
	char *buf = malloc(n), b[8], *p;
	int lf, rf, id, lw;

	TRY(mkfile_c("f", 'a', n));
	lf = TRY(open("f", O_RDONLY));
	CHECK(pread_full(lf, buf, n, 0) == (ssize_t)n, "node A read");
	rf = TRY(r_open("f", O_RDWR, 0));
	id = TRY(r_mmap(rf, n, 1, 0));
	CHECK(r_mwrite(id, 200, "STORE", 5) == 5, "node B mapped store: %s", en(errno));
	CHECK(pread(lf, b, 5, 200) == 5, "node A pread");
	if (memcmp(b, "STORE", 5)) {
		TRY(r_msync(id, MS_SYNC));
		CHECK(pread(lf, b, 5, 200) == 5 && !memcmp(b, "STORE", 5),
		      "node B's mmap store + msync(MS_SYNC) is not visible to node A's read()");
		SOFT("node B's mmap store became visible to node A only after msync (POSIX allows this)");
	}
	CHECK(r_mwrite(id, 300, "AGAIN", 5) == 5, "node B second mapped store: %s", en(errno));
	TRY(r_msync(id, MS_SYNC));
	CHECK(pread(lf, b, 5, 300) == 5 && !memcmp(b, "AGAIN", 5),
	      "node B's second store (after node A read the page) + msync is lost");
	CHECK(pread(lf, b, 5, 200) == 5 && !memcmp(b, "STORE", 5), "node B's first store disappeared");
	lw = TRY(open("f", O_RDWR));
	p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, lw, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	memcpy(p + g_ps + 10, "LSTORE", 6);
	CHECK(r_pread(rf, b, 6, g_ps + 10) == 6, "node B pread: %s", en(errno));
	if (memcmp(b, "LSTORE", 6)) {
		TRY(msync(p, n, MS_SYNC));
		CHECK(r_pread(rf, b, 6, g_ps + 10) == 6 && !memcmp(b, "LSTORE", 6),
		      "node A's mmap store + msync(MS_SYNC) is not visible to node B's read()");
		SOFT("node A's mmap store became visible to node B only after msync (POSIX allows this)");
	}
	DONE();
}

static int t_remote_mmap_both(void)
{
	unsigned char *model = calloc(1, g_ps), *view = malloc(g_ps);
	int lf, rf, id;
	char *p;

	TRY(mkfile_c("f", 0, g_ps));
	lf = TRY(open("f", O_RDWR));
	p = mmap(NULL, g_ps, PROT_READ | PROT_WRITE, MAP_SHARED, lf, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	rf = TRY(r_open("f", O_RDWR, 0));
	id = TRY(r_mmap(rf, g_ps, 1, 0));
	for (int i = 0; i < 32; i++) {
		bool b_stores = i & 1;
		size_t off = (i * 104) % (g_ps - 8);
		char w[9];
		long d;

		snprintf(w, sizeof(w), "%c%07d", 'A' + b_stores, i);
		if (b_stores) {
			CHECK(r_mwrite(id, off, w, 8) == 8, "node B mapped store: %s", en(errno));
			TRY(r_msync(id, MS_SYNC));
		} else {
			memcpy(p + off, w, 8);
			TRY(msync(p, g_ps, MS_SYNC));
		}
		memcpy(model + off, w, 8);
		if (b_stores)
			memcpy(view, p, g_ps);
		else
			CHECK(r_mread(id, 0, view, g_ps) == g_ps, "node B mapped read: %s", en(errno));
		d = memdiff(view, model, g_ps);
		if (d >= 0) {
			/* the store is in storage (msync(MS_SYNC)): MS_INVALIDATE must show it */
			if (b_stores) {
				msync(p, g_ps, MS_ASYNC | MS_INVALIDATE);
				memcpy(view, p, g_ps);
			} else {
				r_msync(id, MS_ASYNC | MS_INVALIDATE);
				CHECK(r_mread(id, 0, view, g_ps) == g_ps, "node B mapped read");
			}
			d = memdiff(view, model, g_ps);
			CHECK(d < 0, "round %d: node %c's mapping shows 0x%02x at %ld, want 0x%02x after node %c's store + msync (also after MS_INVALIDATE)",
			      i, b_stores ? 'A' : 'B', view[d], d, model[d], b_stores ? 'B' : 'A');
			if (!g_soft)
				SOFT("round %d: node %c's mapping needed msync(MS_INVALIDATE) to see node %c's store (POSIX allows this)",
				     i, b_stores ? 'A' : 'B', b_stores ? 'B' : 'A');
		}
	}
	CHECK(pread_full(lf, view, g_ps, 0) == g_ps && memdiff(view, model, g_ps) < 0, "node A read() content");
	CHECK(r_pread_full(rf, view, g_ps, 0) == g_ps && memdiff(view, model, g_ps) < 0, "node B read() content");
	DONE();
}

/* ------------------------------------------------------------ misc */

static int t_remote_dio(void)
{
	size_t al = g_ps > 4096 ? g_ps : 4096, n = 4 * al;
	char *b = malloc(n);
	int lf, rf;

	TRY(mkfile_c("f", 'a', n));
	lf = TRY(open("f", O_RDWR));
	CHECK(pread_full(lf, b, n, 0) == (ssize_t)n, "node A read");
	rf = r_open("f", O_RDWR | O_DIRECT, 0);
	if (rf < 0)
		SKIP("O_DIRECT open on node B: %s", en(errno));
	memset(b, 'b', al);
	if (r_pwrite(rf, b, al, al) != (ssize_t)al)
		SKIP("O_DIRECT write on node B: %s", en(errno));
	CHECK(pread_full(lf, b, n, 0) == (ssize_t)n, "node A read");
	CHECK(first_not(b + al, 'b', al) < 0, "node A's page cache is stale after node B's O_DIRECT write");
	memset(b, 'c', al);
	CHECK(pwrite(lf, b, al, 2 * al) == (ssize_t)al, "node A buffered write");
	CHECK(r_pread(rf, b, al, 2 * al) == (ssize_t)al, "node B O_DIRECT read: %s", en(errno));
	CHECK(first_not(b, 'c', al) < 0, "node B's O_DIRECT read misses node A's buffered write (dirty pages not flushed)");
	return R_PASS;
}

static int t_remote_fsx(void)
{
	return fsx_run(true);
}

/* ------------------------------------------------------------ coverage: extend, records, holes */

#define EX_N 300
#define EX_L 1000

/*
 * Both nodes write past the end of file at once, without O_APPEND: node A
 * the even records, node B the odd ones, each record beyond the other
 * node's last one.  The size must end at the last byte written by either,
 * and no record may be lost to the other node's idea of the size.
 */
static int t_remote_extend_concurrent(void)
{
	long seq, n[2], behind[2];
	int64_t v[16];
	off_t want;
	char *b, *w;
	int lf, rf;

	close(TRY(open("f", O_CREAT | O_WRONLY | O_TRUNC, 0644)));
	lf = TRY(open("f", O_RDWR));
	rf = TRY(r_open("f", O_RDWR, 0));
	seq = r_extend_loop_send(rf, EX_L, 1, EX_N, 'B');
	CHECK(seq >= 0, "send: %s", en(errno));
	n[0] = extend_run(lf, EX_L, 0, EX_N, 'A', r_running, &seq, &behind[0]);
	n[1] = r_wait(seq, v);
	behind[1] = v[0];
	CHECK(n[0] >= EX_N, "node A write loop: %s", loop_err(n[0]));
	CHECK(n[1] == EX_N, "node B write loop: %s", loop_err(n[1]));
	want = (2 * n[0] - 1) * (off_t)EX_L;
	if (2 * n[1] * (off_t)EX_L > want)
		want = 2 * n[1] * (off_t)EX_L;
	b = amalloc(want + EX_L);
	w = malloc(EX_L);
	for (int node = 0; node < 2; node++) {
		struct stat st;
		ssize_t k;

		TRY(node ? r_fstat(rf, &st) : fstat(lf, &st));
		CHECK(st.st_size == want, "node %c sees size %lld after both nodes wrote past the end of file, want %lld (the last byte written): a write's new size was undone by the other node's",
		      "AB"[node], (long long)st.st_size, (long long)want);
		k = node ? r_pread_full(rf, b, want + EX_L, 0) : pread_full(lf, b, want + EX_L, 0);
		CHECK(k == want, "node %c reads %zd bytes, want %lld", "AB"[node], k, (long long)want);
		for (off_t s = 0; s < want / EX_L; s++) {
			int who = s & 1;
			long rec = s / 2;
			const char *p = b + s * EX_L;

			if (rec < n[who]) {
				ext_record(w, EX_L, "AB"[who], rec);
				CHECK(!memcmp(p, w, EX_L), "node %c: record %ld of node %c at %lld does not hold what node %c wrote (\"%.12s\"): a write past the end of file was lost",
				      "AB"[node], rec, "AB"[who], (long long)(s * EX_L), "AB"[who], p);
			} else {
				CHECK(first_not(p, 0, EX_L) < 0, "node %c: bytes at %lld, which nobody wrote, are not zero",
				      "AB"[node], (long long)(s * EX_L));
			}
		}
	}
	if (!behind[0] || !behind[1])
		SOFT("node %c never found the file already past its next record: the nodes did not write past each other's end of file, so the race was not tested",
		     behind[0] ? 'B' : 'A');
	addmsg("node A %ld, node B %ld records of %d bytes, size %lld; overtaken: node A %ld, node B %ld times", n[0],
	       n[1], EX_L, (long long)want, behind[0], behind[1]);
	DONE();
}

#define RC_N 400
#define RC_L 100

/*
 * Neighbouring records in one page: each node locks only its own record and
 * keeps a counter in it.  Only that node writes the record, so it must
 * always find its own last value there: a node that writes back the whole
 * page or block with a stale copy of the other's record fails.
 */
static int record_locks(int kind, const char *kn)
{
	char b[2 * RC_L];
	long seq, n[2], bad[2], seen[2];
	int64_t v[16];

	rec_fill(b, RC_L, 'A', 0);
	rec_fill(b + RC_L, RC_L, 'B', 0);
	TRY(mkfile("r", b, sizeof(b)));
	seq = r_record_loop_send("r", RC_L, 0, RC_L, RC_N, kind, 'B');
	CHECK(seq >= 0, "send: %s", en(errno));
	n[0] = record_run("r", 0, RC_L, RC_L, RC_N, kind, 'A', r_running, &seq, &bad[0], &seen[0]);
	n[1] = r_wait(seq, v);
	bad[1] = v[0];
	seen[1] = v[1];
	if (kind && (n[0] == -EINVAL || n[1] == -EINVAL)) {
		addmsg("%s locks not supported; ", kn);
		return R_SKIP;
	}
	CHECK(n[0] >= RC_N, "node A %s record loop: %s", kn, loop_err(n[0]));
	CHECK(n[1] == RC_N, "node B %s record loop: %s", kn, loop_err(n[1]));
	for (int i = 0; i < 2; i++)
		CHECK(bad[i] < 0, "%s locks: in round %ld node %c's record [%d,%d), which only node %c writes under its lock, did not hold node %c's last value: the other node's write of the neighbouring record in the same page brought back stale data",
		      kn, bad[i], "AB"[i], i * RC_L, (i + 1) * RC_L, "AB"[i], "AB"[i]);
	for (int node = 0; node < 2; node++) {
		int f = node ? r_open("r", O_RDONLY, 0) : open("r", O_RDONLY);
		ssize_t k;

		CHECK(f >= 0, "node %c open: %s", "AB"[node], en(errno));
		k = node ? r_pread_full(f, b, sizeof(b), 0) : pread_full(f, b, sizeof(b), 0);
		node ? r_close(f) : close(f);
		CHECK(k == (ssize_t)sizeof(b), "node %c reads %zd bytes", "AB"[node], k);
		for (int i = 0; i < 2; i++)
			CHECK(!record_check(b + i * RC_L, RC_L, "AB"[i], n[i]),
			      "%s locks: after both loops node %c reads \"%.12s\" in node %c's record, want %ld", kn,
			      "AB"[node], b + i * RC_L, "AB"[i], n[i]);
	}
	if (!seen[0] || !seen[1])
		SOFT("%s locks: node %c never saw the other node's record change between its rounds: the nodes' rounds did not overlap; ",
		     kn, seen[0] ? 'B' : 'A');
	addmsg("%s: node A %ld, node B %ld rounds, each saw the other's record change %ld and %ld times; ", kn, n[0],
	       n[1], seen[0], seen[1]);
	return R_PASS;
}

static int t_remote_record_locks(void)
{
	int r = record_locks(0, "process-owned");

	if (r != R_PASS)
		return r;
	r = record_locks(1, "OFD");
	if (r == R_FAIL)
		return r;
	if (r == R_SKIP)
		SOFT("OFD-owned locks (POSIX.1-2024) not supported: only process-owned locks were tested (lock.ofd fails this)");
	DONE();
}

/* the extents node A wrote: a SEEK_HOLE result must not lie inside one */
struct ext { off_t s, e; };

static bool in_data(const struct ext *x, int n, off_t o)
{
	for (int i = 0; i < n; i++)
		if (o >= x[i].s && o < x[i].e)
			return true;
	return false;
}

/* the first data byte at or after o, or -1 */
static off_t next_data(const struct ext *x, int n, off_t o)
{
	off_t best = -1;

	for (int i = 0; i < n; i++)
		if (x[i].e > o && (best < 0 || (x[i].s > o ? x[i].s : o) < best))
			best = x[i].s > o ? x[i].s : o;
	return best;
}

/*
 * Node "seeker" asks SEEK_DATA and SEEK_HOLE from o: data may be reported
 * where there are zeros, a hole never where data is, and no data may be
 * skipped.  At or past the size both fail with ENXIO.
 */
static int seek_check(bool remote, int fd, const struct ext *x, int n, off_t size, off_t o, const char *when)
{
	char nd = remote ? 'B' : 'A';
	off_t want = next_data(x, n, o), d, h;

	errno = 0;
	d = remote ? r_lseek(fd, o, SEEK_DATA) : lseek(fd, o, SEEK_DATA);
	if (o >= size || want < 0) {
		if (o >= size)
			CHECK(d == -1 && errno == ENXIO, "%s: node %c's lseek(%lld, SEEK_DATA) at or past the size %lld returned %lld (%s), want ENXIO",
			      when, nd, (long long)o, (long long)size, (long long)d, en(errno));
		else
			CHECK((d == -1 && errno == ENXIO) || (d >= o && d < size), "%s: node %c's lseek(%lld, SEEK_DATA) with only zeros up to the size %lld returned %lld (%s), want ENXIO or an offset of those zeros",
			      when, nd, (long long)o, (long long)size, (long long)d, en(errno));
	} else {
		CHECK(d >= o && d <= want, "%s: node %c's lseek(%lld, SEEK_DATA) returned %lld (%s): node A's data at %lld comes first",
		      when, nd, (long long)o, (long long)d, d < 0 ? en(errno) : "skips it", (long long)want);
	}
	errno = 0;
	h = remote ? r_lseek(fd, o, SEEK_HOLE) : lseek(fd, o, SEEK_HOLE);
	if (o >= size)
		CHECK(h == -1 && errno == ENXIO, "%s: node %c's lseek(%lld, SEEK_HOLE) at or past the size %lld returned %lld (%s), want ENXIO",
		      when, nd, (long long)o, (long long)size, (long long)h, en(errno));
	else
		CHECK(h >= o && h <= size && !in_data(x, n, h), "%s: node %c's lseek(%lld, SEEK_HOLE) returned %lld (%s): %s",
		      when, nd, (long long)o, (long long)h, h < 0 ? en(errno) : "",
		      h < 0 ? "want an offset" : h > size ? "past the size" : "that byte holds data node A wrote");
	return R_PASS;
}

#define SK_C (64 << 10)
#define SK_H (1 << 20)
#define SK_SIZE (2 << 20)

static int seek_all(bool remote, int fd, const struct ext *x, int n, off_t size, const char *when)
{
	const off_t at[] = { 0, SK_C - 1, SK_C, SK_C + 1, 512 << 10, SK_H - 1, SK_H, SK_H + SK_C, 1536 << 10,
			     size - 1, size };

	for (unsigned i = 0; i < ARRAY_SIZE(at); i++)
		if (seek_check(remote, fd, x, n, size, at[i], when) != R_PASS)
			return R_FAIL;
	return R_PASS;
}

static int t_remote_seek_data(void)
{
	struct ext x[4] = { { 0, SK_C }, { SK_H, SK_H + SK_C } };
	char *b = malloc(SK_C), *z = calloc(1, SK_C);
	int fd, rf, n = 2;

	memset(b, 'd', SK_C);
	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	TRY(pwrite(fd, b, SK_C, 0));
	TRY(pwrite(fd, b, SK_C, SK_H));
	TRY(ftruncate(fd, SK_SIZE));
	if (lseek(fd, 0, SEEK_DATA) < 0 && errno == EINVAL)
		SKIP("SEEK_DATA not supported on node A");
	rf = TRY(r_open("f", O_RDWR, 0));
	if (r_lseek(rf, 0, SEEK_DATA) < 0 && errno == EINVAL)
		SKIP("SEEK_DATA not supported on node B");
	if (seek_all(true, rf, x, n, SK_SIZE, "after node A wrote [0,64K) and [1M,+64K) of a 2M file") != R_PASS)
		return R_FAIL;

	/* node B asked already: node A's new data in the first hole must show */
	TRY(pwrite(fd, b, 4096, 512 << 10));
	x[n++] = (struct ext){ 512 << 10, (512 << 10) + 4096 };
	if (seek_all(true, rf, x, n, SK_SIZE, "after node A wrote [512K,+4K) into the hole node B had seen") != R_PASS)
		return R_FAIL;

	/* a truncate down and up on node A makes [1M,2M) zeros again */
	TRY(ftruncate(fd, SK_H));
	TRY(ftruncate(fd, SK_SIZE));
	n = 2;
	x[1] = x[2];
	CHECK(r_pread_full(rf, b, SK_C, SK_H) == SK_C && !memcmp(b, z, SK_C),
	      "after node A truncated the file to 1M and back to 2M, node B reads data at [1M,+64K), want zeros");
	if (seek_all(true, rf, x, n, SK_SIZE, "after node A truncated to 1M and back to 2M") != R_PASS)
		return R_FAIL;

	/* the other way round: node B writes, node A seeks */
	memset(b, 'e', 4096);
	CHECK(r_pwrite(rf, b, 4096, 1536 << 10) == 4096, "node B pwrite: %s", en(errno));
	x[n++] = (struct ext){ 1536 << 10, (1536 << 10) + 4096 };
	if (seek_all(false, fd, x, n, SK_SIZE, "after node B wrote [1536K,+4K)") != R_PASS)
		return R_FAIL;
	return R_PASS;
}

/* ------------------------------------------------------------ coverage: directories, permissions */

#define DS_N 1000
#define DS_PAD "-padding-so-the-entries-need-several-getdents-calls"

static void ds_name(char *b, size_t l, char c, int i)
{
	snprintf(b, l, "%c%04d" DS_PAD, c, i);
}

/* names in one pass of node B's stream: index i of o/n names, 0 not seen */
struct ds_seen { int o[DS_N], n[DS_N], dot, dotdot, late, other; char first_other[64]; };

static int ds_pass(int id, int max, struct ds_seen *s)
{
	struct rdent *de;
	int k = r_readdir_next(id, max, &de);

	for (int i = 0; i < k; i++) {
		const char *nm = de[i].name;
		int idx = atoi(nm + 1);

		if (!strcmp(nm, "."))
			s->dot++;
		else if (!strcmp(nm, ".."))
			s->dotdot++;
		else if (!strcmp(nm, "late"))
			s->late++;
		else if ((nm[0] == 'o' || nm[0] == 'n') && idx >= 0 && idx < DS_N)
			(nm[0] == 'o' ? s->o : s->n)[idx]++;
		else if (!s->other++)
			snprintf(s->first_other, sizeof(s->first_other), "%s", nm);
	}
	free(de);
	return k;
}

static int ds_rest(int id, struct ds_seen *s)
{
	int k;

	while ((k = ds_pass(id, 256, s)) > 0)
		;
	return k;
}

/*
 * A directory stream held open on node B while node A changes the
 * directory.  The entries that stay must come exactly once in that pass;
 * after rewinddir() the stream must show the directory as it is now.
 */
static int t_remote_readdir_stream(void)
{
	struct ds_seen s;
	char nm[128], p[160];
	int id, k;

	TRY(mkdir("d", 0755));
	for (int i = 0; i < DS_N; i++) {
		ds_name(nm, sizeof(nm), 'o', i);
		snprintf(p, sizeof(p), "d/%s", nm);
		TRY(mkfile(p, "", 0));
	}
	id = r_opendir("d");
	CHECK(id >= 0, "node B opendir: %s", en(errno));
	memset(&s, 0, sizeof(s));
	k = ds_pass(id, DS_N / 4, &s);
	CHECK(k == DS_N / 4, "node B's first readdir()s returned %d entries, want %d", k, DS_N / 4);

	/* node A removes the first half of the names and adds as many new ones */
	for (int i = 0; i < DS_N / 2; i++) {
		ds_name(nm, sizeof(nm), 'o', i);
		snprintf(p, sizeof(p), "d/%s", nm);
		TRY(unlink(p));
		ds_name(nm, sizeof(nm), 'n', i);
		snprintf(p, sizeof(p), "d/%s", nm);
		TRY(mkfile(p, "", 0));
	}
	CHECK(ds_rest(id, &s) == 0, "node B readdir: %s", en(errno));
	for (int i = DS_N / 2; i < DS_N; i++) {
		ds_name(nm, sizeof(nm), 'o', i);
		CHECK(s.o[i], "node B's readdir() pass, during which node A changed other names, skipped %.5s..., which was in the directory all along",
		      nm);
		if (s.o[i] > 1)
			SOFT("node B's readdir() pass returned %.5s... %d times while node A changed other names", nm, s.o[i]);
	}
	CHECK(s.dot <= 1 && s.dotdot <= 1, "node B's readdir() pass returned . %d and .. %d times, want once", s.dot,
	      s.dotdot);

	/* rewinddir(): the stream shows the directory as it is now */
	for (int round = 0; round < 2; round++) {
		if (round) {	/* once more, after node B read the whole directory */
			TRY(mkfile("d/late", "", 0));
			ds_name(nm, sizeof(nm), 'o', DS_N / 2);
			snprintf(p, sizeof(p), "d/%s", nm);
			TRY(unlink(p));
		}
		CHECK(!r_rewinddir(id), "node B rewinddir: %s", en(errno));
		memset(&s, 0, sizeof(s));
		CHECK(ds_rest(id, &s) == 0, "node B readdir after rewinddir: %s", en(errno));
		for (int i = 0; i < DS_N; i++) {
			bool gone = i < DS_N / 2 || (round && i == DS_N / 2);

			ds_name(nm, sizeof(nm), 'o', i);
			CHECK(!gone || !s.o[i], "after rewinddir() node B's stream still lists %.5s..., which node A had removed: rewinddir() must show the directory's current state",
			      nm);
			CHECK(gone || s.o[i] == 1, "after rewinddir() node B's stream lists %.5s... %d times, want once",
			      nm, s.o[i]);
			ds_name(nm, sizeof(nm), 'n', i);
			CHECK(i >= DS_N / 2 || s.n[i] == 1, "after rewinddir() node B's stream lists %.5s..., which node A had created, %d times, want once",
			      nm, s.n[i]);
		}
		CHECK(!round || s.late == 1, "after rewinddir() node B's stream lists \"late\", which node A created after node B read the whole directory, %d times, want once",
		      s.late);
		CHECK(!s.other, "after rewinddir() node B's stream lists %d names nobody created, the first \"%s\"", s.other,
		      s.first_other);
		CHECK(s.dot <= 1 && s.dotdot <= 1, "after rewinddir() node B's stream lists . %d and .. %d times, want once",
		      s.dot, s.dotdot);
	}
	r_closedir(id);
	DONE();
}

/* the removed directory held through ld: no new entries, an empty stream */
static int rmdir_held_local(DIR *ld, const char *who)
{
	struct dirent *de;
	struct stat st;
	int f;

	f = openat(dirfd(ld), "new", O_CREAT | O_EXCL | O_WRONLY, 0644);
	CHECK(f < 0, "node A created an entry in the directory %s removed (rmdir: no new entries may be created)",
	      who);
	rewinddir(ld);
	errno = 0;
	de = readdir(ld);
	CHECK(!de, "after %s removed the directory node A held open, readdir() after rewinddir() returns \"%s\" (rmdir: dot and dot-dot are removed before rmdir() returns)",
	      who, de->d_name);
	CHECK(!fstat(dirfd(ld), &st), "fstat of the directory node A holds open, which %s removed: %s", who,
	      en(errno));
	return R_PASS;
}

static int rmdir_cwd(void *arg)
{
	DIR *d;

	(void)arg;
	TRY(chdir("c"));
	if (r_rmdir("c")) {	/* g_rdir is the test directory: "c" is the same one */
		CHECK(errno == EBUSY, "node B rmdir of node A's working directory: %s", en(errno));
		SOFT("node B's rmdir of node A's working directory failed with EBUSY (allowed: unspecified); a removed working directory was not tested");
		DONE();
	}
	d = opendir(".");
	CHECK(d, "opendir of node A's working directory, which node B removed: %s", en(errno));
	return rmdir_held_local(d, "node B (node A's working directory)");
}

static int t_remote_rmdir_open(void)
{
	struct rdent *de;
	struct stat st;
	DIR *ld;
	int id, k;

	/* node B holds it open, node A removes it */
	TRY(mkdir("d", 0755));
	id = r_opendir("d");
	CHECK(id >= 0, "node B opendir: %s", en(errno));
	CHECK(r_readdir_next(id, 16, &de) >= 0, "node B readdir: %s", en(errno));
	free(de);
	if (rmdir("d")) {
		CHECK(errno == EBUSY, "node A rmdir of the empty directory node B holds open: %s", en(errno));
		SOFT("node A's rmdir of the directory node B holds open failed with EBUSY (allowed)");
		r_closedir(id);
		goto held_by_a;
	}
	k = r_dir_creat(id, "new");
	CHECK(k < 0, "node B created an entry in the directory node A removed (rmdir: no new entries may be created)");
	CHECK(!r_rewinddir(id), "node B rewinddir: %s", en(errno));
	k = r_readdir_next(id, 16, &de);
	CHECK(k <= 0, "after node A removed the directory node B holds open, node B's readdir() after rewinddir() returns \"%s\" (rmdir: dot and dot-dot are removed before rmdir() returns)",
	      de[0].name);
	free(de);
	CHECK(!r_dir_fstat(id, &st), "fstat of the directory node B holds open, which node A removed: %s (it is not removed until the last reference is closed)",
	      en(errno));
	CHECK(!r_closedir(id), "node B closedir: %s", en(errno));
	EXPECT_ERR(stat("d", &st), ENOENT);

	/* node A holds it open, node B removes it */
held_by_a:
	TRY(mkdir("e", 0755));
	ld = opendir("e");
	CHECK(ld, "opendir: %s", en(errno));
	while (readdir(ld))
		;
	if (r_rmdir("e")) {
		CHECK(errno == EBUSY, "node B rmdir of the empty directory node A holds open: %s", en(errno));
		SOFT("node B's rmdir of the directory node A holds open failed with EBUSY (allowed)");
	} else if (rmdir_held_local(ld, "node B") != R_PASS) {
		return R_FAIL;
	}
	closedir(ld);

	/* node A has it as its working directory, node B removes it */
	TRY(mkdir("c", 0755));
	if (in_child(rmdir_cwd, NULL) != R_PASS)
		return R_FAIL;
	DONE();
}

/* node B's checker: an unprivileged process, its uid in *uid; 0 node B itself, else its sub-process */
static int perm_checker(uid_t *uid)
{
	struct stat st;
	int sub;

	*uid = g_peer_id.euid;
	if (*uid)
		return 0;
	sub = r_fork(false);
	if (sub <= 0)
		return -1;
	r_on(sub);
	if (r_setid(NOBODY, NOBODY) || r_stat(".", &st)) {
		r_on(0);
		r_kill(sub, SIGKILL);
		return -1;
	}
	*uid = NOBODY;
	return sub;
}

/*
 * Permissions set on node A are enforced on node B, not just shown by
 * stat: at open, by access(), and set-id bits cleared by node B's chown.
 * A descriptor opened before the chmod keeps working.
 */
static int t_remote_perm_enforced(void)
{
	struct stat st;
	uid_t cu;
	int sub, rf, r = R_PASS;

	TRY(mkfile("f", "data", 4));
	TRY(chmod("f", 0666));
	sub = perm_checker(&cu);
	if (sub < 0)
		SKIP("node B runs as root and uid %d cannot use the test directory there (mount with allow_other)", NOBODY);
	if (!geteuid())
		TRY(chown("f", cu, NOBODY));

#define PCHK(c, ...) do { if (!(c)) { setmsg(__VA_ARGS__); r = R_FAIL; goto out; } } while (0)
#define PDENIED(x, what) do {						\
	errno = 0;							\
	int _k = (x);							\
	PCHK(_k < 0 && errno == EACCES, "after node A's chmod %s node B's %s %s (%s), want EACCES", \
	     what, #x, _k < 0 ? "failed" : "succeeded", en(errno));	\
	if (_k >= 0 && strstr(#x, "open"))				\
		r_close(_k);						\
} while (0)
	rf = r_open("f", O_RDWR, 0);
	PCHK(rf >= 0, "node B open O_RDWR of a 0666 file: %s", en(errno));
	TRY(chmod("f", 0));
	PDENIED(r_open("f", O_RDONLY, 0), "0");
	PDENIED(r_open("f", O_WRONLY, 0), "0");
	PDENIED(r_access("f", R_OK), "0");
	PCHK(r_pwrite(rf, "X", 1, 0) == 1, "after node A's chmod 0 node B cannot write through a descriptor it opened before: %s (permissions are checked at open)",
	     en(errno));
	r_close(rf);
	TRY(chmod("f", 0444));
	PDENIED(r_open("f", O_WRONLY, 0), "0444");
	PDENIED(r_access("f", W_OK), "0444");
	rf = r_open("f", O_RDONLY, 0);
	PCHK(rf >= 0, "after node A's chmod 0444 node B cannot open it for reading: %s", en(errno));
	r_close(rf);
	TRY(chmod("f", 0666));
	PDENIED(r_access("f", X_OK), "0666");
	TRY(chmod("f", 0777));
	PCHK(!r_access("f", X_OK), "after node A's chmod 0777 node B's access(X_OK) fails: %s", en(errno));

	/* set-id bits: node B's chown by the unprivileged owner clears them */
	TRY(stat("f", &st));
	if (st.st_uid != cu) {
		addmsg("set-id check skipped: node B's uid %u does not own the file (uid %u)", (unsigned)cu,
		       (unsigned)st.st_uid);
		goto out;
	}
	TRY(chmod("f", 06755));
	TRY(stat("f", &st));
	PCHK(st.st_mode & S_ISUID, "chmod 06755 on node A left mode 0%o", st.st_mode & 07777);
	PCHK(!r_chown("f", -1, -1), "node B's chown(-1, -1) by the owner: %s", en(errno));
	TRY(stat("f", &st));
	PCHK(!(st.st_mode & (S_ISUID | S_ISGID)), "after node B's chown() by the unprivileged owner node A sees mode 0%o: S_ISUID and S_ISGID of an executable regular file shall be cleared",
	     st.st_mode & 07777);
out:
	if (sub > 0) {
		r_on(0);
		r_kill(sub, SIGKILL);
	}
#undef PCHK
#undef PDENIED
	if (r != R_PASS)
		return r;
	DONE();
}

/* ------------------------------------------------------------ table */

#define F(x) "functions/" x ".html"
#define XSH2 "functions/V2_chap02.html"

const struct test remote_tests[] = {
	{ "remote.sanity", t_remote_sanity, T_REMOTE, "XSH open(), write(), read()", F("open"),
	  "A file created and written on one node can be opened and read on the other." },
	{ "remote.write_read", t_remote_write_read, T_REMOTE, "XSH write() DESCRIPTION; XBD File System Cache", F("write"),
	  "After write() returns, a read from any node returns the new data; no close or fsync needed." },
	{ "remote.cached_overwrite", t_remote_cached_overwrite, T_REMOTE, "XSH write() DESCRIPTION; XBD File System Cache", F("write"),
	  "A node that cached the file sees each small overwrite done on the other node as soon as it returned." },
	{ "remote.same_page_pingpong", t_remote_same_page_pingpong, T_REMOTE, "XSH write() DESCRIPTION; XBD File System Cache", F("write"),
	  "Both nodes write different bytes of one page in turn; neither loses the other's bytes (no stale page merge)." },
	{ "remote.extend_size", t_remote_extend_size, T_REMOTE, "XSH write(), fstat(); XBD <sys/stat.h> st_size", F("write"),
	  "Once a write past EOF returned on one node, st_size and reads on the other node reflect the new size." },
	{ "remote.truncate_down", t_remote_truncate_down, T_REMOTE, "XSH ftruncate()", F("ftruncate"),
	  "A truncate on one node is seen by the other at once: no data past the new EOF, zeros after re-extension." },
	{ "remote.truncate_mmap", t_remote_truncate_mmap, T_REMOTE, "XSH mmap() [SIGBUS], ftruncate()", F("ftruncate"),
	  "After a remote truncate, pages beyond EOF in an existing mapping raise SIGBUS; the EOF page tail is zero "
	  "(in a new mapping at the latest: unspecified for the old one)." },
	{ "remote.truncate_vs_dirty", t_remote_truncate_vs_dirty, T_REMOTE, "XSH ftruncate(), write(); XBD File System Cache", F("ftruncate"),
	  "A write that returned before a truncate on the other node never reappears (no late writeback of dirty pages)." },
	{ "remote.write_after_truncate", t_remote_write_after_truncate, T_REMOTE, "XSH ftruncate(), write()", F("ftruncate"),
	  "After a truncate on one node, a write past EOF on the other leaves the gap zero on both nodes." },
	{ "remote.open_trunc", t_remote_open_trunc, T_REMOTE, "XSH open() O_TRUNC", F("open"),
	  "O_TRUNC plus a short write on one node: the other node sees exactly the new content." },
	{ "remote.append_sequential", t_remote_append_sequential, T_REMOTE, "XSH write() O_APPEND", F("write"),
	  "Alternating O_APPEND writes from two nodes each land at the then current end of file." },
	{ "remote.append_concurrent", t_remote_append_concurrent, T_REMOTE, "XSH write() O_APPEND", F("write"),
	  "Concurrent O_APPEND writers on two nodes never overwrite or tear each other's records." },
	{ "remote.block_interleave", t_remote_block_interleave, T_REMOTE, "XSH write(); XSH 2.9.7; XBD File System Cache", F("write"),
	  "Concurrent writes from two nodes to interleaved sub-page and page blocks: every block holds its writer's last data." },
	{ "remote.same_range_concurrent", t_remote_same_range_concurrent, T_REMOTE, "XSH 2.9.7 Thread Interactions with File Operations", XSH2,
	  "Writes are atomic: two nodes writing one range concurrently leave one writer's data, not a mix." },
	{ "remote.read_torn", t_remote_read_torn, T_REMOTE, "XSH 2.9.7 Thread Interactions with File Operations", XSH2,
	  "A read on one node never returns parts of two different writes done on the other node." },
	{ "remote.create_visible", t_remote_create_visible, T_REMOTE, "XSH open() O_CREAT, mkdir(), readdir(); XBD File System Cache, Directory Operations", F("open"),
	  "A name created on one node is found at once on the other, even right after a failed lookup there." },
	{ "remote.unlink_visible", t_remote_unlink_visible, T_REMOTE, "XSH unlink()", F("unlink"),
	  "A name removed on one node is gone on the other; a recreated name refers to the new file." },
	{ "remote.unlink_open", t_remote_unlink_open, T_REMOTE, "XSH unlink(), close()", F("unlink"),
	  "A file unlinked on one node stays readable and writable through fds open on the other node (no ESTALE)." },
	{ "remote.rename_visible", t_remote_rename_visible, T_REMOTE, "XSH rename()", F("rename"),
	  "Renames on one node are seen on the other; open fds keep referring to their file." },
	{ "remote.rename_atomic", t_remote_rename_atomic, T_REMOTE, "XSH rename() DESCRIPTION", F("rename"),
	  "While one node renames files over a target, the target stays visible to the other node: opens never fail with ENOENT." },
	{ "remote.dir_ops", t_remote_dir_ops, T_REMOTE, "XSH mkdir(), rmdir()", F("rmdir"),
	  "rmdir on one node fails while the other node's file is in the directory and works once it is gone." },
	{ "remote.readdir_coherence", t_remote_readdir_coherence, T_REMOTE, "XSH readdir(), opendir(); XBD File System Cache, Directory Operations", F("readdir"),
	  "A directory opened after changes on the other node lists exactly the current entries." },
	{ "remote.excl_race", t_remote_excl_race, T_REMOTE, "XSH open() O_EXCL, mkdir() [EEXIST]; XBD Directory Operations", F("open"),
	  "O_CREAT|O_EXCL and mkdir are atomic: when both nodes race for one name exactly one wins." },
	{ "remote.link_count", t_remote_link_count, T_REMOTE, "XSH link(), unlink(), fstat()", F("link"),
	  "st_nlink changes on one node are seen by stat and fstat on the other." },
	{ "remote.symlink_visible", t_remote_symlink_visible, T_REMOTE, "XSH symlink(), readlink()", F("readlink"),
	  "Symlinks created or replaced on one node read back correctly on the other." },
	{ "remote.ino_consistent", t_remote_ino_consistent, T_REMOTE, "XBD <sys/stat.h> st_ino", "basedefs/sys_stat.h.html",
	  "The same file has the same type on both nodes; a different st_ino is a WARN (file identity is st_dev with st_ino, per system)." },
	{ "remote.attr_visible", t_remote_attr_visible, T_REMOTE, "XSH chmod(), chown(), utimensat()", F("chmod"),
	  "Mode, owner and times set on one node are seen exactly on the other." },
	{ "remote.mtime_coherence", t_remote_mtime_coherence, T_REMOTE, "XSH write(); XBD File System Cache, File Times Update", "basedefs/V1_chap04.html",
	  "A write on one node marks st_mtime/st_ctime as seen from the other; both nodes report the same times." },
	{ "remote.xattr_visible", t_remote_xattr_visible, T_REMOTE | T_LINUX, "xattr(7)", "man7/xattr.7.html",
	  "Extended attributes set, changed or removed on one node are seen on the other." },
	{ "remote.mmap_remote_write", t_remote_mmap_remote_write, T_REMOTE,
	  "XSH mmap() MAP_SHARED, msync() MS_INVALIDATE; XBD 4.11", F("msync"),
	  "A write() on one node shows up in the other node's existing mapping (after the writer's fsync and "
	  "msync(MS_INVALIDATE) at the latest)." },
	{ "remote.mmap_store_remote_read", t_remote_mmap_store_remote_read, T_REMOTE, "XSH msync()", F("msync"),
	  "A mapped store on one node is visible to read() on the other after msync(MS_SYNC), also on the second round." },
	{ "remote.mmap_both", t_remote_mmap_both, T_REMOTE, "XSH mmap() MAP_SHARED, msync()", F("msync"),
	  "Both nodes map one page and store in turn; each sees the other's stores after msync." },
	{ "remote.dio", t_remote_dio, T_REMOTE | T_LINUX, "open(2) O_DIRECT", "man2/open.2.html",
	  "O_DIRECT on one node and buffered I/O on the other see each other's data." },
	{ "remote.fsx", t_remote_fsx, T_REMOTE, "XSH read(), write(), ftruncate(), mmap(), msync()", F("write"),
	  "Random operations, each on a random node, always match one model of the file." },
	{ "remote.extend_concurrent", t_remote_extend_concurrent, T_REMOTE, "XSH write() DESCRIPTION, read(); XSH 2.9.7", F("write"),
	  "Both nodes write past the end of file at once without O_APPEND: the size ends at the last byte either wrote and no record is lost." },
	{ "remote.record_locks", t_remote_record_locks, T_REMOTE, "XSH write() DESCRIPTION; XBD File System Cache; fcntl() F_SETLKW, F_OFD_SETLKW", F("write"),
	  "Each node locks and rewrites only its own record of one page; neither ever finds a stale copy of its record (process-owned and OFD locks)." },
	{ "remote.seek_data", t_remote_seek_data, T_REMOTE, "XSH lseek() SEEK_DATA, SEEK_HOLE [ENXIO]", F("lseek"),
	  "SEEK_DATA never skips and SEEK_HOLE never lands in data the other node wrote, also after more writes and a truncate; at the size both fail with ENXIO." },
	{ "remote.readdir_stream", t_remote_readdir_stream, T_REMOTE, "XSH readdir(), rewinddir()", F("rewinddir"),
	  "A stream held open on one node keeps the entries the other node did not touch; after rewinddir() it shows the current directory." },
	{ "remote.rmdir_open", t_remote_rmdir_open, T_REMOTE, "XSH rmdir() DESCRIPTION", F("rmdir"),
	  "A directory removed while the other node holds it open or as its working directory takes no new entries and lists nothing, not even dot and dot-dot." },
	{ "remote.perm_enforced", t_remote_perm_enforced, T_REMOTE, "XSH open() [EACCES], access(), chown()", F("chown"),
	  "Modes set on one node are enforced by open() and access() on the other, an open descriptor keeps working, and the other node's chown() clears set-id bits." },
};

const int n_remote_tests = ARRAY_SIZE(remote_tests);
