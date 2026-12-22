// SPDX-License-Identifier: GPL-2.0
/*
 * Two-node checks.  Node A is this process on DIR, node B is the peer on its
 * own mount of the same directory.  Every call on B returns before the next
 * call on A starts (unless a test runs both sides concurrently), so POSIX
 * gives one answer: the one a single system would give.  A distributed fs
 * must make the second node see the first node's completed operation.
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
	CHECK(first_not(b, 0, g_ps - cut) < 0, "node B's mapping shows stale bytes beyond the EOF node A set");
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
	CHECK(first_not(p + cut, 0, g_ps - cut) < 0, "node A's mapping shows stale bytes beyond the EOF node B set");
	return R_PASS;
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

static int t_remote_append_concurrent(void)
{
	struct stat st;
	long seq, lr, rr;
	int lf, rf, r;

	close(TRY(open("f", O_CREAT | O_WRONLY | O_TRUNC, 0644)));
	lf = TRY(open("f", O_WRONLY | O_APPEND));
	rf = TRY(r_open("f", O_WRONLY | O_APPEND, 0));
	seq = r_append_loop_send(rf, CR_N, CR_L, 1);
	CHECK(seq >= 0, "send: %s", en(errno));
	lr = append_loop(lf, CR_N, CR_L, 0);
	rr = r_wait(seq, NULL);
	CHECK(lr == CR_N, "node A append loop: %s", en(-lr));
	CHECK(rr == CR_N, "node B append loop: %s", en(errno));
	r = verify_append("f", 2, CR_N, CR_L);
	if (r != R_PASS)
		return r;
	TRY(r_stat("f", &st));
	CHECK(st.st_size == 2 * CR_N * CR_L, "node B sees size %lld, want %d", (long long)st.st_size, 2 * CR_N * CR_L);
	return R_PASS;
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
	lr = block_loop(lf, nb, bs, 0, iters, 0x10);
	rr = r_wait(seq, NULL);
	CHECK(lr == iters, "node A write loop: %s", en(-lr));
	CHECK(rr == iters, "node B write loop: %s", en(errno));
	for (int node = 0; node < 2; node++) {
		ssize_t k = node ? r_pread_full(rf, b, n, 0) : pread_full(lf, b, n, 0);

		CHECK(k == (ssize_t)n, "node %c reads %zd bytes, want %zu", "AB"[node], k, n);
		for (long blk = 0; blk < nb; blk++) {
			int want = ((blk & 1 ? 0x80 : 0x10) + iters - 1) & 0xff;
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
	lr = write_loop(lf, 0, len, 40, 'L');
	rr = r_wait(seq, NULL);
	CHECK(lr == 40, "node A write loop: %s", en(-lr));
	CHECK(rr == 40, "node B write loop: %s", en(errno));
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
	while (!rready()) {
		CHECK(pwrite(lf, (writes & 1) ? b : a, len, 0) == (ssize_t)len, "node A pwrite: %s", en(errno));
		writes++;
	}
	reads = r_wait(seq, v);
	CHECK(reads > 0, "node B read loop: %s", en(errno));
	if (v[0])
		SOFT("%lld of %ld reads on node B saw a mix of two of node A's %ld writes", (long long)v[0], reads, writes);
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
	while (!rready()) {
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
	n = open_loop("target", 1400, 8, &en_, &ot, &bad);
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

static int excl_race(bool use_mkdir, int rounds)
{
	int both = 0, none = 0, a = 0, b = 0;
	char first[32] = "";

	for (int i = 0; i < rounds; i++) {
		char n[32];
		long seq, rr;
		int lr, le, re;

		snprintf(n, sizeof(n), "%c%d", use_mkdir ? 'd' : 'f', i);
		if (use_mkdir) {
			seq = r_mkdir_send(n, 0755);
			lr = mkdir(n, 0755);
		} else {
			seq = r_open_send(n, O_CREAT | O_EXCL | O_WRONLY, 0644);
			lr = open(n, O_CREAT | O_EXCL | O_WRONLY, 0644);
		}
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
	addmsg("%s: node A won %d, node B won %d", use_mkdir ? "mkdir" : "O_EXCL", a, b);
	return R_PASS;
}

static int t_remote_excl_race(void)
{
	int r = excl_race(false, 300);

	if (r != R_PASS)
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
	TS_NEWER(la, lb, st_mtim, "node A fstat after node B's write");
	TS_NEWER(la, lb, st_ctim, "node A fstat after node B's write");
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
		TRY(r_msync(id, MS_INVALIDATE));
		CHECK(r_mread(id, 100, b, 5) == 5, "node B mapped read: %s", en(errno));
		CHECK(!memcmp(b, "LOCAL", 5),
		      "node B's mapping still shows stale data after node A's write returned (also after msync(MS_INVALIDATE))");
		SOFT("node B's mapping showed node A's write only after msync(MS_INVALIDATE)");
	}
	memset(b, 'Z', 10);
	CHECK(pwrite(lf, b, 10, g_ps - 5) == 10, "node A pwrite");
	CHECK(r_mread(id, g_ps - 5, b, 10) == 10, "node B mapped read: %s", en(errno));
	if (first_not(b, 'Z', 10) >= 0) {
		TRY(r_msync(id, MS_INVALIDATE));
		CHECK(r_mread(id, g_ps - 5, b, 10) == 10 && first_not(b, 'Z', 10) < 0,
		      "node B's mapping stale across a page boundary after node A's write");
		SOFT("node B's mapping needed msync(MS_INVALIDATE) for a write across a page boundary");
	}
	p = mmap(NULL, n, PROT_READ, MAP_SHARED, lf, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(p[300] == 'a', "node A mapping");
	CHECK(r_pwrite(rf, "REMOTE", 6, 300) == 6, "node B pwrite: %s", en(errno));
	if (memcmp(p + 300, "REMOTE", 6)) {
		msync(p, n, MS_INVALIDATE);
		CHECK(!memcmp(p + 300, "REMOTE", 6),
		      "node A's mapping stale after node B's write returned (also after msync(MS_INVALIDATE))");
		SOFT("node A's mapping showed node B's write only after msync(MS_INVALIDATE)");
	}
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
			if (b_stores) {
				msync(p, g_ps, MS_INVALIDATE);
				memcpy(view, p, g_ps);
			} else {
				r_msync(id, MS_INVALIDATE);
				CHECK(r_mread(id, 0, view, g_ps) == g_ps, "node B mapped read");
			}
			d = memdiff(view, model, g_ps);
			CHECK(d < 0, "round %d: node %c's mapping shows 0x%02x at %ld, want 0x%02x after node %c's store + msync (also after MS_INVALIDATE)",
			      i, b_stores ? 'A' : 'B', view[d], d, model[d], b_stores ? 'B' : 'A');
			if (!g_soft)
				SOFT("round %d: node %c's mapping needed msync(MS_INVALIDATE) to see node %c's store",
				     i, b_stores ? 'A' : 'B', b_stores ? 'B' : 'A');
		}
	}
	CHECK(pread_full(lf, view, g_ps, 0) == g_ps && memdiff(view, model, g_ps) < 0, "node A read() content");
	CHECK(r_pread_full(rf, view, g_ps, 0) == g_ps && memdiff(view, model, g_ps) < 0, "node B read() content");
	DONE();
}

/* ------------------------------------------------------------ locks */

static int t_remote_lock_conflict(void)
{
	struct flock g;
	int lf, rf;

	TRY(mkfile_c("f", 'l', 1000));
	lf = TRY(open("f", O_RDWR));
	TRY(lk(lf, F_SETLK, F_WRLCK, 0, 100));
	rf = TRY(r_open("f", O_RDWR, 0));
	EXPECT_ERR(r_lock(rf, RL_SETLK, F_WRLCK, 0, 100, NULL), EACCES, EAGAIN);
	EXPECT_ERR(r_lock(rf, RL_SETLK, F_RDLCK, 50, 10, NULL), EACCES, EAGAIN);
	CHECK(r_lock(rf, RL_SETLK, F_WRLCK, 100, 100, NULL) == 0, "node B cannot lock the adjacent range [100,200): %s", en(errno));
	TRY(r_lock(rf, RL_GETLK, F_WRLCK, 0, 1000, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 0 && g.l_len == 100,
	      "node B F_GETLK: type %d start %lld len %lld, want node A's write lock [0,+100)",
	      g.l_type, (long long)g.l_start, (long long)g.l_len);
	EXPECT_ERR(lk(lf, F_SETLK, F_WRLCK, 150, 10), EACCES, EAGAIN);
	TRY(lk_get(lf, F_WRLCK, 150, 1, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 100 && g.l_len == 100,
	      "node A F_GETLK: type %d start %lld len %lld, want node B's lock [100,+100)",
	      g.l_type, (long long)g.l_start, (long long)g.l_len);
	TRY(lk(lf, F_SETLK, F_UNLCK, 0, 100));
	CHECK(r_lock(rf, RL_SETLK, F_WRLCK, 0, 100, NULL) == 0, "node B cannot lock after node A unlocked: %s", en(errno));
	TRY(r_lock(rf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	TRY(lk(lf, F_SETLK, F_RDLCK, 500, 10));
	CHECK(r_lock(rf, RL_SETLK, F_RDLCK, 500, 10, NULL) == 0, "node B cannot share node A's read lock: %s", en(errno));
	EXPECT_ERR(r_lock(rf, RL_SETLK, F_WRLCK, 500, 10, NULL), EACCES, EAGAIN);
	return R_PASS;
}

static int t_remote_lock_wait(void)
{
	double t0, tu, t1;
	long seq, r;
	int lf, rf;

	TRY(mkfile_c("f", 'l', 100));
	lf = TRY(open("f", O_RDWR));
	TRY(lk(lf, F_SETLK, F_WRLCK, 0, 10));
	rf = TRY(r_open("f", O_RDWR, 0));
	t0 = now_s();
	seq = r_lock_send(rf, RL_SETLKW, F_WRLCK, 0, 10);
	CHECK(seq >= 0, "send: %s", en(errno));
	usleep(400000);
	CHECK(!rready(), "node B's F_SETLKW returned while node A held the lock");
	tu = now_s();
	TRY(lk(lf, F_SETLK, F_UNLCK, 0, 10));
	r = r_wait(seq, NULL);
	t1 = now_s();
	CHECK(r == 0, "node B F_SETLKW: %s", en(errno));
	CHECK(t1 - t0 >= 0.3, "node B's F_SETLKW returned after %.3f s, before node A unlocked", t1 - t0);
	if (t1 - tu > 2)
		SOFT("node B's F_SETLKW woke up %.1f s after node A unlocked", t1 - tu);
	EXPECT_ERR(lk(lf, F_SETLK, F_WRLCK, 0, 10), EACCES, EAGAIN);
	DONE();
}

static int t_remote_lock_release(void)
{
	int lf1, lf2, rf, pfd[2], s;
	char c;
	pid_t p;

	TRY(mkfile_c("f", 'l', 100));
	lf1 = TRY(open("f", O_RDWR));
	lf2 = TRY(open("f", O_RDONLY));
	TRY(lk(lf1, F_SETLK, F_WRLCK, 0, 10));
	rf = TRY(r_open("f", O_RDWR, 0));
	EXPECT_ERR(r_lock(rf, RL_SETLK, F_WRLCK, 0, 10, NULL), EACCES, EAGAIN);
	close(lf2);
	CHECK(r_lock(rf, RL_SETLK, F_WRLCK, 0, 10, NULL) == 0,
	      "node A closed another fd of the file, which releases its lock, but node B still cannot lock: %s", en(errno));
	TRY(r_lock(rf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	TRY(pipe(pfd));
	fflush(NULL);
	p = fork();
	if (p == 0) {
		int f = open("f", O_RDWR);

		if (f < 0 || lk(f, F_SETLK, F_WRLCK, 20, 10))
			_exit(1);
		(void)!write(pfd[1], "L", 1);
		pause();
		_exit(0);
	}
	CHECK(read(pfd[0], &c, 1) == 1, "child could not lock");
	EXPECT_ERR(r_lock(rf, RL_SETLK, F_WRLCK, 20, 10, NULL), EACCES, EAGAIN);
	kill(p, SIGKILL);
	waitpid(p, &s, 0);
	CHECK(r_lock(rf, RL_SETLK, F_WRLCK, 20, 10, NULL) == 0,
	      "the process holding the lock on node A was killed, node B still cannot lock: %s", en(errno));
	return R_PASS;
}

static int counter(int kind)
{
	const long N = 200;
	char b[17] = { 0 };
	long seq, lr, rr, v;

	TRY(mkfile("ctr", "0               ", 16));
	seq = r_counter_loop_send("ctr", N, kind);
	CHECK(seq >= 0, "send: %s", en(errno));
	lr = counter_loop("ctr", N, kind);
	rr = r_wait(seq, NULL);
	CHECK(lr == N, "node A loop: %s", en(-lr));
	CHECK(rr == N, "node B loop: %s", en(errno));
	CHECK(readfile("ctr", b, 16) == 16, "read counter");
	v = strtol(b, NULL, 10);
	CHECK(v == 2 * N, "counter is %ld after %ld locked increments on each node, want %ld: lost updates (%s locks or data coherence broken across nodes)",
	      v, N, 2 * N, kind ? "flock" : "fcntl");
	return R_PASS;
}

static int t_remote_lock_counter(void)
{
	return counter(0);
}

static int t_remote_flock(void)
{
	int lf, rf, r;

	TRY(mkfile("f", "x", 1));
	lf = TRY(open("f", O_RDWR));
	rf = TRY(r_open("f", O_RDWR, 0));
	TRY(flock(lf, LOCK_EX));
	EXPECT_ERR(r_flock(rf, LOCK_EX | LOCK_NB), EWOULDBLOCK);
	EXPECT_ERR(r_flock(rf, LOCK_SH | LOCK_NB), EWOULDBLOCK);
	TRY(flock(lf, LOCK_UN));
	CHECK(r_flock(rf, LOCK_EX | LOCK_NB) == 0, "node B cannot flock after node A unlocked: %s", en(errno));
	EXPECT_ERR(flock(lf, LOCK_EX | LOCK_NB), EWOULDBLOCK);
	TRY(r_flock(rf, LOCK_UN));
	TRY(flock(lf, LOCK_SH | LOCK_NB));
	CHECK(r_flock(rf, LOCK_SH | LOCK_NB) == 0, "node B cannot share node A's LOCK_SH: %s", en(errno));
	TRY(flock(lf, LOCK_UN));
	TRY(r_flock(rf, LOCK_UN));
	r = counter(1);
	return r;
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

/* ------------------------------------------------------------ table */

#define F(x) "functions/" x ".html"
#define XSH2 "functions/V2_chap02.html"

const struct test remote_tests[] = {
	{ "remote.sanity", t_remote_sanity, T_REMOTE, "XSH open(), write(), read()", F("open"),
	  "A file created and written on one node can be opened and read on the other." },
	{ "remote.write_read", t_remote_write_read, T_REMOTE, "XSH write() DESCRIPTION", F("write"),
	  "After write() returns, a read from any node returns the new data; no close or fsync needed." },
	{ "remote.cached_overwrite", t_remote_cached_overwrite, T_REMOTE, "XSH write() DESCRIPTION", F("write"),
	  "A node that cached the file sees each small overwrite done on the other node as soon as it returned." },
	{ "remote.same_page_pingpong", t_remote_same_page_pingpong, T_REMOTE, "XSH write() DESCRIPTION", F("write"),
	  "Both nodes write different bytes of one page in turn; neither loses the other's bytes (no stale page merge)." },
	{ "remote.extend_size", t_remote_extend_size, T_REMOTE, "XSH write(), fstat(); XBD <sys/stat.h> st_size", F("write"),
	  "Once a write past EOF returned on one node, st_size and reads on the other node reflect the new size." },
	{ "remote.truncate_down", t_remote_truncate_down, T_REMOTE, "XSH ftruncate()", F("ftruncate"),
	  "A truncate on one node is seen by the other at once: no data past the new EOF, zeros after re-extension." },
	{ "remote.truncate_mmap", t_remote_truncate_mmap, T_REMOTE, "XSH mmap() [SIGBUS], ftruncate()", F("mmap"),
	  "After a remote truncate, pages beyond EOF in an existing mapping raise SIGBUS and the EOF page tail is zero." },
	{ "remote.truncate_vs_dirty", t_remote_truncate_vs_dirty, T_REMOTE, "XSH ftruncate(), write()", F("ftruncate"),
	  "A write that returned before a truncate on the other node never reappears (no late writeback of dirty pages)." },
	{ "remote.write_after_truncate", t_remote_write_after_truncate, T_REMOTE, "XSH ftruncate(), write()", F("ftruncate"),
	  "After a truncate on one node, a write past EOF on the other leaves the gap zero on both nodes." },
	{ "remote.open_trunc", t_remote_open_trunc, T_REMOTE, "XSH open() O_TRUNC", F("open"),
	  "O_TRUNC plus a short write on one node: the other node sees exactly the new content." },
	{ "remote.append_sequential", t_remote_append_sequential, T_REMOTE, "XSH write() O_APPEND", F("write"),
	  "Alternating O_APPEND writes from two nodes each land at the then current end of file." },
	{ "remote.append_concurrent", t_remote_append_concurrent, T_REMOTE, "XSH write() O_APPEND", F("write"),
	  "Concurrent O_APPEND writers on two nodes never overwrite or tear each other's records." },
	{ "remote.block_interleave", t_remote_block_interleave, T_REMOTE, "XSH write(); XSH 2.9.7", F("write"),
	  "Concurrent writes from two nodes to interleaved sub-page and page blocks: every block holds its writer's last data." },
	{ "remote.same_range_concurrent", t_remote_same_range_concurrent, T_REMOTE, "XSH 2.9.7 Thread Interactions with Regular File Operations", XSH2,
	  "Writes are atomic: two nodes writing one range concurrently leave one writer's data, not a mix." },
	{ "remote.read_torn", t_remote_read_torn, T_REMOTE, "XSH 2.9.7 Thread Interactions with Regular File Operations", XSH2,
	  "A read on one node never returns parts of two different writes done on the other node." },
	{ "remote.create_visible", t_remote_create_visible, T_REMOTE, "XSH open() O_CREAT, mkdir(), readdir()", F("open"),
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
	{ "remote.readdir_coherence", t_remote_readdir_coherence, T_REMOTE, "XSH readdir(), opendir()", F("readdir"),
	  "A directory opened after changes on the other node lists exactly the current entries." },
	{ "remote.excl_race", t_remote_excl_race, T_REMOTE, "XSH open() O_EXCL, mkdir() [EEXIST]", F("open"),
	  "O_CREAT|O_EXCL and mkdir are atomic: when both nodes race for one name exactly one wins." },
	{ "remote.link_count", t_remote_link_count, T_REMOTE, "XSH link(), unlink(), fstat()", F("link"),
	  "st_nlink changes on one node are seen by stat and fstat on the other." },
	{ "remote.symlink_visible", t_remote_symlink_visible, T_REMOTE, "XSH symlink(), readlink()", F("readlink"),
	  "Symlinks created or replaced on one node read back correctly on the other." },
	{ "remote.ino_consistent", t_remote_ino_consistent, T_REMOTE, "XBD <sys/stat.h> st_ino", "basedefs/sys_stat.h.html",
	  "The same file has the same st_ino and type on both nodes." },
	{ "remote.attr_visible", t_remote_attr_visible, T_REMOTE, "XSH chmod(), chown(), utimensat()", F("chmod"),
	  "Mode, owner and times set on one node are seen exactly on the other." },
	{ "remote.mtime_coherence", t_remote_mtime_coherence, T_REMOTE, "XSH write(); XBD File Times Update", "basedefs/V1_chap04.html",
	  "A write on one node marks st_mtime/st_ctime as seen from the other; both nodes report the same times." },
	{ "remote.xattr_visible", t_remote_xattr_visible, T_REMOTE | T_LINUX, "xattr(7)", "man7/xattr.7.html",
	  "Extended attributes set, changed or removed on one node are seen on the other." },
	{ "remote.mmap_remote_write", t_remote_mmap_remote_write, T_REMOTE, "XSH mmap() MAP_SHARED, msync() MS_INVALIDATE", F("msync"),
	  "A write() on one node shows up in the other node's existing mapping (after MS_INVALIDATE at the latest)." },
	{ "remote.mmap_store_remote_read", t_remote_mmap_store_remote_read, T_REMOTE, "XSH msync()", F("msync"),
	  "A mapped store on one node is visible to read() on the other after msync(MS_SYNC), also on the second round." },
	{ "remote.mmap_both", t_remote_mmap_both, T_REMOTE, "XSH mmap() MAP_SHARED, msync()", F("msync"),
	  "Both nodes map one page and store in turn; each sees the other's stores after msync." },
	{ "remote.lock_conflict", t_remote_lock_conflict, T_REMOTE, "XSH fcntl() F_SETLK, F_GETLK", F("fcntl"),
	  "Record locks conflict across nodes; F_GETLK on each node reports the other node's lock; read locks are shared." },
	{ "remote.lock_wait", t_remote_lock_wait, T_REMOTE, "XSH fcntl() F_SETLKW", F("fcntl"),
	  "F_SETLKW on one node waits while the other node holds the lock and returns promptly after the unlock." },
	{ "remote.lock_release", t_remote_lock_release, T_REMOTE, "XSH fcntl() DESCRIPTION", F("fcntl"),
	  "Closing any fd of the file or terminating releases a process's locks, as seen from the other node." },
	{ "remote.lock_counter", t_remote_lock_counter, T_REMOTE, "XSH fcntl(), read(), write()", F("fcntl"),
	  "Both nodes increment a counter in the file under F_SETLKW: no lost updates." },
	{ "remote.flock", t_remote_flock, T_REMOTE | T_LINUX, "flock(2)", "man2/flock.2.html",
	  "flock conflicts across nodes, and a counter incremented under flock on both nodes loses no updates." },
	{ "remote.dio", t_remote_dio, T_REMOTE | T_LINUX, "open(2) O_DIRECT", "man2/open.2.html",
	  "O_DIRECT on one node and buffered I/O on the other see each other's data." },
	{ "remote.fsx", t_remote_fsx, T_REMOTE, "XSH read(), write(), ftruncate(), mmap(), msync()", F("write"),
	  "Random operations, each on a random node, always match one model of the file." },
};

const int n_remote_tests = ARRAY_SIZE(remote_tests);
