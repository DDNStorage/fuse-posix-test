// SPDX-License-Identifier: GPL-2.0
/*
 * Races between writes and stores through a shared mapping to the same pages,
 * while something drops the page cache under them: statx() with
 * AT_STATX_FORCE_SYNC, the other node's statx() or write(), an O_DIRECT write.
 * And size changes under a mapping: truncate, msync(MS_INVALIDATE), growth.
 *
 * What these look for loses data silently: a pwrite(), a store or an O_DIRECT
 * write that returned is gone from the file, or a read inside the file returns
 * 0 bytes, or a store inside the file raises SIGBUS.  Each failure names which
 * write was lost and where, and reads the file three ways when it can: read()
 * through the page cache, an O_DIRECT read (the server's copy) and read() on
 * node B.
 */
#include "fp.h"
#include <pthread.h>

#define RW (PROT_READ | PROT_WRITE)
#define SLOT 8

/* ------------------------------------------------------------ helpers */

static __thread sigjmp_buf *t_jb;

static void t_sig(int s)
{
	if (t_jb)
		siglongjmp(*t_jb, s);
	signal(s, SIG_DFL);
	raise(s);
}

/* SIGBUS and SIGSEGV land in t_copy() of the thread that caused them */
static void t_sig_install(void)
{
	struct sigaction sa = { .sa_handler = t_sig, .sa_flags = SA_NODEFER };

	sigemptyset(&sa.sa_mask);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGSEGV, &sa, NULL);
}

/* memcpy to or from a mapping, from any thread; 0 or the signal */
static int t_copy(void *dst, const void *src, size_t len)
{
	sigjmp_buf jb;
	int s = sigsetjmp(jb, 1);

	if (s == 0) {
		t_jb = &jb;
		memcpy(dst, src, len);
	}
	t_jb = NULL;
	return s;
}

/* the value of one slot: no zero byte, so zeros mean lost */
static void slot_val(unsigned char *v, int kind, unsigned page, unsigned slot)
{
	uint64_t h = ((uint64_t)kind << 48) ^ ((uint64_t)page << 20) ^ slot ^ ((uint64_t)g_seed << 32);

	h *= 0x9E3779B97F4A7C15ull;
	h ^= h >> 29;
	h *= 0xBF58476D1CE4E5B9ull;
	for (int i = 0; i < SLOT; i++) {
		unsigned char c = h >> (8 * i);

		v[i] = c ? c : 0xa5;
	}
	v[0] = kind;
}

/* the contents of a whole page written in round r: no zero byte */
static void page_val(unsigned char *b, size_t n, unsigned page, unsigned r)
{
	pattern(b, n, ((uint64_t)page << 16) ^ r ^ 0x51ab);
	for (size_t i = 0; i < n; i++)
		if (!b[i])
			b[i] = 0x5a;
}

static const char *slot_desc(const unsigned char *b)
{
	static char d[64];

	if (first_not(b, 0, SLOT) < 0)
		return "zeros";
	snprintf(d, sizeof(d), "%02x %02x %02x %02x ...", b[0], b[1], b[2], b[3]);
	return d;
}

/* an O_DIRECT read of the whole file: the server's copy; -2 if O_DIRECT is not supported */
static ssize_t dio_read_all(const char *p, unsigned char *b, size_t cap)
{
	int fd = open(p, O_RDONLY | O_DIRECT);
	ssize_t k;

	if (fd < 0)
		return errno == EINVAL ? -2 : -1;
	k = pread_full(fd, b, cap, 0);
	close(fd);
	return k;
}

/* a loop in a child process until "stop" exists; returns the pid, the count comes through *pfd */
static pid_t loop_child(int kind, int fd, const char *path, off_t off, size_t len, int byte, int *pfd)
{
	int p[2];
	pid_t pid;

	if (pipe(p))
		return -1;
	pid = fork();
	if (pid == 0) {
		long n;

		close(p[0]);
		n = race_loop(kind, fd, path, "stop", off, len, byte, g_timeout * 1000L / 2);
		(void)!write(p[1], &n, sizeof(n));
		_exit(0);
	}
	close(p[1]);
	*pfd = p[0];
	return pid;
}

static long loop_child_end(pid_t pid, int pfd)
{
	long n = -1;

	mkfile("stop", "", 0);
	waitpid(pid, NULL, 0);
	if (read(pfd, &n, sizeof(n)) != sizeof(n))
		n = -1;
	close(pfd);
	unlink("stop");
	return n;
}

/* ------------------------------------------------------------ pwrite() and stores, page cache drops */

/*
 * holetest (xfstests generic/344, 346) as a model check.  All threads work on
 * the same pages of one file, page after page: each pwrite()s its own 8-byte
 * slot in the first half of the page and stores its own slot in the second
 * half through a shared mapping.  A page cache drop while a thread's WRITE is
 * in flight lets another thread's store fault the page back in from the
 * server without that pwrite(); the store dirties the stale page and
 * writeback puts it back whole, over the pwrite() (RED-57553).  Passes repeat
 * on a fresh hole until the time budget is spent, each checked on its own.
 */
struct ht {
	int fd, id, npages, nthreads, rounds, pass;
	size_t ps;
	unsigned char *map;
	long ops;
	char why[200];
};

static unsigned ht_key(int pass, int p)
{
	return ((unsigned)pass << 12) ^ (unsigned)p;
}

static void *ht_worker(void *arg)
{
	struct ht *t = arg;
	size_t half = t->ps / 2;
	unsigned char v[SLOT];

	for (int r = 0; r < t->rounds; r++)
		for (int p = 0; p < t->npages; p++) {
			off_t base = (off_t)p * t->ps;
			int slot = r * t->nthreads + t->id, s;

			slot_val(v, 'W', ht_key(t->pass, p), slot);
			if (pwrite(t->fd, v, SLOT, base + slot * SLOT) != SLOT) {
				snprintf(t->why, sizeof(t->why), "thread %d: pwrite into page %d slot %d: %s", t->id, p,
					 slot, en(errno));
				return NULL;
			}
			slot_val(v, 'S', ht_key(t->pass, p), slot);
			s = t_copy(t->map + base + half + slot * SLOT, v, SLOT);
			if (s) {
				snprintf(t->why, sizeof(t->why), "thread %d: store into page %d slot %d: %s inside the file",
					 t->id, p, slot, strsignal(s));
				return NULL;
			}
			t->ops += 2;
		}
	return NULL;
}

static void ht_model(unsigned char *m, size_t ps, int np, int slots, int pass)
{
	memset(m, 0, (size_t)np * ps);
	for (int p = 0; p < np; p++)
		for (int s = 0; s < slots; s++) {
			slot_val(m + (size_t)p * ps + s * SLOT, 'W', ht_key(pass, p), s);
			slot_val(m + (size_t)p * ps + ps / 2 + s * SLOT, 'S', ht_key(pass, p), s);
		}
}

/* b against the model; -1 and a message naming what was lost */
static int ht_compare(const char *via, int pass, const unsigned char *b, ssize_t k, const unsigned char *m,
		      size_t len, size_t ps, int np, int nt)
{
	long lost_w = 0, lost_s = 0, other = 0, first = -1;

	if (k != (ssize_t)len) {
		setmsg("pass %d, %s: read returned %zd bytes, want %zu (%s)", pass, via, k, len,
		       k < 0 ? en(errno) : "size");
		return -1;
	}
	for (size_t o = 0; o < len; o += SLOT) {
		if (!memcmp(b + o, m + o, SLOT))
			continue;
		if (first < 0)
			first = o;
		if (o >= (size_t)np * ps || first_not(m + o, 0, SLOT) < 0)
			other++;
		else if (o % ps < ps / 2)
			lost_w++;
		else
			lost_s++;
	}
	if (first < 0)
		return 0;
	{
		long in = first % (long)ps, slot = (in % ((long)ps / 2)) / SLOT;

		setmsg("pass %d, %s: %ld pwrite() slots and %ld mapped-store slots lost, %ld other bytes wrong; first at "
		       "offset %ld (page %ld, thread %ld's %s, slot %ld) reads %s", pass, via, lost_w, lost_s, other,
		       first, first / (long)ps, slot % nt, in < (long)ps / 2 ? "pwrite()" : "store", slot,
		       slot_desc(b + first));
	}
	return -1;
}

enum { HT_PLAIN, HT_STATX, HT_R_STATX, HT_R_WRITE };

static int ht_run(int mode)
{
	static const char *load[] = {
		"no other load", "a child calling statx(AT_STATX_FORCE_SYNC) on the file",
		"node B calling statx(AT_STATX_FORCE_SYNC) on the file", "node B writing another page of the file",
	};
	size_t ps = g_ps;
	int np = 32, nt = 4, slots = ps / 2 / SLOT > 256 ? 256 : ps / 2 / SLOT, rounds = slots / nt, pass;
	size_t len = (size_t)np * ps, flen = len + (mode == HT_R_WRITE ? ps : 0);
	unsigned char *m = amalloc(flen + ps), *rb = amalloc(flen + ps), *map;
	double t0 = now_s(), budget = g_timeout / 6.0;
	struct ht t[8];
	pthread_t th[8];
	long loops = -1, seq = -1, ops = 0;
	int fd, rf = -1, pfd = -1, fails = 0;
	pid_t child = -1;
	ssize_t k;

	t_sig_install();
	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	TRY(ftruncate(fd, flen));
	map = mmap(NULL, len, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (mode == HT_STATX)
		child = loop_child(RL_STATX, -1, "f", 0, 0, 0, &pfd);
	if (mode == HT_R_STATX || mode == HT_R_WRITE) {
		rf = TRY(r_open("f", O_RDWR, 0));
		seq = mode == HT_R_STATX ? r_race_loop_send(RL_STATX, -1, "f", "stop", 0, 0, 0, g_timeout * 800L)
					 : r_race_loop_send(RL_PWRITE, rf, NULL, "stop", len, 512, 'b', g_timeout * 800L);
		CHECK(seq >= 0, "node B loop: %s", en(errno));
	}
	for (pass = 0; pass == 0 || (now_s() - t0 < budget && pass < 200); pass++) {
		if (pass) {
			TRY(ftruncate(fd, 0));		/* a fresh hole for each pass, as holetest */
			TRY(ftruncate(fd, flen));
		}
		ht_model(m, ps, np, slots, pass);
		for (int i = 0; i < nt; i++) {
			t[i] = (struct ht){ .fd = fd, .id = i, .npages = np, .nthreads = nt, .rounds = rounds,
					    .pass = pass, .ps = ps, .map = map };
			CHECK(!pthread_create(&th[i], NULL, ht_worker, &t[i]), "pthread_create");
		}
		for (int i = 0; i < nt; i++) {
			pthread_join(th[i], NULL);
			ops += t[i].ops;
		}
		for (int i = 0; i < nt; i++)
			CHECK(!t[i].why[0], "pass %d: %s (under %s)", pass, t[i].why, load[mode]);
		TRY(msync(map, len, MS_SYNC));
		TRY(fsync(fd));
		if (mode == HT_R_WRITE)
			memset(m + len, 'b', 512);
		k = pread_full(fd, rb, flen + ps, 0);
		if (ht_compare("read()", pass, rb, k, m, flen, ps, np, nt))
			fails++;
		else if ((k = dio_read_all("f", rb, flen + ps)) != -2 &&
			 ht_compare("O_DIRECT read (the server's copy)", pass, rb, k, m, flen, ps, np, nt))
			fails++;
		else if (map_check("the mapping", map, m, len))
			fails++;
		if (fails)
			break;
	}
	if (child > 0)
		loops = loop_child_end(child, pfd);
	if (seq >= 0) {
		int64_t v[16];

		mkfile("stop", "", 0);
		loops = r_wait(seq, v);
		CHECK(loops >= 0, "node B loop: %s", en(errno));
	}
	if (fails) {
		addmsg("(%d threads, %d pages, %ld pwrite()s and stores in %d passes under %s, %ld loop calls)", nt, np,
		       ops, pass + 1, load[mode], loops);
		return R_FAIL;
	}
	if (rf >= 0) {
		k = r_pread_full(rf, rb, flen + ps, 0);
		if (ht_compare("node B read() of the last pass", pass - 1, rb, k, m, flen, ps, np, nt))
			return R_FAIL;
	}
	addmsg("%ld pwrite()s and stores by %d threads into %d shared pages in %d passes (%.0f s) under %s", ops, nt,
	       np, pass, now_s() - t0, load[mode]);
	if (loops >= 0)
		addmsg(", %ld loop calls", loops);
	munmap(map, len);
	return R_PASS;
}

static int t_mmap_pwrite_store_race(void) { return ht_run(HT_PLAIN); }
static int t_mmap_pwrite_store_statx(void) { return ht_run(HT_STATX); }
static int t_remote_mmap_pwrite_statx(void) { return ht_run(HT_R_STATX); }
static int t_remote_mmap_pwrite_rwrite(void) { return ht_run(HT_R_WRITE); }

/* ------------------------------------------------------------ O_DIRECT writes and stores */

/*
 * One thread dirties a page through the mapping and then O_DIRECT-writes the
 * whole page: the O_DIRECT data must win.  Another thread stores into the
 * other pages and calls msync(), so writeback and laundering run all the
 * time.  An O_DIRECT write that does not flush or invalidate the dirty page
 * first, or a launder of a stale page after the write, loses it.
 */
struct dr {
	int dfd, id, npages, rounds;
	size_t bs;
	unsigned char *map, *buf;
	long ops;
	char why[200];
};

static void *dr_worker(void *arg)
{
	struct dr *t = arg;
	unsigned char junk[64], v[SLOT];

	memset(junk, 0xee, sizeof(junk));
	for (int r = 0; r < t->rounds; r++)
		for (int p = t->id; p < t->npages; p += 2) {
			off_t base = (off_t)p * t->bs;
			int s;

			if (t->id == 0) {
				s = t_copy(t->map + base + (r * 64) % (t->bs - 64), junk, sizeof(junk));
				if (s) {
					snprintf(t->why, sizeof(t->why), "store into page %d: %s inside the file", p,
						 strsignal(s));
					return NULL;
				}
				page_val(t->buf, t->bs, p, r);
				if (pwrite(t->dfd, t->buf, t->bs, base) != (ssize_t)t->bs) {
					snprintf(t->why, sizeof(t->why), "O_DIRECT pwrite of page %d: %s", p, en(errno));
					return NULL;
				}
			} else {
				slot_val(v, 'S', p, r);
				s = t_copy(t->map + base + r * SLOT, v, SLOT);
				if (s) {
					snprintf(t->why, sizeof(t->why), "store into page %d slot %d: %s inside the file", p,
						 r, strsignal(s));
					return NULL;
				}
				if ((p & 7) == 7)
					msync(t->map, (size_t)t->npages * t->bs, MS_ASYNC);
			}
			t->ops++;
		}
	return NULL;
}

static int dr_compare(const char *via, const unsigned char *b, ssize_t k, const unsigned char *m, size_t bs, int np)
{
	size_t len = (size_t)np * bs;
	long lost_d = 0, lost_s = 0, first = -1;

	if (k != (ssize_t)len) {
		setmsg("%s: read returned %zd bytes, want %zu (%s)", via, k, len, k < 0 ? en(errno) : "size");
		return -1;
	}
	for (int p = 0; p < np; p++) {
		long d = memdiff(b + (size_t)p * bs, m + (size_t)p * bs, bs);

		if (d < 0)
			continue;
		if (first < 0)
			first = (long)p * bs + d;
		if (p & 1)
			lost_s++;
		else
			lost_d++;
	}
	if (first < 0)
		return 0;
	setmsg("%s: %ld pages lost their last O_DIRECT write, %ld pages lost mapped stores; first at offset %ld "
	       "(page %ld, %s) reads 0x%02x, want 0x%02x%s", via, lost_d, lost_s, first, first / (long)bs,
	       (first / (long)bs) & 1 ? "stored through the mapping" : "O_DIRECT-written after a store",
	       b[first], m[first], b[first] == 0xee ? " (the store made before the O_DIRECT write)" : "");
	return -1;
}

static int t_mmap_dio_store_race(void)
{
	size_t bs = g_ps > 4096 ? g_ps : 4096;
	int np = 64, rounds = 32;
	size_t len = (size_t)np * bs;
	unsigned char *m = amalloc(len + bs), *rb = amalloc(len + bs), *map;
	struct dr t[2];
	pthread_t th[2];
	int fd, dfd;
	ssize_t k;

	t_sig_install();
	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	TRY(ftruncate(fd, len));
	dfd = open("f", O_RDWR | O_DIRECT);
	if (dfd < 0) {
		if (errno == EINVAL)
			SKIP("O_DIRECT not supported");
		FAIL("open O_DIRECT: %s", en(errno));
	}
	map = mmap(NULL, len, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	for (int p = 0; p < np; p++)
		if (p & 1)
			for (int r = 0; r < rounds; r++)
				slot_val(m + (size_t)p * bs + r * SLOT, 'S', p, r);
		else
			page_val(m + (size_t)p * bs, bs, p, rounds - 1);
	for (int i = 0; i < 2; i++) {
		t[i] = (struct dr){ .dfd = dfd, .id = i, .npages = np, .rounds = rounds, .bs = bs, .map = map,
				    .buf = amalloc(bs) };
		CHECK(!pthread_create(&th[i], NULL, dr_worker, &t[i]), "pthread_create");
	}
	for (int i = 0; i < 2; i++)
		pthread_join(th[i], NULL);
	for (int i = 0; i < 2; i++)
		CHECK(!t[i].why[0], "%s", t[i].why);
	TRY(msync(map, len, MS_SYNC));
	TRY(fsync(fd));
	addmsg("%ld O_DIRECT page writes after a store, %ld stores into the other pages; ", t[0].ops, t[1].ops);
	k = pread_full(fd, rb, len + bs, 0);
	if (dr_compare("read()", rb, k, m, bs, np))
		return R_FAIL;
	k = pread_full(dfd, rb, len + bs, 0);
	if (dr_compare("O_DIRECT read (the server's copy)", rb, k, m, bs, np))
		return R_FAIL;
	if (map_check("the mapping", map, m, len))
		return R_FAIL;
	munmap(map, len);
	return R_PASS;
}

/* ------------------------------------------------------------ size changes under a mapping */

/*
 * The sequence of fsx's mmap.long_lived SIGBUS: shrink the file under a
 * mapping, msync(MS_SYNC|MS_INVALIDATE), store, msync(MS_INVALIDATE), grow it
 * again with write(), then store inside the file.
 */
static int t_mmap_truncate_inval_store(void)
{
	size_t ps = g_ps, ml = 8 * ps;
	const size_t shrink[] = { 0, ps / 3, ps, 2 * ps, 2 * ps + 100, 5 * ps - 1 };
	const size_t grow[] = { 8 * ps - 262, 3 * ps, 6 * ps + 7 };
	unsigned char *model = amalloc(ml + ps), *b = amalloc(ml), *map;
	int fd, step = 0;

	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	map = mmap(NULL, ml, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	for (unsigned si = 0; si < ARRAY_SIZE(shrink); si++)
		for (unsigned gi = 0; gi < ARRAY_SIZE(grow); gi++)
			for (int inval = 0; inval < 2; inval++, step++) {
				size_t s0 = 5 * ps + 123, s1 = shrink[si], s2 = grow[gi], o, l;
				int s;

				if (s2 <= s1)
					continue;
				memset(model, 0, ml + ps);
				pattern(model, s0, step);
				TRY(ftruncate(fd, 0));
				CHECK(pwrite(fd, model, s0, 0) == (ssize_t)s0, "pwrite: %s", en(errno));
				TRY(msync(map, ml, MS_SYNC));
				TRY(ftruncate(fd, s1));
				memset(model + s1, 0, ml - s1);
				if (inval)
					TRY(msync(map, ml, MS_SYNC | MS_INVALIDATE));
				if (s1 > 16) {
					o = s1 / 3;
					l = s1 - o > 4096 ? 4096 : s1 - o;
					fill_rnd(b, l);
					s = safe_copy(map + o, b, l);
					CHECK(!s, "step %d: store [%zu,+%zu) inside the file after ftruncate %zu -> %zu%s: %s",
					      step, o, l, s0, s1, inval ? " and msync(MS_SYNC|MS_INVALIDATE)" : "",
					      strsignal(s));
					memcpy(model + o, b, l);
				}
				if (inval)
					TRY(msync(map, ml, MS_INVALIDATE));
				fill_rnd(b, 64);
				CHECK(pwrite(fd, b, 64, s2 - 64) == 64, "pwrite: %s", en(errno));
				memcpy(model + s2 - 64, b, 64);
				o = 2793 % s2;
				l = s2 - o < 4379 ? s2 - o : 4379;
				fill_rnd(b, l);
				s = safe_copy(map + o, b, l);
				CHECK(!s, "step %d: store [%zu,+%zu) inside the file (size %zu) after ftruncate %zu -> %zu%s "
				      "and a write() that grew it to %zu: %s", step, o, l, s2, s0, s1,
				      inval ? ", msync(MS_SYNC|MS_INVALIDATE), a store, msync(MS_INVALIDATE)" : "", s2,
				      strsignal(s));
				memcpy(model + o, b, l);
				if (s2 > s1 + 16) {
					o = s1 + (s2 - s1) / 2;
					s = safe_copy(map + o, "G", 1);
					CHECK(!s, "step %d: store at %zu, in the part the write() grew (%zu -> %zu): %s", step,
					      o, s1, s2, strsignal(s));
					model[o] = 'G';
				}
				TRY(msync(map, ml, MS_SYNC));
				{
					char what[160];

					snprintf(what, sizeof(what), "step %d (ftruncate %zu -> %zu, write() to %zu%s)", step,
						 s0, s1, s2, inval ? ", msync invalidates" : "");
					if (read_cmp(fd, model, s2, ml + ps, what) ||
					    map_check(what, map, model, (s2 + ps - 1) / ps * ps))
						return R_FAIL;
				}
			}
	munmap(map, ml);
	return R_PASS;
}

/*
 * The sequence of fsx's rw.fsx failure: a mapped store that first grows the
 * file with ftruncate() (fsx mapwrite), then read() and stat() inside the new
 * size.  pread() must never return 0 bytes inside the file.
 */
static int t_mmap_mapwrite_extend_read(void)
{
	size_t ps = g_ps, cap = 1 << 20, size = 0;
	unsigned char *model = amalloc(cap + ps), *b = amalloc(cap + ps), *rb = amalloc(cap + ps);
	struct stat st;
	int fd;

	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	for (int i = 0; i < 400; i++) {
		size_t off = size ? size / 2 + rnd() % (size / 2 + 65536) : rnd() % 65536, len = 1 + rnd() % 16384;
		size_t end, pg;
		unsigned char *map;
		ssize_t k;
		long d;

		if (off + len > cap) {
			off = rnd() % (cap / 2);
			len = 1 + rnd() % 4096;
		}
		end = off + len;
		pg = off & ~(ps - 1);
		if (end > size) {
			TRY(ftruncate(fd, end));
			size = end;
		}
		map = mmap(NULL, end - pg, RW, MAP_SHARED, fd, pg);
		CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
		fill_rnd(b, len);
		CHECK(!safe_copy(map + (off - pg), b, len),
		      "iteration %d: SIGBUS storing [%zu,+%zu) inside the file (size %zu)", i, off, len, size);
		memcpy(model + off, b, len);
		TRY(msync(map, end - pg, MS_SYNC));
		munmap(map, end - pg);
		if (rnd() & 1)
			TRY(fstat(fd, &st));
		k = pread_full(fd, rb, len, off);
		TRY(fstat(fd, &st));
		CHECK(k == (ssize_t)len, "iteration %d: after ftruncate to %zu and a mapped store at [%zu,+%zu): pread "
		      "returned %zd, want %zu (fstat size %lld)", i, size, off, len, k, len, (long long)st.st_size);
		d = memdiff(rb, model + off, len);
		CHECK(d < 0, "iteration %d: pread at %zu reads 0x%02x at +%ld, want 0x%02x", i, off, rb[d], d,
		      model[off + d]);
		CHECK(st.st_size == (off_t)size, "iteration %d: fstat size %lld, want %zu", i, (long long)st.st_size,
		      size);
		if (i % 50 == 49 && read_cmp(fd, model, size, cap + ps, "read() of the whole file"))
			return R_FAIL;
	}
	if (read_cmp(fd, model, size, cap + ps, "read() of the whole file at the end"))
		return R_FAIL;
	return R_PASS;
}

/* ------------------------------------------------------------ two nodes: sizes */

/*
 * The sequence of remote.fsx's failure: node B truncates the file that node A
 * has cached and writes it bigger again; node A must see the new size and
 * data, with or without fsync and a mapping of its own in between.
 */
static int t_remote_read_after_truncate_regrow(void)
{
	size_t ps = g_ps, cap = 512 << 10;
	unsigned char *model = amalloc(cap + ps), *b = amalloc(cap), *rb = amalloc(cap + ps), *map = NULL;
	int lf, rf;

	lf = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	rf = TRY(r_open("f", O_RDWR, 0));
	for (int round = 0; round < 48; round++) {
		size_t s0 = 64 * 1024 + rnd() % (192 * 1024), s1 = rnd() % s0, o2, l2, s2;
		bool sync = round & 1, mapped = round & 2, bmap = round & 4;
		struct stat st;
		ssize_t k;
		long d;
		char what[300];

		memset(model, 0, cap + ps);
		fill_rnd(model, s0);
		TRY(ftruncate(lf, 0));
		CHECK(pwrite(lf, model, s0, 0) == (ssize_t)s0, "node A pwrite: %s", en(errno));
		k = pread_full(lf, rb, s0, 0);
		CHECK(k == (ssize_t)s0, "round %d: node A read() of its own %zu bytes returned %zd", round, s0, k);
		if (mapped) {
			map = mmap(NULL, cap, PROT_READ, MAP_SHARED, lf, 0);
			CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
			CHECK(!safe_copy(rb, map, s0), "node A mapped read inside the file");
		}
		k = r_pread_full(rf, rb, s0 + ps, 0);
		if (k != (ssize_t)s0) {
			struct stat bst;

			r_fstat(rf, &bst);
			FAIL("round %d: node A truncated the file to 0 and wrote %zu bytes; node B read() returns %zd bytes "
			     "(node B fstat size %lld)", round, s0, k, (long long)bst.st_size);
		}
		d = memdiff(rb, model, s0);
		CHECK(d < 0, "round %d: node B reads 0x%02x at %ld of node A's new data, want 0x%02x", round, rb[d], d,
		      model[d]);
		TRY(r_ftruncate(rf, s1));
		memset(model + s1, 0, cap - s1);
		o2 = s1 + rnd() % 8192;
		l2 = 1 + rnd() % (128 * 1024);
		if (o2 + l2 > cap)
			l2 = cap - o2;
		fill_rnd(b, l2);
		if (bmap) {
			int id;

			TRY(r_ftruncate(rf, o2 + l2));
			id = TRY(r_mmap(rf, o2 + l2, 1, 0));
			CHECK(r_mwrite(id, o2, b, l2) == (ssize_t)l2, "node B mapped store: %s", en(errno));
			TRY(r_msync(id, MS_SYNC));
			TRY(r_munmap(id));
		} else {
			CHECK(r_pwrite(rf, b, l2, o2) == (ssize_t)l2, "node B pwrite: %s", en(errno));
		}
		memcpy(model + o2, b, l2);
		s2 = o2 + l2;
		snprintf(what, sizeof(what), "round %d: node A wrote %zu bytes, node B truncated to %zu and %s [%zu,+%zu) "
			 "(size %zu)%s%s", round, s0, s1, bmap ? "stored through a mapping into" : "wrote", o2, l2, s2,
			 sync ? ", node A fsync" : "", mapped ? ", node A has a mapping" : "");
		if (sync)
			TRY(fsync(lf));
		TRY(fstat(lf, &st));
		CHECK(st.st_size == (off_t)s2, "%s: node A fstat size %lld", what, (long long)st.st_size);
		k = pread_full(lf, rb, cap, 0);
		CHECK(k == (ssize_t)s2, "%s: node A read() returned %zd bytes", what, k);
		d = memdiff(rb, model, s2);
		CHECK(d < 0, "%s: node A reads 0x%02x at %ld, want 0x%02x%s", what, rb[d], d, model[d],
		      (size_t)d >= s1 && (size_t)d < o2 ? " (in the hole between the truncate and the write)" : "");
		if (mapped) {
			size_t pend = (s2 + ps - 1) / ps * ps;
			int s = safe_copy(rb, map, pend < cap ? pend : cap);

			CHECK(!s, "%s: node A's mapping: %s inside the file", what, strsignal(s));
			d = memdiff(rb, model, s2);
			CHECK(d < 0, "%s: node A's mapping shows 0x%02x at %ld, want 0x%02x", what, rb[d], d, model[d]);
			munmap(map, cap);
			map = NULL;
		}
	}
	return R_PASS;
}

/* ------------------------------------------------------------ two nodes: lost updates under load */

/*
 * Node B rewrites the start of page 0 and page 1 with write() while node A
 * stores into the middle of the same pages through its mapping and calls
 * msync(MS_SYNC), over and over.  Neither may lose the other's data: node A
 * writing back a stale copy of the page loses node B's write().
 */
static int t_remote_mmap_store_rwrite_race(void)
{
	size_t ps = g_ps, n = 2 * ps;
	unsigned char *model = amalloc(n + ps), *rb = amalloc(n + ps), *map;
	long seq, loops, stores = 0;
	int64_t v[16];
	int lf, rf;
	ssize_t k;

	memset(model, '.', n);
	TRY(mkfile("f", model, n));
	lf = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, lf, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(!safe_copy(rb, map, n), "node A mapped read");
	rf = TRY(r_open("f", O_RDWR, 0));
	seq = r_race_loop_send(RL_PWRITE2, rf, NULL, "stop", 0, 256, 'b', 2000);
	CHECK(seq >= 0, "node B loop: %s", en(errno));
	while (!rready()) {
		char c[SLOT + 1];

		snprintf(c, sizeof(c), "%08ld", stores % 100000000);
		CHECK(!safe_copy(map + ps / 2, c, SLOT) && !safe_copy(map + ps + ps / 2, c, SLOT),
		      "node A mapped store: SIGBUS inside the file");
		memcpy(model + ps / 2, c, SLOT);
		memcpy(model + ps + ps / 2, c, SLOT);
		TRY(msync(map, n, MS_SYNC));
		stores++;
	}
	loops = r_wait(seq, v);
	CHECK(loops >= 0, "node B loop: %s", en(errno));
	memset(model, 'b', 256);
	memset(model + ps, 'b', 256);
	for (int v2 = 0; v2 < 2; v2++) {
		const char *via = v2 ? "node B read()" : "node A read()";
		long d;

		k = v2 ? r_pread_full(rf, rb, n + ps, 0) : pread_full(lf, rb, n + ps, 0);
		CHECK(k == (ssize_t)n, "%s returned %zd bytes, want %zu", via, k, n);
		d = memdiff(rb, model, n);
		CHECK(d < 0, "%s: offset %ld reads 0x%02x, want 0x%02x: %s (node A %ld stores + msync, node B %ld write() "
		      "pairs)", via, d, rb[d], model[d],
		      d % (long)ps >= 256 ? "node A's last mapped store was lost"
		      : rb[d] == '.'       ? "node B's write() was lost: node A wrote a stale copy of the page back"
					   : "node B's write() was lost",
		      stores, loops);
	}
	addmsg("node A %ld stores + msync, node B %ld write() pairs", stores, loops);
	munmap(map, n);
	return R_PASS;
}

/* ------------------------------------------------------------ tables */

#define F(x) "functions/" x ".html"

const struct test race_tests[] = {
	{ "mmap.pwrite_store_race", t_mmap_pwrite_store_race, 0, "XSH pwrite(), mmap(); XSH 2.9.7", F("pwrite"),
	  "Threads pwrite() into the first half and store through a shared mapping into the second half of the same "
	  "pages (holetest, xfstests generic/344 and 346): every pwrite() and every store is in the file." },
	{ "mmap.pwrite_store_statx", t_mmap_pwrite_store_statx, T_LINUX, "XSH pwrite(), mmap(); statx(2)",
	  "man2/statx.2.html",
	  "The same with another process calling statx(AT_STATX_FORCE_SYNC) on the file all the time, which makes "
	  "the client drop its page cache: no pwrite() is lost to a stale page written back (RED-57553)." },
	{ "mmap.dio_store_race", t_mmap_dio_store_race, T_LINUX, "open(2) O_DIRECT, XSH mmap(), msync()",
	  "man2/open.2.html",
	  "An O_DIRECT write of a page that a store has just dirtied wins over the store, while other pages are "
	  "stored and laundered at the same time; no store into the other pages is lost." },
	{ "mmap.truncate_inval_store", t_mmap_truncate_inval_store, 0, "XSH mmap() [SIGBUS], ftruncate(), msync()",
	  F("mmap"),
	  "After the file shrinks under a mapping, msync(MS_INVALIDATE) and a write() that grows it again, stores "
	  "inside the file never raise SIGBUS and reach the file." },
	{ "mmap.mapwrite_extend_read", t_mmap_mapwrite_extend_read, 0, "XSH read(), mmap(), ftruncate()", F("read"),
	  "After ftruncate() grows the file and a store through a new mapping fills the new part, read() inside the "
	  "file returns the stored data, never 0 bytes, and stat() the new size." },
};
const int n_race_tests = ARRAY_SIZE(race_tests);

const struct test remote_race_tests[] = {
	{ "remote.mmap_pwrite_statx", t_remote_mmap_pwrite_statx, T_REMOTE | T_LINUX,
	  "XSH pwrite(), mmap(); statx(2)", "man2/statx.2.html",
	  "holetest on node A while node B calls statx(AT_STATX_FORCE_SYNC) on the file all the time: every "
	  "pwrite() and every store is in the file, on both nodes." },
	{ "remote.mmap_pwrite_rwrite", t_remote_mmap_pwrite_rwrite, T_REMOTE, "XSH pwrite(), mmap(), write()",
	  F("pwrite"),
	  "holetest on node A while node B writes another page of the file all the time: every pwrite() and every "
	  "store is in the file, and node B's write too." },
	{ "remote.mmap_store_rwrite_race", t_remote_mmap_store_rwrite_race, T_REMOTE, "XSH mmap(), msync(), write()",
	  F("msync"),
	  "Node B writes the start of two pages while node A stores into their middle through its mapping and "
	  "calls msync, both all the time: neither node's data is lost." },
	{ "remote.truncate_regrow_read", t_remote_read_after_truncate_regrow, T_REMOTE,
	  "XSH read(), ftruncate(), fstat()", F("read"),
	  "After node B truncates a file node A has cached and writes it bigger again (with write() or a mapping), "
	  "node A sees the new size, the new data and zeros in the hole, with or without fsync or a mapping." },
};
const int n_remote_race_tests = ARRAY_SIZE(remote_race_tests);
