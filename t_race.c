// SPDX-License-Identifier: GPL-2.0
/*
 * Races between writes and stores through a shared mapping to the same pages,
 * while something drops the page cache under them: statx() with
 * AT_STATX_FORCE_SYNC, the other node's statx() or write(), an O_DIRECT write.
 * And size changes under a mapping: truncate, growth.  POSIX leaves a mapping's
 * view of the part a size change added or removed unspecified, so there a new
 * mapping must be right and an old one only warns.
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
	int fd, id, npages, nthreads, rounds, pass;	/* fd: where the pwrite()s go */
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

enum { HT_PLAIN, HT_STATX, HT_R_STATX, HT_R_WRITE, HT_DIO };

/*
 * HT_R_WRITE: node B pwrite()s 512 bytes of 'b' at len over and over, and
 * each pass truncates the file first.  Whether node B wrote again after the
 * truncate is up to timing, so either order is right: the model takes what
 * a read found there, all zeros or all 'b'.  A mix stays 'b' and fails.
 */
static bool ht_rwrite_model(unsigned char *m, const unsigned char *b, ssize_t k, size_t len)
{
	bool zero = k >= (ssize_t)(len + 512);

	for (size_t i = 0; zero && i < 512; i++)
		zero = !b[len + i];
	memset(m + len, zero ? 0 : 'b', 512);
	return !zero;
}

static int ht_run(int mode)
{
	static const char *load[] = {
		"no other load", "a child calling statx(AT_STATX_FORCE_SYNC) on the file",
		"node B calling statx(AT_STATX_FORCE_SYNC) on the file", "node B writing another page of the file",
		"pwrite()s through an O_DIRECT descriptor",
	};
	size_t ps = g_ps;
	int np = 32, nt = 4, slots = ps / 2 / SLOT > 256 ? 256 : ps / 2 / SLOT, rounds = slots / nt, pass;
	size_t len = (size_t)np * ps, flen = len + (mode == HT_R_WRITE ? ps : 0);
	unsigned char *m = amalloc(flen + ps), *rb = amalloc(flen + ps), *map;
	double t0 = now_s(), budget = g_timeout / 6.0;
	struct ht t[8];
	pthread_t th[8];
	long loops = -1, seq = -1, ops = 0;
	int fd, wfd, rf = -1, pfd = -1, fails = 0, met = 0, soft_dio = 0, soft_map = 0;
	char dio_msg[400] = "", sv[sizeof(g_msg)];
	pid_t child = -1;
	ssize_t k;

	t_sig_install();
	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	TRY(ftruncate(fd, flen));
	map = mmap(NULL, len, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	wfd = fd;
	if (mode == HT_DIO) {
		static const unsigned char zero[SLOT];

		wfd = open("f", O_RDWR | O_DIRECT);
		if (wfd < 0) {
			if (errno == EINVAL)
				SKIP("O_DIRECT not supported");
			FAIL("open O_DIRECT: %s", en(errno));
		}
		if (pwrite(wfd, zero, SLOT, SLOT) != SLOT) {
			if (errno == EINVAL)
				SKIP("O_DIRECT needs aligned I/O here: holetest's 8-byte pwrite()s cannot run");
			FAIL("O_DIRECT pwrite: %s", en(errno));
		}
	}
	if (mode == HT_STATX)
		child = loop_child(RL_STATX, -1, "f", 0, 0, 0, &pfd);
	if (mode == HT_R_STATX || mode == HT_R_WRITE) {
		rf = TRY(r_open("f", O_RDWR, 0));
		seq = mode == HT_R_STATX ? r_race_loop_send(RL_STATX, -1, "f", "stop", 0, 0, 0, g_timeout * 800L)
					 : r_race_loop_send(RL_PWRITE, rf, NULL, "stop", len, 512, 'b', g_timeout * 800L);
		CHECK(seq >= 0, "node B loop: %s", en(errno));
		if (!r_note_wait(seq, NOTE_RUNNING, 5000))
			SOFT("node B did not report within 5 s that its loop runs");
	}
	/* HT_R_WRITE goes on until node B's bytes landed in a pass (met): the race took place */
	for (pass = 0; pass == 0 || (now_s() - t0 < budget && (pass < 200 || (mode == HT_R_WRITE && !met)));
	     pass++) {
		if (pass) {
			/* a fresh hole for each pass, as holetest, and a mapping made after it (an old
			 * one's view of pages whose end-of-file status changed is unspecified) */
			munmap(map, len);
			TRY(ftruncate(fd, 0));
			TRY(ftruncate(fd, flen));
			map = mmap(NULL, len, RW, MAP_SHARED, fd, 0);
			CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
		}
		ht_model(m, ps, np, slots, pass);
		for (int i = 0; i < nt; i++) {
			t[i] = (struct ht){ .fd = wfd, .id = i, .npages = np, .nthreads = nt, .rounds = rounds,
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
		k = pread_full(fd, rb, flen + ps, 0);
		if (mode == HT_R_WRITE)
			met += ht_rwrite_model(m, rb, k, len);
		if (ht_compare("read()", pass, rb, k, m, flen, ps, np, nt)) {
			fails++;
		} else if ((k = dio_read_all("f", rb, flen + ps)) != -2) {
			if (mode == HT_R_WRITE)
				ht_rwrite_model(m, rb, k, len);
			strcpy(sv, g_msg);
			if (ht_compare("O_DIRECT read (the server's copy)", pass, rb, k, m, flen, ps, np, nt)) {
				/* O_DIRECT is Linux: only the tests tagged so fail on it */
				if (mode != HT_PLAIN && mode != HT_R_WRITE) {
					fails++;
				} else {
					if (!soft_dio++)
						snprintf(dio_msg, sizeof(dio_msg), "%s", g_msg);
					strcpy(g_msg, sv);
				}
			}
		}
		if (!fails) {
			int r = map_check_inval("the mapping", map, len, m, len, fd, -1);

			if (r < 0)
				fails++;
			soft_map += r > 0;
		}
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
		if (mode == HT_R_WRITE)
			ht_rwrite_model(m, rb, k, len);
		if (ht_compare("node B read() of the last pass", pass - 1, rb, k, m, flen, ps, np, nt))
			return R_FAIL;
	}
	if (mode == HT_R_WRITE && !met)
		SOFT("node B's writes never landed during a pass, so they never raced with node A's");
	if (mode == HT_R_WRITE) {
		/* the passes also accept zeros there: one write of node B after its loop must show */
		memset(rb, 'c', 512);
		CHECK(r_pwrite(rf, rb, 512, len) == 512, "node B pwrite: %s", en(errno));
		CHECK(pread_full(fd, rb, 512, len) == 512 && first_not(rb, 'c', 512) < 0,
		      "node A does not read the 512 bytes node B wrote at offset %zu after its loop", len);
	}
	addmsg("%ld pwrite()s and stores by %d threads into %d shared pages in %d passes (%.0f s) under %s", ops, nt,
	       np, pass, now_s() - t0, load[mode]);
	if (loops >= 0)
		addmsg("%ld loop calls", loops);
	munmap(map, len);
	if (soft_dio)
		SOFT("in %d passes an O_DIRECT read (Linux, not POSIX) disagreed with read() after msync and fsync; "
		     "first: %s", soft_dio, dio_msg);
	if (soft_map)
		SOFT("in %d passes the mapping showed the pwrite()s only after msync(MS_INVALIDATE) (POSIX allows this)",
		     soft_map);
	DONE();
}

static int t_mmap_pwrite_store_race(void) { return ht_run(HT_PLAIN); }
static int t_mmap_pwrite_store_statx(void) { return ht_run(HT_STATX); }
static int t_remote_mmap_pwrite_statx(void) { return ht_run(HT_R_STATX); }
static int t_remote_mmap_pwrite_rwrite(void) { return ht_run(HT_R_WRITE); }
static int t_mmap_dio_store_race(void) { return ht_run(HT_DIO); }

/* ------------------------------------------------------------ holes that a write() beyond EOF leaves */

/*
 * A write() that starts beyond EOF grows the file and leaves a hole between
 * the old EOF and the write.  The hole is part of the file: read() there
 * returns zeros for the whole length, never 0 bytes, and a mapping reads
 * zeros there and takes stores without SIGBUS.  fsx found both failing:
 * rw.fsx read 0 bytes inside such a hole, mmap.long_lived got SIGBUS storing
 * into one after the file had been shrunk first.  Each test runs all its
 * variants and lists the ones that fail.
 */

struct hv {
	int fails;
	char list[1500];
};

static void hv_fail(struct hv *h, const char *fmt, ...)
{
	size_t o = strlen(h->list);
	va_list ap;

	if (h->fails++ < 4 && o < sizeof(h->list) - 300) {
		o += snprintf(h->list + o, sizeof(h->list) - o, "%s", h->fails > 1 ? "; " : "");
		va_start(ap, fmt);
		vsnprintf(h->list + o, sizeof(h->list) - o, fmt, ap);
		va_end(ap);
	}
}

/*
 * read() beyond the old EOF after a write() beyond it grew the file.  What
 * happened to the old EOF page before decides: with the userspace data
 * cache, a store through a mapping into a partial EOF page, written back by
 * msync(), leaves reads stopping at the old EOF for good (rw.fsx).  A new
 * file for each case, so no case inherits state from another.
 */
static int t_rw_extend_hole_read(void)
{
	static const char *pn[] = {
		"nothing else", "read() of the whole file", "a mapping read the EOF page",
		"a store into the EOF page only, msync", "a store from the page before to EOF, msync",
		"a store into the EOF page, munmap without msync", "write() into the EOF page",
	};
	size_t ps = g_ps;
	const size_t s0s[] = { ps + 0x868, 2 * ps, 13 * ps + 0x868, 5000 };
	const size_t exts[] = { 0x100, ps + 0x100, 0x40000 };	/* the write() starts this far after the EOF page */
	unsigned char *model = amalloc(1 << 20), *rb = amalloc(1 << 20), *b = amalloc(4 * ps);
	struct hv h = { 0 };
	int variants = 0, by_p[7] = { 0 }, n_p[7] = { 0 }, by_s[4] = { 0 }, n_s[4] = { 0 }, soft5 = 0;

	static const char *tn[] = { "written", "written, ftruncate() to the same size",
				    "written 0x20000 bytes, ftruncate() down" };

	for (unsigned ti = 0; ti < ARRAY_SIZE(tn); ti++)
	for (unsigned si = 0; si < ARRAY_SIZE(s0s); si++)
		for (unsigned pi = 0; pi < ARRAY_SIZE(pn); pi++)
			for (unsigned ei = 0; ei < ARRAY_SIZE(exts); ei++) {
				size_t s0 = s0s[si], eofpg = (s0 - 1) & ~(ps - 1), pend = (s0 + ps - 1) & ~(ps - 1);
				size_t off = pend + exts[ei], len = 0x100, s1 = off + len;
				const size_t probes[][2] = {
					{ s0, 0x100 }, { pend, 0x100 }, { off - 0x100, 0x100 }, { eofpg, 2 * ps },
					{ off, len },
				};
				char fn[32], what[300], pf[600];
				size_t slo = 0, shi = 0;	/* stored by pi 5, no msync */
				struct stat st;
				int fd;

				variants++;
				snprintf(fn, sizeof(fn), "f%d", variants);
				fd = TRY(open(fn, O_RDWR | O_CREAT | O_TRUNC, 0644));
				memset(model, 0, s1 > 0x20000 ? s1 + ps : 0x20000 + ps);
				fill_rnd(model, ti == 2 ? 0x20000 : s0);
				CHECK(pwrite(fd, model, ti == 2 ? 0x20000 : s0, 0) == (ssize_t)(ti == 2 ? 0x20000 : s0), "pwrite: %s",
				      en(errno));
				if (ti)
					TRY(ftruncate(fd, s0));
				memset(model + s0, 0, (s1 > 0x20000 ? s1 : 0x20000) - s0);
				if (pi == 1)
					pread_full(fd, rb, s0 + ps, 0);
				if (pi >= 2 && pi <= 5) {
					size_t mo = pi == 4 && eofpg ? eofpg - ps / 2 : eofpg, pg = mo & ~(ps - 1);
					unsigned char *m = mmap(NULL, s0 - pg, pi == 2 ? PROT_READ : RW, MAP_SHARED, fd, pg);

					CHECK(m != MAP_FAILED, "mmap: %s", en(errno));
					if (pi == 2) {
						safe_copy(rb, m + (mo - pg), s0 - mo);
					} else {
						fill_rnd(b, s0 - mo);
						CHECK(!safe_copy(m + (mo - pg), b, s0 - mo), "SIGBUS storing inside the file");
						memcpy(model + mo, b, s0 - mo);
						if (pi != 5)
							TRY(msync(m, s0 - pg, MS_SYNC));
						else
							slo = mo, shi = s0;
					}
					munmap(m, s0 - pg);
				}
				if (pi == 6) {
					fill_rnd(b, s0 - eofpg);
					CHECK(pwrite(fd, b, s0 - eofpg, eofpg) == (ssize_t)(s0 - eofpg), "pwrite: %s",
					      en(errno));
					memcpy(model + eofpg, b, s0 - eofpg);
				}
				fill_rnd(b, len);
				CHECK(pwrite(fd, b, len, off) == (ssize_t)len, "pwrite: %s", en(errno));
				memcpy(model + off, b, len);
				snprintf(what, sizeof(what), "%s, size %#zx, %s, write() [%#zx,+%#zx)", tn[ti], s0, pn[pi], off,
					 len);
				int before = h.fails;

				/* read before any stat(): a stat() refreshes the size and hides the bug */
				for (int attempt = 0; attempt < 2; attempt++) {
					bool store_only = false;

					pf[0] = 0;
					for (unsigned qi = 0; qi < ARRAY_SIZE(probes); qi++) {
						size_t po = probes[qi][0], pl = probes[qi][1];
						ssize_t k;
						long d;

						if (po + pl > s1)
							pl = s1 - po;
						k = pread_full(fd, rb, pl, po);
						d = k == (ssize_t)pl ? memdiff(rb, model + po, pl) : -1;
						if (k != (ssize_t)pl) {
							snprintf(pf, sizeof(pf), "%s: read() [%#zx,+%#zx) returned %#zx%s", what, po,
								 pl, k < 0 ? 0 : (size_t)k,
								 k >= 0 && po + k == s0 ? " (stops at the old EOF)" : "");
							break;
						}
						if (d >= 0) {
							snprintf(pf, sizeof(pf), "%s: read() at %#zx reads 0x%02x, want 0x%02x%s",
								 what, po + d, rb[d], model[po + d],
								 attempt ? " (also after fsync)" : "");
							store_only = po + d >= slo && po + d < shi;
							break;
						}
					}
					if (!pf[0]) {
						soft5 += attempt;
						break;
					}
					/* a store whose mapping went without msync: fsync is where it must be in the file */
					if (attempt || !store_only) {
						hv_fail(&h, "%s", pf);
						break;
					}
					TRY(fsync(fd));
				}
				TRY(fstat(fd, &st));
				if (st.st_size != (off_t)s1 && h.fails == before)
					hv_fail(&h, "%s: fstat size %lld, want %#zx", what, (long long)st.st_size, s1);
				n_p[pi]++;
				n_s[si]++;
				by_p[pi] += h.fails != before;
				by_s[si] += h.fails != before;
				close(fd);
				unlink(fn);
			}
	if (h.fails) {
		char sum[600];
		size_t o = 0;

		o += snprintf(sum + o, sizeof(sum) - o, "failing cases by the old EOF page:");
		for (unsigned i = 0; i < ARRAY_SIZE(pn); i++)
			o += snprintf(sum + o, sizeof(sum) - o, " %s %d/%d;", pn[i], by_p[i], n_p[i]);
		o += snprintf(sum + o, sizeof(sum) - o, " by size:");
		for (unsigned i = 0; i < ARRAY_SIZE(s0s); i++)
			o += snprintf(sum + o, sizeof(sum) - o, " %#zx %d/%d;", s0s[i], by_s[i], n_s[i]);
		FAIL("%d of %d cases: %s. First: %s", h.fails, variants, sum, h.list);
	}
	addmsg("%d cases", variants);
	if (soft5)
		SOFT("%d times read() saw a store whose mapping was removed without msync only after fsync (POSIX allows this)",
		     soft5);
	DONE();
}

/*
 * rw.fsx's ops 886 to 905 (seed 2417283525) on one node, as they ran: the
 * whole file read, shrunk and grown by ftruncate(), a mapped write far out,
 * shrunk in steps to 0xd868, reads, mapped reads and writes inside that,
 * then two write()s beyond EOF and a read() in the second hole, which read 0
 * bytes with the userspace data cache.  Run a few times with other data.
 */
enum { FR_WRITE, FR_READ, FR_TRUNC, FR_FSYNC, FR_STAT, FR_MAPREAD, FR_MAPWRITE, FR_VERIFY };
static const struct { int op; long off, len; } fr_ops[] = {
	{ FR_VERIFY, 0, 0 }, { FR_TRUNC, 0x11fe8, 0 }, { FR_TRUNC, 0xfe6f4, 0 }, { FR_FSYNC, 0, 0 },
	{ FR_MAPWRITE, 0xa71a0, 0xd73d }, { FR_TRUNC, 0x9b346, 0 }, { FR_TRUNC, 0x246e3, 0 }, { FR_TRUNC, 0xd868, 0 },
	{ FR_READ, 0x1b90, 0x5c41 }, { FR_MAPREAD, 0x59f5, 0x65c4 }, { FR_MAPWRITE, 0xa243, 0x2545 },
	{ FR_READ, 0xbb0a, 0x60c }, { FR_STAT, 0, 0 }, { FR_MAPREAD, 0x1dea, 0xba7e }, { FR_FSYNC, 0, 0 },
	{ FR_READ, 0x30fc, 0xc714 }, { FR_MAPWRITE, 0xa239, 0x362f }, { FR_WRITE, 0x7a309, 0x6e10 },
	{ FR_WRITE, 0xd8436, 0x32bf }, { FR_READ, 0xc311d, 0x1241 }, { FR_VERIFY, 0, 0 },
};

static int t_rw_fsx_hole_replay(void)
{
	static const char *on[] = { "write", "read", "truncate", "fsync", "stat", "mapread", "mapwrite", "verify" };
	size_t ps = g_ps, cap = 1 << 20;
	unsigned char *model = amalloc(cap + ps), *rb = amalloc(cap + ps), *b = amalloc(cap);
	int fd;

	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	for (int run = 0; run < 8; run++) {
		size_t size = 0xe23d7;

		memset(model, 0, cap + ps);
		fill_rnd(model, size);
		TRY(ftruncate(fd, 0));
		CHECK(pwrite(fd, model, size, 0) == (ssize_t)size, "pwrite: %s", en(errno));
		for (unsigned i = 0; i < ARRAY_SIZE(fr_ops); i++) {
			long off = fr_ops[i].off, len = fr_ops[i].len, end = off + len;
			size_t pg = off & ~(ps - 1);
			struct stat st;
			unsigned char *m;
			ssize_t k;
			long d;

			switch (fr_ops[i].op) {
			case FR_WRITE:
				fill_rnd(b, len);
				CHECK(pwrite(fd, b, len, off) == len, "run %d op %u: pwrite: %s", run, i, en(errno));
				memcpy(model + off, b, len);
				if ((size_t)end > size)
					size = end;
				break;
			case FR_READ:
			case FR_VERIFY:
				if (fr_ops[i].op == FR_VERIFY) {
					off = 0;
					len = size;
				}
				if ((size_t)(off + len) > size)
					len = size > (size_t)off ? (long)size - off : 0;
				k = pread_full(fd, rb, len, off);
				CHECK(k == len, "run %d op %u (%s [%#lx,+%#lx), size %#zx after write()s beyond EOF at "
				      "0x7a309 and 0xd8436): pread returned %zd", run, i, on[fr_ops[i].op], off, len, size, k);
				d = memdiff(rb, model + off, len);
				CHECK(d < 0, "run %d op %u (%s): byte %#lx is 0x%02x, want 0x%02x", run, i, on[fr_ops[i].op],
				      off + d, rb[d], model[off + d]);
				break;
			case FR_TRUNC:
				TRY(ftruncate(fd, off));
				if ((size_t)off < size)
					memset(model + off, 0, size - off);
				size = off;
				break;
			case FR_FSYNC:
				TRY(fsync(fd));
				break;
			case FR_STAT:
				TRY(fstat(fd, &st));
				CHECK(st.st_size == (off_t)size, "run %d op %u: fstat size %lld, want %#zx", run, i,
				      (long long)st.st_size, size);
				break;
			case FR_MAPREAD:
			case FR_MAPWRITE:
				if ((size_t)end > size)
					end = size;
				len = end - off;
				m = mmap(NULL, end - pg, fr_ops[i].op == FR_MAPWRITE ? RW : PROT_READ, MAP_SHARED, fd, pg);
				CHECK(m != MAP_FAILED, "mmap: %s", en(errno));
				if (fr_ops[i].op == FR_MAPWRITE) {
					fill_rnd(b, len);
					CHECK(!safe_copy(m + (off - pg), b, len), "run %d op %u: SIGBUS storing inside the file",
					      run, i);
					memcpy(model + off, b, len);
					TRY(msync(m, end - pg, MS_SYNC));
				} else {
					CHECK(!safe_copy(rb, m + (off - pg), len), "run %d op %u: SIGBUS reading inside the file",
					      run, i);
					d = memdiff(rb, model + off, len);
					CHECK(d < 0, "run %d op %u: mapread byte %#lx is 0x%02x, want 0x%02x", run, i, off + d,
					      rb[d], model[off + d]);
				}
				munmap(m, end - pg);
				break;
			}
		}
	}
	return R_PASS;
}

/*
 * mmap.long_lived's SIGBUS: grow the file with ftruncate(), shrink it, store
 * into what is left, fsync, read the mapping, then write() beyond EOF and
 * store into the hole that left, through the mapping that was there all
 * along.  Its view of pages whose end-of-file status changed since mmap() is
 * unspecified, so a variant that fails there runs again with a mapping made
 * after each size change, which must work.
 */
static int t_mmap_shrink_extend_store(void)
{
	static const char *pn[] = { "", ", the mapping read first", ", write() into the hole first" };
	size_t ps = g_ps, ml = 8 * ps;
	const size_t shrink[] = { 0x2e2, 0, ps - 1, ps + 5, 3 * ps };
	const size_t ext[][2] = { { 0x72d0, 0xc2a }, { 4 * ps + 100, 64 }, { 7 * ps, ps } };
	unsigned char *model = amalloc(ml + ps), *b = amalloc(ml), *map;
	char first_soft[600] = "";
	struct hv h = { 0 };
	int fd, variants = 0, soft = 0;

	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	map = mmap(NULL, ml, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	for (unsigned si = 0; si < ARRAY_SIZE(shrink); si++)
		for (unsigned ei = 0; ei < ARRAY_SIZE(ext); ei++)
			for (int pre = 0; pre < 3; pre++) {
				size_t s1 = shrink[si], off = ext[ei][0], len = ext[ei][1], s2 = off + len;

				if (off <= s1 || s2 > ml)
					continue;
				variants++;
				for (int fresh = 0; fresh < 2; fresh++) {
					size_t hole = (s1 + ps) & ~(ps - 1), o, l;
					unsigned char *mp = map;
					char what[200], why[500] = "";
					int s = 0;

					memset(model, 0, ml + ps);
					TRY(ftruncate(fd, 0));
					TRY(ftruncate(fd, 0x8000 < ml ? 0x8000 : ml));
					TRY(ftruncate(fd, s1));
					snprintf(what, sizeof(what), "ftruncate to %#x, then to %#zx%s, write() [%#zx,+%#zx)%s",
						 0x8000, s1, pn[pre], off, len, fresh ? ", new mappings" : "");
					if (fresh) {
						mp = mmap(NULL, ml, RW, MAP_SHARED, fd, 0);
						CHECK(mp != MAP_FAILED, "mmap: %s", en(errno));
					}
					if (s1) {
						l = s1 < 0xdf ? s1 : 0xdf;
						fill_rnd(b, l);
						if ((s = safe_copy(mp + (s1 - l), b, l)))
							snprintf(why, sizeof(why), "%s: %s storing inside the shrunk file", what,
								 strsignal(s));
						memcpy(model + s1 - l, b, l);
					}
					TRY(fsync(fd));
					if (!s && pre == 1)
						safe_copy(b, mp, (s1 + ps - 1) / ps * ps);
					if (pre == 2 && hole + 16 < off) {
						CHECK(pwrite(fd, "H", 1, hole + 8) == 1, "pwrite: %s", en(errno));
						model[hole + 8] = 'H';
					}
					fill_rnd(b, len);
					CHECK(pwrite(fd, b, len, off) == (ssize_t)len, "pwrite: %s", en(errno));
					memcpy(model + off, b, len);
					if (fresh) {
						TRY(msync(mp, ml, MS_SYNC));
						munmap(mp, ml);
						mp = mmap(NULL, ml, RW, MAP_SHARED, fd, 0);
						CHECK(mp != MAP_FAILED, "mmap: %s", en(errno));
					}
					/* the store that got SIGBUS in mmap.long_lived, then one into every page of the hole */
					o = 0xae9 < off ? 0xae9 : 0;
					l = off - o < 0x111b ? off - o : 0x111b;
					fill_rnd(b, l);
					if (!s && (s = safe_copy(mp + o, b, l)))
						snprintf(why, sizeof(why), "%s: %s storing [%#zx,+%#zx) inside the file (size %#zx)",
							 what, strsignal(s), o, l, s2);
					memcpy(model + o, b, l);
					for (size_t p = s1 & ~(ps - 1); !s && p < off; p += ps) {
						size_t at = p + ps / 2 < off ? p + ps / 2 : off - 1;

						if (at < s1)
							continue;
						if ((s = safe_copy(mp + at, "S", 1)))
							snprintf(why, sizeof(why), "%s: %s storing at %#zx, in the hole (size %#zx)",
								 what, strsignal(s), at, s2);
						model[at] = 'S';
					}
					if (!s) {
						TRY(msync(mp, ml, MS_SYNC));
						if (read_cmp(fd, model, s2, ml + ps, what) ||
						    map_check(what, mp, model, (s2 + ps - 1) / ps * ps)) {
							snprintf(why, sizeof(why), "%s", g_msg);
							g_msg[0] = 0;
						}
					}
					if (fresh)
						munmap(mp, ml);
					if (!why[0]) {
						soft += fresh;
						break;
					}
					if (fresh) {
						hv_fail(&h, "%s", why);
					} else if (!first_soft[0]) {
						snprintf(first_soft, sizeof(first_soft), "%s", why);
					}
				}
			}
	munmap(map, ml);
	if (h.fails)
		FAIL("%d of %d variants: %s", h.fails, variants, h.list);
	addmsg("%d variants", variants);
	if (soft)
		SOFT("%d variants worked only through mappings made after the size changes (unspecified for the old "
		     "one); first: %s", soft, first_soft);
	DONE();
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
	int lf, rf, soft = 0;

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
			/* pages wholly below s1 kept their data and end-of-file status: the old mapping must
			 * show them; beyond, it is unspecified, and a new mapping must */
			size_t pend = (s2 + ps - 1) / ps * ps, keep = s1 & ~(ps - 1);
			int s = safe_copy(rb, map, keep);

			CHECK(!s, "%s: node A's mapping: %s inside the file, below the truncate", what, strsignal(s));
			d = memdiff(rb, model, keep);
			CHECK(d < 0, "%s: node A's mapping shows 0x%02x at %ld, want 0x%02x (below the truncate)", what,
			      rb[d], d, model[d]);
			s = safe_copy(rb + keep, map + keep, (pend < cap ? pend : cap) - keep);
			d = s ? 0 : memdiff(rb, model, s2);
			if (s || d >= 0) {
				snprintf(what + strlen(what), sizeof(what) - strlen(what), "; node A's old mapping %s",
					 s ? strsignal(s) : "shows other data");
				if (map_check_fresh(what, lf, model, s2))
					return R_FAIL;
				soft++;
			}
			munmap(map, cap);
			map = NULL;
		}
	}
	if (soft)
		SOFT("in %d rounds node A's mapping made before node B's truncate and regrowth did not show the new part "
		     "(unspecified); a new mapping did", soft);
	DONE();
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
	while (!r_done(seq)) {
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
	{ "mmap.pwrite_store_race", t_mmap_pwrite_store_race, 0, "XSH pwrite(), write() DESCRIPTION, mmap(); XSH 2.9.7",
	  F("pwrite"),
	  "Threads pwrite() into the first half and store through a shared mapping into the second half of the same "
	  "pages (holetest, xfstests generic/344 and 346): every pwrite() and every store is in the file (read() "
	  "after msync); the mapping shows the pwrite()s (after msync(MS_INVALIDATE) at the latest)." },
	{ "mmap.pwrite_store_statx", t_mmap_pwrite_store_statx, T_LINUX, "XSH pwrite(), mmap(); statx(2)",
	  "man2/statx.2.html",
	  "The same with another process calling statx(AT_STATX_FORCE_SYNC) on the file all the time, which makes "
	  "the client drop its page cache: no pwrite() is lost to a stale page written back (RED-57553)." },
	{ "mmap.dio_store_race", t_mmap_dio_store_race, T_LINUX, "open(2) O_DIRECT, XSH pwrite(), mmap()",
	  "man2/open.2.html",
	  "holetest with the pwrite()s going through an O_DIRECT descriptor (the path every write takes with "
	  "all-DIO): every O_DIRECT pwrite() and every store is in the file (xfstests generic/344 and 346)." },
	{ "mmap.shrink_extend_store", t_mmap_shrink_extend_store, 0, "XSH mmap(), ftruncate(), write()",
	  F("mmap"),
	  "After the file shrinks and a write() beyond EOF grows it again, a mapping takes stores in the hole that "
	  "write() left without SIGBUS, and they reach the file (fsx mmap.long_lived); one made before the size "
	  "changes only warns, as its view of those pages is unspecified." },
	{ "rw.fsx_hole_replay", t_rw_fsx_hole_replay, 0, "XSH write(), read(), ftruncate(), mmap()", F("read"),
	  "rw.fsx's ops 886 to 905 (seed 2417283525) as they ran: after shrinking and two write()s beyond EOF, "
	  "read() in the hole returns zeros, never 0 bytes." },
	{ "rw.extend_hole_read", t_rw_extend_hole_read, 0, "XSH write(), read() DESCRIPTION", F("read"),
	  "After a write() beyond EOF, read() past the old EOF returns the hole's zeros and the new data, never "
	  "stops at the old EOF, whatever happened to the old EOF page before: a store through a mapping and "
	  "msync, munmap (the store after fsync at the latest), a read or a write (fsx rw.fsx)." },
};
const int n_race_tests = ARRAY_SIZE(race_tests);

const struct test remote_race_tests[] = {
	{ "remote.mmap_pwrite_statx", t_remote_mmap_pwrite_statx, T_REMOTE | T_LINUX,
	  "XSH pwrite(), mmap(); statx(2)", "man2/statx.2.html",
	  "holetest on node A while node B calls statx(AT_STATX_FORCE_SYNC) on the file all the time: every "
	  "pwrite() and every store is in the file, on both nodes." },
	{ "remote.mmap_pwrite_rwrite", t_remote_mmap_pwrite_rwrite, T_REMOTE,
	  "XSH pwrite(), mmap(), write() DESCRIPTION", F("pwrite"),
	  "holetest on node A while node B writes another page of the file all the time: every pwrite() and every "
	  "store is in the file, and node B's write too." },
	{ "remote.mmap_store_rwrite_race", t_remote_mmap_store_rwrite_race, T_REMOTE,
	  "XSH mmap(), msync(), write() DESCRIPTION", F("msync"),
	  "Node B writes the start of two pages while node A stores into their middle through its mapping and "
	  "calls msync, both all the time: neither node's data is lost." },
	{ "remote.truncate_regrow_read", t_remote_read_after_truncate_regrow, T_REMOTE,
	  "XSH read(), ftruncate(), fstat(), mmap()", F("read"),
	  "After node B truncates a file node A has cached and writes it bigger again (with write() or a mapping), "
	  "node A sees the new size, the new data and zeros in the hole, with or without fsync or a mapping (a "
	  "mapping made before shows the new part, or else a new one does)." },
};
const int n_remote_race_tests = ARRAY_SIZE(remote_race_tests);
