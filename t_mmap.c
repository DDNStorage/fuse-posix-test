// SPDX-License-Identifier: GPL-2.0
/*
 * mmap: long-lived mappings against a model, growth, msync and munmap,
 * protection, remapping, advice, locking, MAP_FIXED, holes and errors; and
 * the same across two nodes, where a mapping on one node must follow the
 * other node's writes, truncates and stores.
 */
#include "fp.h"

#ifndef MADV_COLD
#define MADV_COLD 20
#endif
#ifndef MADV_PAGEOUT
#define MADV_PAGEOUT 21
#endif
#ifndef MADV_POPULATE_READ
#define MADV_POPULATE_READ 22
#endif
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif

#define RW (PROT_READ | PROT_WRITE)

static const char *sig(int s)
{
	return s ? strsignal(s) : "no signal";
}

/*
 * What POSIX promises of a MAP_SHARED mapping:
 *  - its stores reach the file (read(), other nodes) with msync(MS_SYNC);
 *  - write() data shows in a mapping made before the write only after
 *    msync(MS_INVALIDATE), and only once it is in storage (XBD 4.11:
 *    fsync);
 *  - references to parts the file gained or lost after mmap() are
 *    unspecified (XSH mmap()), except SIGBUS on whole pages ftruncate()
 *    discarded; a mapping made afterwards must show the file.
 * Checks beyond that are retried at the point POSIX gives: still wrong
 * there fails, right only there WARNs.
 */

/* map_check, else fsync the writer (lfd here, rfd on node B, -1 none),
 * msync(MS_ASYNC | MS_INVALIDATE) and again: 0, 1 only then, -1 failed */
int map_check_inval(const char *what, unsigned char *map, size_t mlen, const unsigned char *model, size_t len,
		    int lfd, int rfd)
{
	char w2[200], sv[sizeof(g_msg)];

	strcpy(sv, g_msg);
	if (!map_check(what, map, model, len))
		return 0;
	if (lfd >= 0)
		fsync(lfd);
	if (rfd >= 0)
		r_fsync(rfd);
	msync(map, mlen, MS_ASYNC | MS_INVALIDATE);
	snprintf(w2, sizeof(w2), "%s (also after fsync and msync(MS_INVALIDATE))", what);
	if (map_check(w2, map, model, len))
		return -1;
	strcpy(g_msg, sv);
	return 1;
}

/* the same for node B's mapping id */
static int r_map_check_inval(const char *what, int id, const unsigned char *model, size_t len, int lfd, int rfd)
{
	unsigned char *rb = amalloc(len);
	long d = -1;

	for (int attempt = 0; attempt < 2; attempt++) {
		if (r_mread(id, 0, rb, len) != (ssize_t)len) {
			setmsg("%s: node B's mapping: %s inside the file%s", what, errno == EFAULT ? "SIGBUS" : en(errno),
			       attempt ? " (also after fsync and msync(MS_INVALIDATE))" : "");
			return -1;
		}
		d = memdiff(rb, model, len);
		if (d < 0)
			return attempt;
		if (attempt)
			break;
		if (lfd >= 0)
			fsync(lfd);
		if (rfd >= 0)
			r_fsync(rfd);
		r_msync(id, MS_ASYNC | MS_INVALIDATE);
	}
	setmsg("%s: node B's mapping shows 0x%02x at offset %ld, want 0x%02x (also after fsync and msync(MS_INVALIDATE))",
	       what, rb[d], d, model[d]);
	return -1;
}

/* a mapping made now of fd must show the file: 0, or -1 (message set) */
int map_check_fresh(const char *what, int fd, const unsigned char *model, size_t len)
{
	unsigned char *m = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
	char w2[200];
	int r;

	if (m == MAP_FAILED) {
		setmsg("%s: mmap: %s", what, en(errno));
		return -1;
	}
	snprintf(w2, sizeof(w2), "%s (also through a new mapping)", what);
	r = map_check(w2, m, model, len);
	munmap(m, len);
	return r;
}

/* the same on node B, of its descriptor rfd */
static int r_map_check_fresh(const char *what, int rfd, const unsigned char *model, size_t len)
{
	unsigned char *rb = amalloc(len);
	int id = r_mmap(rfd, len, 0, 0);
	ssize_t k;
	long d;

	if (id < 0) {
		setmsg("%s: node B mmap: %s", what, en(errno));
		return -1;
	}
	k = r_mread(id, 0, rb, len);
	r_munmap(id);
	if (k != (ssize_t)len) {
		setmsg("%s: node B's new mapping: %s inside the file", what, errno == EFAULT ? "SIGBUS" : en(errno));
		return -1;
	}
	d = memdiff(rb, model, len);
	if (d >= 0) {
		setmsg("%s: node B's mapping shows 0x%02x at offset %ld, want 0x%02x (also through a new mapping)", what,
		       rb[d], d, model[d]);
		return -1;
	}
	return 0;
}

/*
 * A mapping made before the file grew or shrank: map_check_inval, and if
 * that fails a new mapping of ffd must show the file.  0, 1 only after
 * MS_INVALIDATE, 2 only through a new mapping, -1 failed.
 */
static int map_check_grown(const char *what, unsigned char *map, size_t mlen, const unsigned char *model,
			   size_t len, int lfd, int rfd, int ffd)
{
	char sv[sizeof(g_msg)];
	int r;

	strcpy(sv, g_msg);
	r = map_check_inval(what, map, mlen, model, len, lfd, rfd);
	if (r >= 0)
		return r;
	if (map_check_fresh(what, ffd, model, len))
		return -1;
	strcpy(g_msg, sv);
	return 2;
}

static int r_map_check_grown(const char *what, int id, const unsigned char *model, size_t len, int lfd, int rfd,
			     int rffd)
{
	char sv[sizeof(g_msg)];
	int r;

	strcpy(sv, g_msg);
	r = r_map_check_inval(what, id, model, len, lfd, rfd);
	if (r >= 0)
		return r;
	if (r_map_check_fresh(what, rffd, model, len))
		return -1;
	strcpy(g_msg, sv);
	return 2;
}

/* WARN for what map_check_grown and r_map_check_grown returned */
static void grown_soft(int r, const char *what)
{
	if (r == 1)
		SOFT("%s: the mapping showed it only after fsync and msync(MS_INVALIDATE)", what);
	else if (r == 2)
		SOFT("%s: only a new mapping shows it (for a mapping made before the size change POSIX leaves it unspecified)",
		     what);
}

/*
 * A store of len bytes at off through map, into a part the file gained
 * after mmap() (unspecified): after msync(MS_SYNC) read() (here on fd, or
 * on node B's rrf) must show the size bytes of the model.  If not, write()
 * back what the file held and store through a new mapping, which must
 * work.  0, 1 only through the new mapping, -1 failed.
 */
static int store_grown(const char *what, int fd, int rrf, unsigned char *map, size_t mlen, unsigned char *model,
		       size_t size, size_t off, const void *b, size_t len)
{
	unsigned char *old = amalloc(size), *m;
	char sv[sizeof(g_msg)], w2[200];
	int s;

	memcpy(old, model, size);
	memcpy(model + off, b, len);
	strcpy(sv, g_msg);
	s = safe_copy(map + off, b, len);
	if (!s && !msync(map, mlen, MS_SYNC) &&
	    !(rrf >= 0 ? r_read_cmp(rrf, model, size, size + g_ps, what) : read_cmp(fd, model, size, size + g_ps, what)))
		return 0;
	if (pwrite(fd, old, size, 0) != (ssize_t)size) {
		setmsg("%s: pwrite: %s", what, en(errno));
		return -1;
	}
	m = mmap(NULL, size, RW, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) {
		setmsg("%s: mmap: %s", what, en(errno));
		return -1;
	}
	s = safe_copy(m + off, b, len);
	msync(m, size, MS_SYNC);
	munmap(m, size);
	if (s) {
		setmsg("%s: %s storing through a new mapping inside the file", what, strsignal(s));
		return -1;
	}
	snprintf(w2, sizeof(w2), "%s (also through a new mapping)", what);
	if (rrf >= 0 ? r_read_cmp(rrf, model, size, size + g_ps, w2) : read_cmp(fd, model, size, size + g_ps, w2))
		return -1;
	strcpy(g_msg, sv);
	SOFT("%s: the store through the mapping made before the file grew did not reach the file (unspecified); one through a new mapping did",
	     what);
	return 1;
}

/* ------------------------------------------------------------ long-lived mappings */

struct mnode {
	bool remote;
	int fd, id;
	unsigned char *map;
};

static size_t g_ml;

static int mn_store(struct mnode *n, size_t off, const void *b, size_t len)
{
	if (n->remote)
		return r_mwrite(n->id, off, b, len) == (ssize_t)len ? 0 : -1;
	if (safe_copy(n->map + off, b, len)) {
		errno = EFAULT;
		return -1;
	}
	return 0;
}

static int mn_load(struct mnode *n, size_t off, void *b, size_t len)
{
	if (n->remote)
		return r_mread(n->id, off, b, len) == (ssize_t)len ? 0 : -1;
	if (safe_copy(b, n->map + off, len)) {
		errno = EFAULT;
		return -1;
	}
	return 0;
}

static int mn_msync(struct mnode *n, int flags)
{
	return n->remote ? r_msync(n->id, flags) : msync(n->map, g_ml, flags);
}

static ssize_t mn_pwrite(struct mnode *n, const void *b, size_t len, off_t off)
{
	return n->remote ? r_pwrite(n->fd, b, len, off) : pwrite(n->fd, b, len, off);
}

static ssize_t mn_pread(struct mnode *n, void *b, size_t len, off_t off)
{
	return n->remote ? r_pread_full(n->fd, b, len, off) : pread_full(n->fd, b, len, off);
}

static int mn_ftruncate(struct mnode *n, off_t len)
{
	return n->remote ? r_ftruncate(n->fd, len) : ftruncate(n->fd, len);
}

static int mn_fsync(struct mnode *n)
{
	return n->remote ? r_fsync(n->fd) : fsync(n->fd);
}

static int mn_fstat(struct mnode *n, struct stat *st)
{
	return n->remote ? r_fstat(n->fd, st) : fstat(n->fd, st);
}

#define LL_HIST 16
struct lhist {
	long i;
	char node;
	const char *op;
	long off, len;
};

static char ll_hbuf[2048];

static const char *ll_hist(struct lhist *h, long upto)
{
	size_t o = 0;

	ll_hbuf[0] = 0;
	for (long i = upto - LL_HIST + 1; i <= upto; i++) {
		struct lhist *e;

		if (i < 0)
			continue;
		if (o >= sizeof(ll_hbuf) - 64)
			break;
		e = &h[i % LL_HIST];
		o += snprintf(ll_hbuf + o, sizeof(ll_hbuf) - o, " [%ld %c %s 0x%lx+0x%lx]", e->i, e->node,
			      e->op ? e->op : "?", e->off, e->len);
	}
	return ll_hbuf;
}

/* pages from the one holding byte min(a,b) to the one holding max(a,b)-1 changed their end-of-file status */
static void ll_mark(unsigned char *chg, size_t a, size_t b)
{
	size_t lo = a < b ? a : b, hi = a < b ? b : a;

	for (size_t p = lo / g_ps; lo < hi && p <= (hi - 1) / g_ps; p++)
		chg[p] = 1;
}

/* a new mapping of node n's descriptor against the model's [0, pend) */
static int ll_fresh(struct mnode *n, const unsigned char *model, size_t pend, unsigned char *rb, char *why, size_t wl)
{
	long d;

	if (!pend)
		return 0;
	if (n->remote) {
		int id = r_mmap(n->fd, pend, 0, 0);
		ssize_t k = id < 0 ? -1 : r_mread(id, 0, rb, pend);

		if (id >= 0)
			r_munmap(id);
		if (k != (ssize_t)pend) {
			snprintf(why, wl, "a new mapping: %s", errno == EFAULT ? "SIGBUS inside the file" : en(errno));
			return -1;
		}
	} else {
		unsigned char *m = mmap(NULL, pend, PROT_READ, MAP_SHARED, n->fd, 0);
		int s;

		if (m == MAP_FAILED) {
			snprintf(why, wl, "mmap: %s", en(errno));
			return -1;
		}
		s = safe_copy(rb, m, pend);
		munmap(m, pend);
		if (s) {
			snprintf(why, wl, "a new mapping: %s inside the file", strsignal(s));
			return -1;
		}
	}
	d = memdiff(rb, model, pend);
	if (d >= 0) {
		snprintf(why, wl, "the mapping shows 0x%02x at offset %ld, want 0x%02x, also a new one", rb[d], d, model[d]);
		return -1;
	}
	return 0;
}

/* a store through a new mapping of node n, made to MS_SYNC at once */
static int ll_store_fresh(struct mnode *n, size_t size, size_t off, const void *b, size_t len)
{
	int r;

	if (n->remote) {
		int id = r_mmap(n->fd, size, 1, 0);

		if (id < 0)
			return -1;
		r = r_mwrite(id, off, b, len) == (ssize_t)len && !r_msync(id, MS_SYNC) ? 0 : -1;
		r_munmap(id);
		return r;
	} else {
		unsigned char *m = mmap(NULL, size, RW, MAP_SHARED, n->fd, 0);

		if (m == MAP_FAILED)
			return -1;
		if (safe_copy(m + off, b, len)) {
			errno = EFAULT;
			r = -1;
		} else {
			r = msync(m, size, MS_SYNC);
		}
		munmap(m, size);
		return r;
	}
}

/*
 * A store through an old mapping into a page whose end-of-file status
 * changed since mmap() (org 'G') need not reach the file.  If read() on
 * node n differs from the model only in such bytes, write() the model's
 * bytes there (they become 'W'): 1 if it did, 0 if there was nothing to
 * do, -1 if a byte that is not 'G' differs or a write() failed.
 */
static int ll_fix_grown(struct mnode *n, const unsigned char *model, unsigned char *org, size_t size,
			unsigned char *rb)
{
	ssize_t k = mn_pread(n, rb, g_ml + g_ps, 0);
	int fixed = 0;

	if (k != (ssize_t)size)
		return -1;
	for (size_t o = 0; o < size; o++)
		if (rb[o] != model[o] && org[o] != 'G')
			return -1;
	for (size_t o = 0; o < size;) {
		size_t e = o;

		while (e < size && rb[e] != model[e])
			e++;
		if (e > o) {
			if (mn_pwrite(n, model + o, e - o, o) != (ssize_t)(e - o))
				return -1;
			memset(org + o, 'W', e - o);
			fixed = 1;
		}
		o = e + 1;
	}
	return fixed;
}

/*
 * Node ni's mapping against the model: the file, the zero tail of the EOF
 * page, SIGBUS on the page after it.  A mismatch is retried after fsync on
 * both nodes, the other node's MS_SYNC and MS_INVALIDATE here; one left in
 * a page whose end-of-file status changed since mmap() (chg) is then
 * checked through a new mapping.  0 fine, -1 failed (why); bit 0: only
 * after the retry, bit 1: no SIGBUS beyond EOF on a two-node run, bit 2:
 * only a new mapping was right.
 */
static int ll_map_check(struct mnode *nodes, int ni, bool two, const unsigned char *model, const unsigned char *chg,
			unsigned char *org, size_t size, unsigned char *rb, char *why, size_t wl)
{
	struct mnode *n = &nodes[ni];
	size_t ps = g_ps, pend = (size + ps - 1) / ps * ps;
	int res = 0;

	for (int attempt = 0; attempt < 2; attempt++) {
		long bad = -1, grown = -1;

		for (size_t p = 0; p < pend; p += ps) {
			long d;

			if (mn_load(n, p, rb + p, ps)) {
				if (errno != EFAULT || !chg[p / ps]) {
					snprintf(why, wl, "%s reading the mapping at offset %zu inside the file (size %zu)",
						 errno == EFAULT ? "SIGBUS" : en(errno), p, size);
					return -1;
				}
				if (grown < 0)
					grown = p;
				continue;
			}
			d = memdiff(rb + p, model + p, ps);
			if (d < 0)
				continue;
			if (chg[p / ps]) {
				if (grown < 0)
					grown = p + d;
			} else if (bad < 0) {
				bad = p + d;
			}
		}
		if (bad < 0 && grown < 0)
			break;
		if (!attempt) {
			for (int k = 0; k < (two ? 2 : 1); k++)
				mn_fsync(&nodes[k]);
			if (two)
				mn_msync(&nodes[!ni], MS_SYNC);
			mn_msync(n, MS_ASYNC | MS_INVALIDATE);
			res |= 1;
			continue;
		}
		if (bad >= 0) {
			snprintf(why, wl, "the mapping shows 0x%02x at offset %ld, want 0x%02x%s (also after fsync,%s msync(MS_INVALIDATE) here)",
				 rb[bad], bad, model[bad], (size_t)bad >= size ? " (in the EOF page, beyond EOF)" : "",
				 two ? " the other node's MS_SYNC and" : "");
			return -1;
		}
		if (ll_fresh(n, model, pend, rb, why, wl) &&
		    (ll_fix_grown(n, model, org, size, rb) <= 0 || ll_fresh(n, model, pend, rb, why, wl)))
			return -1;
		res |= 4;
	}
	if (pend + ps <= g_ml && mn_load(n, pend, rb, 1) == 0) {
		if (!two) {
			snprintf(why, wl, "no SIGBUS reading the page after EOF (size %zu)", size);
			return -1;
		}
		res |= 2;
	}
	return res;
}

/*
 * read() against the model.  A byte a write() or ftruncate() set last
 * (org 'W' or 'T') must be there at once; mapped stores after both nodes'
 * MS_SYNC at the latest, except those into pages whose end-of-file status
 * changed since mmap() ('G'), which need not get there at all.  0, 1 only
 * after the msync, 2 'G' bytes missing (written now), -1 failed (why).
 */
static int ll_read_check(struct mnode *nodes, int ni, bool two, const unsigned char *model, unsigned char *org,
			 size_t size, unsigned char *rb, char *why, size_t wl)
{
	for (int attempt = 0; attempt < 2; attempt++) {
		ssize_t k = mn_pread(&nodes[ni], rb, g_ml + g_ps, 0);
		long d = k == (ssize_t)size ? memdiff(rb, model, size) : -1;

		if (k != (ssize_t)size) {
			snprintf(why, wl, "read() returned %zd bytes, want %zu (%s)", k, size, k < 0 ? en(errno) : "size");
			return -1;
		}
		if (d < 0)
			return attempt;
		for (size_t o = d; o < size; o++)
			if (rb[o] != model[o] && org[o] != 'S' && org[o] != 'G') {
				snprintf(why, wl, "read() returns 0x%02x at offset %zu, want 0x%02x, which %s put there%s", rb[o], o,
					 model[o], org[o] == 'T' ? "ftruncate()" : "write()",
					 attempt ? " (after the mappings' msync)" : "");
				return -1;
			}
		if (attempt) {
			for (size_t o = d; o < size; o++)
				if (rb[o] != model[o] && org[o] != 'G') {
					snprintf(why, wl, "read() returns 0x%02x at offset %zu, want 0x%02x from a mapped store (also after msync(MS_SYNC) of the mappings)",
						 rb[o], o, model[o]);
					return -1;
				}
			if (ll_fix_grown(&nodes[ni], model, org, size, rb) < 0) {
				snprintf(why, wl, "pwrite of the stores that did not reach the file: %s", en(errno));
				return -1;
			}
			return 2;
		}
		for (int n = 0; n < (two ? 2 : 1); n++)
			mn_msync(&nodes[n], MS_SYNC);
	}
	return 0;
}

#define LL_FAIL(...) do {							\
	char _m[700];								\
	snprintf(_m, sizeof(_m), __VA_ARGS__);					\
	FAIL("op %ld on node %c: %s; seed %u (-s), last ops:%s", i, h->node, _m, \
	     g_seed, ll_hist(hist, i));						\
} while (0)

static int ll_run(bool two)
{
	static const int sfl[] = { MS_SYNC, MS_ASYNC, MS_ASYNC | MS_INVALIDATE, MS_SYNC | MS_INVALIDATE };
	static const char *sfn[] = { "msync", "msync_async", "msync_async_inval", "msync_sync_inval" };
	size_t ps = g_ps, ml = 8 * ps, size = 5 * ps + 123;
	unsigned char *model = amalloc(ml + ps), *buf = amalloc(ml + ps), *rb = amalloc(ml + 2 * ps);
	/*
	 * what last set each byte: 'S' a mapped store, 'G' one into a page whose end-of-file status
	 * changed since mmap() (chg, per page), 'W' write(), 'T' ftruncate()
	 */
	unsigned char *org = amalloc(ml + ps), *chg = amalloc(ml / ps + 2);
	long ops = two ? g_fsx_ops / 2 : g_fsx_ops;
	int soft_map = 0, soft_read = 0, soft_sigbus = 0, soft_grow = 0, soft_gstore = 0, r;
	struct mnode nodes[2];
	struct lhist hist[LL_HIST];
	char why[600];
	struct stat st;

	memset(nodes, 0, sizeof(nodes));
	memset(hist, 0, sizeof(hist));
	g_ml = ml;
	pattern(model, size, 61);
	memset(org, 'W', ml + ps);
	TRY(mkfile("ll", model, size));
	nodes[0].fd = TRY(open("ll", O_RDWR));
	nodes[0].map = mmap(NULL, ml, RW, MAP_SHARED, nodes[0].fd, 0);
	CHECK(nodes[0].map != MAP_FAILED, "mmap: %s", en(errno));
	if (two) {
		nodes[1].remote = true;
		nodes[1].fd = TRY(r_open("ll", O_RDWR, 0));
		nodes[1].id = TRY(r_mmap(nodes[1].fd, ml, 1, 0));
	}
	for (long i = 0; i < ops; i++) {
		int ni = two ? (int)(rnd() & 1) : 0, f;
		struct mnode *n = &nodes[ni];
		struct lhist *h = &hist[i % LL_HIST];
		long off, len;
		ssize_t k;

		*h = (struct lhist){ .i = i, .node = 'A' + ni };
		switch (rnd() % 10) {
		case 0: case 1: case 2:
			h->op = "store";
			if (!size) {
				h->op = "noop";
				break;
			}
			off = rnd() % size;
			len = 1 + rnd() % (size - off < 2 * ps ? size - off : 2 * ps);
			h->off = off;
			h->len = len;
			fill_rnd(buf, len);
			f = 0;
			for (long p = off / (long)ps; p <= (off + len - 1) / (long)ps; p++)
				f |= chg[p];
			if (mn_store(n, off, buf, len)) {
				if (errno != EFAULT || !f)
					LL_FAIL("store [%ld,+%ld) inside the file (size %zu): %s", off, len, size,
						errno == EFAULT ? "SIGBUS" : en(errno));
				/* SIGBUS in a part the size change touched: unspecified; a new mapping must take it */
				h->op = "store_newmap";
				soft_gstore++;
				if (ll_store_fresh(n, size, off, buf, len))
					LL_FAIL("store [%ld,+%ld) through a new mapping inside the file (size %zu): %s", off,
						len, size, errno == EFAULT ? "SIGBUS" : en(errno));
				memset(org + off, 'W', len);
			} else {
				for (long o = off; o < off + len; o++)
					org[o] = chg[o / ps] ? 'G' : 'S';
			}
			memcpy(model + off, buf, len);
			break;
		case 3:
			h->op = "mapcheck";
			r = ll_map_check(nodes, ni, two, model, chg, org, size, rb, why, sizeof(why));
			if (r < 0)
				LL_FAIL("%s", why);
			soft_map += (r & 5) == 1;
			soft_sigbus += (r >> 1) & 1;
			soft_grow += (r >> 2) & 1;
			break;
		case 4: case 5:
			h->op = "write";
			off = rnd() % (ml - 1);
			len = 1 + rnd() % (ml - off < 2 * ps ? ml - off : 2 * ps);
			h->off = off;
			h->len = len;
			fill_rnd(buf, len);
			k = mn_pwrite(n, buf, len, off);
			if (k != len)
				LL_FAIL("pwrite returned %zd (%s)", k, k < 0 ? en(errno) : "short");
			memcpy(model + off, buf, len);
			memset(org + off, 'W', len);
			if ((size_t)(off + len) > size) {
				if ((size_t)off > size)
					memset(org + size, 'W', off - size);
				ll_mark(chg, size, off + len);
				size = off + len;
			}
			break;
		case 6:
			h->op = "readcheck";
			r = ll_read_check(nodes, ni, two, model, org, size, rb, why, sizeof(why));
			if (r < 0)
				LL_FAIL("%s", why);
			soft_read += r == 1;
			soft_grow += r == 2;
			break;
		case 7:
			h->op = "truncate";
			len = (rnd() & 1) ? (long)(rnd() % (ml / ps + 1)) * (long)ps : (long)(rnd() % (ml + 1));
			h->len = len;
			if (mn_ftruncate(n, len))
				LL_FAIL("ftruncate: %s", en(errno));
			if ((size_t)len < size)
				memset(model + len, 0, size - len);
			memset(org + (len < (long)size ? len : (long)size), 'T', len < (long)size ? size - len : len - size);
			ll_mark(chg, size, len);
			size = len;
			break;
		case 8:
			f = rnd() % 4;
			h->op = sfn[f];
			if (mn_msync(n, sfl[f]))
				LL_FAIL("%s: %s", sfn[f], en(errno));
			break;
		case 9:
			if (rnd() & 1) {
				h->op = "fsync";
				if (mn_fsync(n))
					LL_FAIL("fsync: %s", en(errno));
			} else {
				h->op = "fstat";
				if (mn_fstat(n, &st))
					LL_FAIL("fstat: %s", en(errno));
				if (st.st_size != (off_t)size)
					LL_FAIL("fstat size %lld, want %zu", (long long)st.st_size, size);
			}
			break;
		}
	}
	for (int ni = 0; ni < (two ? 2 : 1); ni++)
		mn_msync(&nodes[ni], MS_SYNC);
	for (int ni = 0; ni < (two ? 2 : 1); ni++) {
		r = ll_read_check(nodes, ni, two, model, org, size, rb, why, sizeof(why));
		CHECK(r >= 0, "final check on node %c: %s; seed %u", 'A' + ni, why, g_seed);
		soft_grow += r == 2;
		r = ll_map_check(nodes, ni, two, model, chg, org, size, rb, why, sizeof(why));
		CHECK(r >= 0, "final mapping check on node %c: %s; seed %u", 'A' + ni, why, g_seed);
		soft_grow += (r >> 2) & 1;
	}
	munmap(nodes[0].map, ml);
	if (two)
		r_munmap(nodes[1].id);
	if (soft_map)
		SOFT("%d mapping checks matched only after fsync, %smsync(MS_INVALIDATE) (POSIX allows this)", soft_map,
		     two ? "the other node's msync(MS_SYNC) and " : "");
	if (soft_read)
		SOFT("%d read() checks saw mapped stores only after msync (POSIX allows this)", soft_read);
	if (soft_grow)
		SOFT("%d times only a new mapping showed, or a store through the old one did not reach, a part the file gained or lost since the mapping was made (unspecified for the old mapping)",
		     soft_grow);
	if (soft_gstore)
		SOFT("%d stores into a part the file gained since the mapping was made raised SIGBUS (unspecified); through a new mapping they worked",
		     soft_gstore);
	if (soft_sigbus)
		SOFT("%d times no SIGBUS beyond EOF after the other node shrank the file (see remote.truncate_mmap)",
		     soft_sigbus);
	addmsg("%ld ops", ops);
	DONE();
}

static int t_mmap_long_lived(void) { return ll_run(false); }
static int t_remote_mmap_long_lived(void) { return ll_run(true); }

/* ------------------------------------------------------------ one node */

static int t_mmap_multi_map(void)
{
	size_t ps = g_ps, n = 4 * ps;
	unsigned char *model = amalloc(n), *m1, *m2, *m3;
	int f1, f2, f3, s, r = 0;

	pattern(model, n, 62);
	TRY(mkfile("f", model, n));
	TRY(link("f", "g"));
	f1 = TRY(open("f", O_RDWR));
	f2 = TRY(open("f", O_RDWR));
	f3 = TRY(open("g", O_RDONLY));
	m1 = mmap(NULL, n, RW, MAP_SHARED, f1, 0);
	m2 = mmap(NULL, 2 * ps, RW, MAP_SHARED, f2, ps);
	m3 = mmap(NULL, n, PROT_READ, MAP_SHARED, f3, 0);
	CHECK(m1 != MAP_FAILED && m2 != MAP_FAILED && m3 != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(!safe_copy(m1 + ps + 10, "ONE", 3), "store");
	memcpy(model + ps + 10, "ONE", 3);
	if (map_check("mapping at offset one page, after a store through another mapping", m2, model + ps, 2 * ps) ||
	    map_check("read-only mapping through a hard link", m3, model, n))
		return R_FAIL;
	CHECK(!safe_copy(m2 + ps + 50, "TWO", 3), "store");
	memcpy(model + 2 * ps + 50, "TWO", 3);
	if (map_check("first mapping after a store through the second", m1, model, n) ||
	    map_check("read-only mapping after a store through the second", m3, model, n))
		return R_FAIL;
	CHECK(pwrite(f2, "THREE", 5, 3 * ps - 2) == 5, "pwrite: %s", en(errno));
	memcpy(model + 3 * ps - 2, "THREE", 5);
	{
		int r1 = map_check_inval("first mapping after write() across a page boundary", m1, n, model, n, f2, -1);
		int r2 = map_check_inval("second mapping after write()", m2, 2 * ps, model + ps, 2 * ps, f2, -1);
		int r3 = map_check_inval("read-only mapping after write()", m3, n, model, n, f2, -1);

		if (r1 < 0 || r2 < 0 || r3 < 0)
			return R_FAIL;
		r = r1 | r2 | r3;
	}
	TRY(ftruncate(f2, 2 * ps));
	s = probe_access((char *)m1 + 2 * ps, 0);
	CHECK(s == SIGBUS, "first mapping beyond the new EOF: %s, want SIGBUS", sig(s));
	s = probe_access((char *)m2 + ps, 0);
	CHECK(s == SIGBUS, "second mapping beyond the new EOF: %s, want SIGBUS", sig(s));
	if (map_check("first mapping after the truncate", m1, model, 2 * ps) ||
	    map_check("read-only mapping after the truncate", m3, model, 2 * ps))
		return R_FAIL;
	TRY(msync(m1, n, MS_SYNC));
	TRY(msync(m2, 2 * ps, MS_SYNC));
	if (read_cmp(f3, model, 2 * ps, n, "read() through the hard link"))
		return R_FAIL;
	munmap(m1, n);
	munmap(m2, 2 * ps);
	munmap(m3, n);
	if (r)
		SOFT("write() showed in the mappings only after fsync and msync(MS_INVALIDATE) (POSIX allows this)");
	DONE();
}

static int t_mmap_grow(void)
{
	size_t ps = g_ps, ml = 4 * ps;
	unsigned char *model = amalloc(ml), *map;
	int fd, s, r;

	pattern(model, ps / 2, 63);
	TRY(mkfile("f", model, ps / 2));
	fd = TRY(open("f", O_RDWR));
	map = mmap(NULL, ml, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (map_check("EOF page (zero tail)", map, model, ps))
		return R_FAIL;
	s = probe_access((char *)map + ps, 0);
	CHECK(s == SIGBUS, "page after EOF: %s, want SIGBUS", sig(s));
	CHECK(pwrite(fd, "W", 1, 2 * ps + 5) == 1, "pwrite: %s", en(errno));
	model[2 * ps + 5] = 'W';
	r = map_check_grown("after write() grew the file under the mapping", map, ml, model, 3 * ps, fd, -1, fd);
	if (r < 0)
		return R_FAIL;
	grown_soft(r, "write() growing the file");
	if (store_grown("read() after a store into the part write() added", fd, -1, map, ml, model, 2 * ps + 6, ps + 7,
			"S", 1) < 0)
		return R_FAIL;
	TRY(ftruncate(fd, ml));
	r = map_check_grown("after ftruncate grew the file", map, ml, model, ml, fd, -1, fd);
	if (r < 0)
		return R_FAIL;
	grown_soft(r, "ftruncate growing the file");
	if (store_grown("read() after a store into the page ftruncate added", fd, -1, map, ml, model, ml, 3 * ps + 9,
			"T", 1) < 0)
		return R_FAIL;
	munmap(map, ml);
	DONE();
}

static int t_mmap_msync(void)
{
	size_t ps = g_ps, n = 3 * ps;
	unsigned char *model = amalloc(n), *map, *m2;
	void *scratch;
	int fd;

	pattern(model, n, 64);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	memcpy(map + 10, "ASYNC", 5);
	memcpy(model + 10, "ASYNC", 5);
	TRY(msync(map, n, MS_ASYNC));
	if (read_cmp(fd, model, n, n, "read() after msync(MS_ASYNC)")) {
		TRY(msync(map, n, MS_SYNC));
		if (read_cmp(fd, model, n, n, "read() after msync(MS_ASYNC), also after msync(MS_SYNC)"))
			return R_FAIL;
		SOFT("read() saw a mapped store only after msync(MS_SYNC), not after MS_ASYNC (POSIX allows this)");
	}
	memcpy(map + ps + 10, "SYNCINV", 7);
	memcpy(model + ps + 10, "SYNCINV", 7);
	TRY(msync(map, n, MS_SYNC | MS_INVALIDATE));
	if (read_cmp(fd, model, n, n, "read() after msync(MS_SYNC|MS_INVALIDATE)") ||
	    map_check("after msync(MS_SYNC|MS_INVALIDATE)", map, model, n))
		return R_FAIL;
	EXPECT_ERR(msync(map, ps, MS_SYNC | MS_ASYNC), EINVAL);
	if (msync(map + 1, ps, MS_SYNC) == 0)
		addmsg("msync of an address that is not page aligned succeeds (\"may fail\" with EINVAL)");
	else
		CHECK(errno == EINVAL, "msync of an unaligned address: %s, want success or EINVAL", en(errno));
	EXPECT_ERR(msync(map, ps, 0x40), EINVAL);
	scratch = mmap(NULL, ps, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(scratch != MAP_FAILED, "mmap: %s", en(errno));
	munmap(scratch, ps);
	EXPECT_ERR(msync(scratch, ps, MS_SYNC), ENOMEM);

	memcpy(map + 2 * ps + 3, "NOSYNC", 6);
	memcpy(model + 2 * ps + 3, "NOSYNC", 6);
	TRY(munmap(map, n));
	if (read_cmp(fd, model, n, n, "read() after munmap without msync")) {
		TRY(fsync(fd));
		if (read_cmp(fd, model, n, n, "read() after munmap without msync, also after fsync"))
			return R_FAIL;
		SOFT("read() saw a store of a mapping removed without msync only after fsync (POSIX allows this)");
	}
	close(fd);
	fd = TRY(open("f", O_RDWR));
	if (read_cmp(fd, model, n, n, "read() after munmap and close without msync"))
		return R_FAIL;
	m2 = mmap(NULL, n, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(m2 != MAP_FAILED, "mmap: %s", en(errno));
	if (map_check("a new mapping after munmap and close without msync", m2, model, n))
		return R_FAIL;
	munmap(m2, n);
	DONE();
}

static int t_mmap_mprotect(void)
{
	size_t ps = g_ps, n = 2 * ps;
	unsigned char *model = amalloc(n), *map;
	int fd, s, r;

	pattern(model, n, 65);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	map[10] = 'A';
	model[10] = 'A';
	TRY(mprotect(map, n, PROT_READ));
	s = probe_access((char *)map + 20, 1);
	CHECK(s == SIGSEGV, "store into a PROT_READ mapping: %s, want SIGSEGV", sig(s));
	if (map_check("read-only after mprotect", map, model, n))
		return R_FAIL;
	TRY(mprotect(map, n, RW));
	map[30] = 'B';
	model[30] = 'B';
	TRY(msync(map, n, MS_SYNC));
	if (read_cmp(fd, model, n, n, "read() after a store once write access came back"))
		return R_FAIL;
	TRY(mprotect(map, n, PROT_NONE));
	s = probe_access((char *)map, 0);
	CHECK(s == SIGSEGV, "read of a PROT_NONE mapping: %s, want SIGSEGV", sig(s));
	TRY(mprotect(map, n, RW));
	if (map_check("after PROT_NONE and back", map, model, n))
		return R_FAIL;
	CHECK(pwrite(fd, "C", 1, 50) == 1, "pwrite: %s", en(errno));
	model[50] = 'C';
	map[60] = 'D';
	model[60] = 'D';
	TRY(msync(map, n, MS_SYNC));
	if (read_cmp(fd, model, n, n, "write() then a store into the same page"))
		return R_FAIL;
	r = map_check_inval("write() then a store into the same page", map, n, model, n, fd, -1);
	if (r < 0)
		return R_FAIL;
	if (r)
		SOFT("the mapping showed write() data only after fsync and msync(MS_INVALIDATE) (POSIX allows this)");
	map[ps + 1] = 'E';
	model[ps + 1] = 'E';
	TRY(fsync(fd));
	TRY(mprotect(map, n, PROT_READ));
	TRY(mprotect(map, n, RW));
	map[ps + 2] = 'F';
	model[ps + 2] = 'F';
	TRY(msync(map, n, MS_SYNC));
	if (read_cmp(fd, model, n, n, "a store after fsync and an mprotect round trip"))
		return R_FAIL;
	munmap(map, n);
	DONE();
}

static int t_mmap_rewrite_cycles(void)
{
	static const char *mn[] = {
		"msync(MS_SYNC)", "fsync", "msync(MS_ASYNC) + fdatasync", "write() into the page between stores",
		"close and reopen", "msync twice",
	};
	size_t ps = g_ps, n = 2 * ps;
	unsigned char *model = amalloc(n), *b = amalloc(64), *map;
	char what[160];
	int fd, soft_read = 0, soft_map = 0;

	pattern(model, n, 66);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	for (int i = 0; i < 60; i++) {
		int mode = i % 6;
		size_t off;

		for (int j = 0; j < 8; j++) {
			unsigned char c = rnd();

			off = rnd() % n;
			map[off] = c;
			model[off] = c;
		}
		switch (mode) {
		case 0:
			TRY(msync(map, n, MS_SYNC));
			break;
		case 1:
			TRY(fsync(fd));
			break;
		case 2:
			TRY(msync(map, n, MS_ASYNC));
			TRY(fdatasync(fd));
			break;
		case 3:
			off = rnd() % (n - 64);
			fill_rnd(b, 64);
			CHECK(pwrite(fd, b, 64, off) == 64, "pwrite: %s", en(errno));
			memcpy(model + off, b, 64);
			map[off + 10] = 0x5a;
			model[off + 10] = 0x5a;
			TRY(msync(map, n, MS_SYNC));
			break;
		case 4:
			close(fd);
			fd = TRY(open("f", O_RDWR));
			break;
		case 5:
			TRY(msync(map, n, MS_SYNC));
			TRY(msync(map, n, MS_SYNC));
			break;
		}
		snprintf(what, sizeof(what), "round %d, stores then %s", i, mn[mode]);
		if (read_cmp(fd, model, n, n, what)) {
			/* neither fsync nor close() writes out mapped stores: msync does */
			if (mode != 1 && mode != 4)
				return R_FAIL;
			TRY(msync(map, n, MS_SYNC));
			snprintf(what, sizeof(what), "round %d, stores then %s, also after msync(MS_SYNC)", i, mn[mode]);
			if (read_cmp(fd, model, n, n, what))
				return R_FAIL;
			soft_read++;
		}
		if (mode == 3) {
			int r = map_check_inval(what, map, n, model, n, fd, -1);

			if (r < 0)
				return R_FAIL;
			soft_map += r;
		} else if (map_check(what, map, model, n)) {
			return R_FAIL;
		}
	}
	munmap(map, n);
	if (soft_read)
		SOFT("%d times read() saw mapped stores only after msync(MS_SYNC), not after fsync or close (POSIX allows this)",
		     soft_read);
	if (soft_map)
		SOFT("%d times the mapping showed write() data only after fsync and msync(MS_INVALIDATE) (POSIX allows this)",
		     soft_map);
	DONE();
}

static int t_mmap_sparse(void)
{
	size_t ps = g_ps, n = 256 * ps;
	unsigned char *model = amalloc(n), *b = amalloc(n), *map;
	int fd;

	fd = TRY(open("f", O_RDWR | O_CREAT | O_TRUNC, 0644));
	TRY(ftruncate(fd, n));
	map = mmap(NULL, n, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(!safe_copy(b, map, n), "SIGBUS reading a mapping of a file that is one hole");
	CHECK(first_not(b, 0, n) < 0, "a hole reads 0x%02x at offset %ld through the mapping",
	      b[first_not(b, 0, n)], first_not(b, 0, n));
	memset(map + 3 * ps + 5, 'H', 100);
	memset(model + 3 * ps + 5, 'H', 100);
	memset(map + 201 * ps - 50, 'I', 100);
	memset(model + 201 * ps - 50, 'I', 100);
	TRY(msync(map, n, MS_SYNC));
	if (read_cmp(fd, model, n, n, "read() after stores into holes"))
		return R_FAIL;
	TRY(fsync(fd));
	close(fd);
	fd = TRY(open("f", O_RDWR));
	if (read_cmp(fd, model, n, n, "after reopening"))
		return R_FAIL;
	munmap(map, n);
	return R_PASS;
}

static int t_mmap_mremap(void)
{
	size_t ps = g_ps;
	unsigned char *model = amalloc(4 * ps), *p, *q, *q2, *q3;
	int fd, s;

	pattern(model, 3 * ps, 67);
	TRY(mkfile("f", model, 3 * ps));
	fd = TRY(open("f", O_RDWR));
	p = mmap(NULL, 2 * ps, RW, MAP_SHARED, fd, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	q = mremap(p, 2 * ps, 3 * ps, MREMAP_MAYMOVE);
	CHECK(q != MAP_FAILED, "mremap to 3 pages: %s", en(errno));
	if (map_check("after growing the mapping to 3 pages", q, model, 3 * ps))
		return R_FAIL;
	q2 = mremap(q, 3 * ps, 4 * ps, MREMAP_MAYMOVE);
	CHECK(q2 != MAP_FAILED, "mremap to 4 pages: %s", en(errno));
	s = probe_access((char *)q2 + 3 * ps, 0);
	CHECK(s == SIGBUS, "page beyond EOF in the grown mapping: %s, want SIGBUS", sig(s));
	TRY(ftruncate(fd, 4 * ps));
	if (map_check("after the file grew to the mapping's size", q2, model, 4 * ps))
		return R_FAIL;
	CHECK(pwrite(fd, "W", 1, 3 * ps + 5) == 1, "pwrite: %s", en(errno));
	model[3 * ps + 5] = 'W';
	if (map_check("after write() into the last page", q2, model, 4 * ps))
		return R_FAIL;
	q2[ps + 7] = 'M';
	model[ps + 7] = 'M';
	TRY(msync(q2, 4 * ps, MS_SYNC));
	if (read_cmp(fd, model, 4 * ps, 5 * ps, "read() after a store through the remapped mapping"))
		return R_FAIL;
	q3 = mremap(q2, 4 * ps, ps, 0);
	CHECK(q3 == q2, "shrinking mremap returned %p, want %p", (void *)q3, (void *)q2);
	s = probe_access((char *)q2 + ps, 0);
	CHECK(s == SIGSEGV, "access past the shrunk mapping: %s, want SIGSEGV", sig(s));
	if (map_check("after shrinking the mapping", q3, model, ps))
		return R_FAIL;
	munmap(q3, ps);
	return R_PASS;
}

static int t_mmap_posix_madvise(void)
{
	static const int adv[] = {
		POSIX_MADV_NORMAL, POSIX_MADV_SEQUENTIAL, POSIX_MADV_RANDOM, POSIX_MADV_WILLNEED, POSIX_MADV_DONTNEED,
	};
	static const char *an[] = { "NORMAL", "SEQUENTIAL", "RANDOM", "WILLNEED", "DONTNEED" };
	size_t ps = g_ps, n = 5 * ps;
	unsigned char *model = amalloc(n), *map;
	char what[80];
	int fd, r;

	pattern(model, n, 68);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	for (unsigned i = 0; i < ARRAY_SIZE(adv); i++) {
		map[i * ps + 3] = 'a' + i;
		model[i * ps + 3] = 'a' + i;
		r = posix_madvise(map, n, adv[i]);
		CHECK(r == 0, "posix_madvise(POSIX_MADV_%s) returned %s", an[i], en(r));
		snprintf(what, sizeof(what), "after POSIX_MADV_%s", an[i]);
		if (map_check(what, map, model, n))
			return R_FAIL;
	}
	TRY(msync(map, n, MS_SYNC));
	if (read_cmp(fd, model, n, n, "read() after the advice"))
		return R_FAIL;
	r = posix_madvise(map, n, 12345);
	CHECK(r == EINVAL, "posix_madvise with an invalid advice returned %s, want EINVAL", en(r));
	munmap(map, n);
	return R_PASS;
}

static int t_mmap_madvise(void)
{
	static const struct { int a; const char *n; } adv[] = {
		{ MADV_WILLNEED, "MADV_WILLNEED" }, { MADV_POPULATE_READ, "MADV_POPULATE_READ" },
		{ MADV_POPULATE_WRITE, "MADV_POPULATE_WRITE" }, { MADV_RANDOM, "MADV_RANDOM" },
		{ MADV_SEQUENTIAL, "MADV_SEQUENTIAL" }, { MADV_NORMAL, "MADV_NORMAL" }, { MADV_COLD, "MADV_COLD" },
		{ MADV_PAGEOUT, "MADV_PAGEOUT" }, { MADV_DONTNEED, "MADV_DONTNEED" },
	};
	size_t ps = g_ps, n = 4 * ps;
	unsigned char *model = amalloc(n), *map;
	struct stat st;
	char what[80];
	int fd;

	pattern(model, n, 69);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	for (unsigned i = 0; i < ARRAY_SIZE(adv); i++) {
		size_t off = rnd() % n;

		map[off] = 0xa0 + i;
		model[off] = 0xa0 + i;
		if (madvise(map, n, adv[i].a)) {
			CHECK(errno == EINVAL, "%s: %s", adv[i].n, en(errno));
			continue;	/* older kernel */
		}
		snprintf(what, sizeof(what), "after %s (stores to a shared mapping must stay)", adv[i].n);
		if (map_check(what, map, model, n))
			return R_FAIL;
	}
	memcpy(map + 2 * ps + 3, "PAGEOUT", 7);
	memcpy(model + 2 * ps + 3, "PAGEOUT", 7);
	madvise(map, n, MADV_PAGEOUT);
	if (read_cmp(fd, model, n, n, "read() after MADV_PAGEOUT of a dirty page") ||
	    map_check("after MADV_PAGEOUT of a dirty page", map, model, n))
		return R_FAIL;
	TRY(msync(map, n, MS_SYNC));
	if (madvise(map + ps, ps, MADV_REMOVE) == 0) {
		memset(model + ps, 0, ps);
		if (read_cmp(fd, model, n, n, "read() after MADV_REMOVE") ||
		    map_check("after MADV_REMOVE", map, model, n))
			return R_FAIL;
		TRY(fstat(fd, &st));
		CHECK(st.st_size == (off_t)n, "MADV_REMOVE changed the size to %lld", (long long)st.st_size);
	} else {
		CHECK(errno == EOPNOTSUPP || errno == EINVAL, "MADV_REMOVE: %s", en(errno));
		addmsg("MADV_REMOVE: %s", en(errno));
	}
	munmap(map, n);
	return R_PASS;
}

static int t_mmap_mlock(void)
{
	size_t ps = g_ps, n = 4 * ps;
	unsigned char *model = amalloc(n), *map, *m2;
	int fd;

	pattern(model, n, 70);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, fd, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (mlock(map, n)) {
		if (errno == EPERM || errno == ENOMEM || errno == EAGAIN)
			SKIP("mlock: %s (RLIMIT_MEMLOCK)", en(errno));
		FAIL("mlock: %s", en(errno));
	}
	if (map_check("locked mapping", map, model, n))
		return R_FAIL;
	memcpy(map + ps + 5, "LOCKED", 6);
	memcpy(model + ps + 5, "LOCKED", 6);
	TRY(msync(map, n, MS_SYNC));
	if (read_cmp(fd, model, n, n, "read() after a store into a locked mapping"))
		return R_FAIL;
	EXPECT_ERR(msync(map, n, MS_SYNC | MS_INVALIDATE), EBUSY);
	CHECK(pwrite(fd, "WRITE", 5, 3 * ps - 2) == 5, "pwrite: %s", en(errno));
	memcpy(model + 3 * ps - 2, "WRITE", 5);
	if (map_check("locked mapping after write()", map, model, n)) {
		TRY(munlock(map, n));
		if (map_check_inval("mapping after write()", map, n, model, n, fd, -1) < 0)
			return R_FAIL;
		SOFT("the locked mapping showed write() data only after munlock, fsync and msync(MS_INVALIDATE) (POSIX allows this)");
	} else {
		TRY(munlock(map, n));
	}
	m2 = mmap(NULL, n, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(m2 != MAP_FAILED, "mmap: %s", en(errno));
	if (map_check("a new mapping after munlock", m2, model, n))
		return R_FAIL;
	munmap(m2, n);
	munmap(map, n);
	DONE();
}

static int t_mmap_map_locked(void)
{
	size_t ps = g_ps, n = 4 * ps;
	unsigned char *model = amalloc(n), *map;
	int fd;

	pattern(model, n, 77);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED | MAP_LOCKED, fd, 0);
	if (map == MAP_FAILED) {
		if (errno == EPERM || errno == ENOMEM || errno == EAGAIN)
			SKIP("mmap(MAP_LOCKED): %s (RLIMIT_MEMLOCK)", en(errno));
		FAIL("mmap(MAP_LOCKED): %s", en(errno));
	}
	if (map_check("MAP_LOCKED mapping", map, model, n))
		return R_FAIL;
	memcpy(map + 2 * ps + 9, "MAPLOCKED", 9);
	memcpy(model + 2 * ps + 9, "MAPLOCKED", 9);
	TRY(msync(map, n, MS_SYNC));
	if (read_cmp(fd, model, n, n, "read() after a store into a MAP_LOCKED mapping"))
		return R_FAIL;
	CHECK(pwrite(fd, "WRITE", 5, ps - 2) == 5, "pwrite: %s", en(errno));
	memcpy(model + ps - 2, "WRITE", 5);
	if (map_check("MAP_LOCKED mapping after write()", map, model, n))
		return R_FAIL;
	munmap(map, n);
	return R_PASS;
}

static int t_mmap_fixed(void)
{
	size_t ps = g_ps, n = 3 * ps;
	unsigned char *model = amalloc(n), *anon, *p;
	int fd;

	pattern(model, n, 71);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	anon = mmap(NULL, n, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(anon != MAP_FAILED, "mmap: %s", en(errno));
	memset(anon, 'a', n);
	p = mmap(anon + ps, ps, RW, MAP_SHARED | MAP_FIXED, fd, 2 * ps);
	CHECK(p == anon + ps, "MAP_FIXED returned %p, want %p (%s)", (void *)p, (void *)(anon + ps), en(errno));
	if (map_check("MAP_FIXED mapping of file page 2", p, model + 2 * ps, ps))
		return R_FAIL;
	CHECK(anon[0] == 'a' && anon[2 * ps] == 'a', "MAP_FIXED changed the neighbouring pages");
	p[5] = 'F';
	model[2 * ps + 5] = 'F';
	TRY(msync(p, ps, MS_SYNC));
	if (read_cmp(fd, model, n, n, "read() after a store through the MAP_FIXED mapping"))
		return R_FAIL;
	p = mmap(anon + ps, ps, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0);
	CHECK(p == anon + ps, "second MAP_FIXED: %s", en(errno));
	if (map_check("MAP_FIXED replacing a file mapping with file page 0", p, model, ps))
		return R_FAIL;
	munmap(anon, n);
	return R_PASS;
}

static int t_mmap_fixed_noreplace(void)
{
#ifdef MAP_FIXED_NOREPLACE
	size_t ps = g_ps, n = 3 * ps;
	unsigned char *model = amalloc(n), *anon, *p;
	int fd;

	pattern(model, n, 78);
	TRY(mkfile("f", model, n));
	fd = TRY(open("f", O_RDWR));
	anon = mmap(NULL, n, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(anon != MAP_FAILED, "mmap: %s", en(errno));
	memset(anon, 'a', n);
	p = mmap(anon, ps, PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
	if (p == anon)
		FAIL("MAP_FIXED_NOREPLACE replaced an existing mapping");
	if (p != MAP_FAILED) {
		munmap(p, ps);
		SKIP("MAP_FIXED_NOREPLACE is only a hint here (kernel before 4.17)");
	}
	CHECK(errno == EEXIST, "MAP_FIXED_NOREPLACE over a mapping: %s, want EEXIST", en(errno));
	CHECK(anon[0] == 'a', "the refused MAP_FIXED_NOREPLACE changed the existing mapping");
	TRY(munmap(anon + ps, ps));
	p = mmap(anon + ps, ps, PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 2 * ps);
	CHECK(p == anon + ps, "MAP_FIXED_NOREPLACE into a free range returned %p, want %p (%s)", (void *)p,
	      (void *)(anon + ps), en(errno));
	if (map_check("MAP_FIXED_NOREPLACE mapping of file page 2", p, model + 2 * ps, ps))
		return R_FAIL;
	munmap(anon, n);
	return R_PASS;
#else
	SKIP("no MAP_FIXED_NOREPLACE in the headers");
#endif
}

static int t_mmap_errors(void)
{
	size_t ps = g_ps, n = 2 * ps;
	unsigned char *model = amalloc(n), *p;
	int wfd, rfd, r2, dfd, s;

	memset(model, 'e', n);
	TRY(mkfile("f", model, n));
	wfd = TRY(open("f", O_WRONLY));
	rfd = TRY(open("f", O_RDONLY));
	EXPECT_ERR((long)mmap(NULL, ps, PROT_READ, MAP_SHARED, wfd, 0), EACCES);
	EXPECT_ERR((long)mmap(NULL, ps, PROT_WRITE, MAP_SHARED, wfd, 0), EACCES);
	EXPECT_ERR((long)mmap(NULL, ps, RW, MAP_SHARED, rfd, 0), EACCES);
	EXPECT_ERR((long)mmap(NULL, ps, PROT_READ, 0, rfd, 0), EINVAL);
	p = mmap(NULL, ps, RW, MAP_PRIVATE, rfd, 0);
	CHECK(p != MAP_FAILED, "writable MAP_PRIVATE mapping of a read-only fd: %s", en(errno));
	munmap(p, ps);
	p = mmap(NULL, ps, PROT_READ, MAP_SHARED, rfd, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	EXPECT_ERR(mprotect(p, ps, RW), EACCES);
	munmap(p, ps);
	p = mmap(NULL, ps, PROT_READ, MAP_SHARED, rfd, 1);
	if (p != MAP_FAILED) {
		addmsg("mmap at offset 1 succeeds (\"may fail\" with EINVAL)");
		munmap(p, ps);
	} else {
		CHECK(errno == EINVAL, "mmap at offset 1: %s, want success or EINVAL", en(errno));
	}
	EXPECT_ERR((long)mmap(NULL, 0, PROT_READ, MAP_SHARED, rfd, 0), EINVAL);
	EXPECT_ERR((long)mmap(NULL, ps, PROT_READ, MAP_SHARED, 9999, 0), EBADF);
	EXPECT_ERR((long)mmap(NULL, 2 * ps, PROT_READ, MAP_SHARED, rfd, (off_t)(LLONG_MAX & ~(long long)(ps - 1))),
		   EOVERFLOW);
	TRY(mkdir("d", 0755));
	dfd = TRY(open("d", O_RDONLY | O_DIRECTORY));
	p = mmap(NULL, ps, PROT_READ, MAP_SHARED, dfd, 0);
	if (p != MAP_FAILED) {
		addmsg("mmap of a directory succeeds");
		munmap(p, ps);
	} else {
		CHECK(errno == ENODEV || errno == EACCES, "mmap of a directory: %s, want ENODEV", en(errno));
		if (errno == EACCES)
			addmsg("mmap of a directory: EACCES, not ENODEV (an LSM such as SELinux refuses it first)");
	}
	p = mmap(NULL, ps, PROT_READ, MAP_SHARED, rfd, 4 * ps);
	CHECK(p != MAP_FAILED, "a mapping wholly beyond EOF must be allowed: %s", en(errno));
	s = probe_access((char *)p, 0);
	CHECK(s == SIGBUS, "access to a mapping wholly beyond EOF: %s, want SIGBUS", sig(s));
	munmap(p, ps);
	r2 = TRY(open("f", O_RDONLY));
	p = mmap(NULL, n, PROT_READ, MAP_SHARED, r2, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	close(r2);
	if (map_check("mapping after its fd was closed", p, model, n))
		return R_FAIL;
	EXPECT_ERR(mprotect(p, n, RW), EACCES);
	EXPECT_ERR(munmap(p, 0), EINVAL);
	TRY(munmap(p + ps, ps));
	s = probe_access((char *)p + ps, 0);
	CHECK(s == SIGSEGV, "access to an unmapped page: %s, want SIGSEGV", sig(s));
	CHECK(munmap(p + ps, ps) == 0, "munmap of a range with no mappings: %s, want no effect", en(errno));
	EXPECT_ERR(mprotect(p, n, PROT_READ), ENOMEM);
	EXPECT_ERR(msync(p, n, MS_SYNC), ENOMEM);
	if (map_check("the page left mapped", p, model, ps))
		return R_FAIL;
	munmap(p, ps);
	return R_PASS;
}

/* ------------------------------------------------------------ two nodes */

static int t_remote_mmap_grow(void)
{
	size_t ps = g_ps, ml = 4 * ps, size = ps / 2;
	unsigned char *model = amalloc(ml), *b = amalloc(ml), *rb = amalloc(ml), *map;
	int lf, rf, lg, rg, id, s, r;

	pattern(model, size, 72);
	TRY(mkfile("f", model, size));
	lf = TRY(open("f", O_RDWR));
	map = mmap(NULL, ml, RW, MAP_SHARED, lf, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (map_check("node A before", map, model, ps))
		return R_FAIL;
	s = probe_access((char *)map + ps, 0);
	CHECK(s == SIGBUS, "node A, page after EOF: %s, want SIGBUS", sig(s));
	rf = TRY(r_open("f", O_RDWR, 0));
	fill_rnd(b, 2 * ps);
	CHECK(r_pwrite(rf, b, 2 * ps, ps + 10) == (ssize_t)(2 * ps), "node B pwrite: %s", en(errno));
	memcpy(model + ps + 10, b, 2 * ps);
	size = 3 * ps + 10;
	r = map_check_grown("node A after node B extended the file", map, ml, model, size, -1, rf, lf);
	if (r < 0)
		return R_FAIL;
	grown_soft(r, "node B's extension in node A's mapping");
	if (store_grown("node A's store into the part node B added, then msync, read on node B", lf, rf, map, ml, model,
			size, 2 * ps + 1, "GROWN", 5) < 0)
		return R_FAIL;
	TRY(r_ftruncate(rf, ml));
	r = map_check_grown("node A after node B's ftruncate grew the file", map, ml, model, ml, -1, rf, lf);
	if (r < 0)
		return R_FAIL;
	grown_soft(r, "node B's ftruncate growth in node A's mapping");
	munmap(map, ml);

	TRY(mkfile("g", model, ps / 2));
	rg = TRY(r_open("g", O_RDWR, 0));
	id = TRY(r_mmap(rg, ml, 1, 0));
	CHECK(r_mread(id, 0, rb, ps / 2) == (ssize_t)(ps / 2), "node B mapped read: %s", en(errno));
	lg = TRY(open("g", O_RDWR));
	memset(model + ps / 2, 0, ml - ps / 2);
	fill_rnd(b, 2 * ps);
	CHECK(pwrite(lg, b, 2 * ps, ps) == (ssize_t)(2 * ps), "node A pwrite: %s", en(errno));
	memcpy(model + ps, b, 2 * ps);
	r = r_map_check_grown("after node A extended the file", id, model, 3 * ps, lg, -1, rg);
	if (r < 0)
		return R_FAIL;
	grown_soft(r, "node A's extension in node B's mapping");
	r_munmap(id);
	DONE();
}

static int t_remote_mmap_munmap_close(void)
{
	size_t ps = g_ps, n = 2 * ps;
	unsigned char *model = amalloc(n), *rb = amalloc(n + ps), *map;
	int lf, rf, id;

	pattern(model, n, 73);
	TRY(mkfile("f", model, n));
	rf = TRY(r_open("f", O_RDWR, 0));
	CHECK(r_pread_full(rf, rb, n, 0) == (ssize_t)n, "node B read");
	lf = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, lf, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	memcpy(map + 100, "UNSYNCED", 8);
	memcpy(model + 100, "UNSYNCED", 8);
	TRY(munmap(map, n));
	if (r_read_cmp(rf, model, n, n + ps, "x")) {
		g_msg[0] = 0;
		TRY(fsync(lf));
		if (r_read_cmp(rf, model, n, n + ps, "node A's mapped store after munmap and fsync (no msync)"))
			return R_FAIL;
		SOFT("node A's mapped store, its mapping removed without msync, reached node B only after node A's fsync");
	}
	TRY(close(lf));

	lf = TRY(open("f", O_RDWR));
	CHECK(pread_full(lf, rb, n, 0) == (ssize_t)n, "node A read");
	id = TRY(r_mmap(rf, n, 1, 0));
	CHECK(r_mwrite(id, ps + 50, "BSTORE", 6) == 6, "node B mapped store: %s", en(errno));
	memcpy(model + ps + 50, "BSTORE", 6);
	TRY(r_munmap(id));
	if (read_cmp(lf, model, n, n + ps, "x")) {
		g_msg[0] = 0;
		TRY(r_fsync(rf));
		if (read_cmp(lf, model, n, n + ps, "node B's mapped store after munmap and fsync (no msync)"))
			return R_FAIL;
		SOFT("node B's mapped store, its mapping removed without msync, reached node A only after node B's fsync");
	}
	TRY(r_close(rf));
	DONE();
}

static int t_remote_mmap_private(void)
{
	size_t ps = g_ps, n = 2 * ps;
	unsigned char *model = amalloc(n), *rb = amalloc(n + ps), *pm;
	int lf, rf, id;

	pattern(model, n, 74);
	TRY(mkfile("f", model, n));
	lf = TRY(open("f", O_RDWR));
	pm = mmap(NULL, n, RW, MAP_PRIVATE, lf, 0);
	CHECK(pm != MAP_FAILED, "mmap: %s", en(errno));
	memcpy(pm + 100, "PRIV", 4);
	rf = TRY(r_open("f", O_RDWR, 0));
	CHECK(r_pread(rf, rb, 4, 100) == 4 && !memcmp(rb, model + 100, 4),
	      "node B sees node A's MAP_PRIVATE store: private stores must never reach the file");
	CHECK(r_pwrite(rf, "BBBB", 4, 100) == 4 && r_pwrite(rf, "CCCC", 4, ps + 100) == 4, "node B pwrite: %s",
	      en(errno));
	memcpy(model + 100, "BBBB", 4);
	memcpy(model + ps + 100, "CCCC", 4);
	CHECK(!memcmp(pm + 100, "PRIV", 4),
	      "node A's privately modified page lost its private data after node B wrote the file");
	addmsg("the untouched private page shows %s",
	       memcmp(pm + ps + 100, "CCCC", 4) ? "the old data" : "node B's write");
	TRY(msync(pm, n, MS_SYNC));
	munmap(pm, n);
	if (r_read_cmp(rf, model, n, n + ps, "node B after node A's msync and munmap of its private mapping") ||
	    read_cmp(lf, model, n, n + ps, "node A read() after node B's write (node A's private mapping is gone)"))
		return R_FAIL;
	id = TRY(r_mmap_private(rf, n, 0));
	CHECK(r_mwrite(id, 200, "QQ", 2) == 2, "node B private store: %s", en(errno));
	TRY(r_msync(id, MS_SYNC));
	TRY(r_munmap(id));
	if (read_cmp(lf, model, n, n + ps, "node A sees node B's MAP_PRIVATE store"))
		return R_FAIL;
	return R_PASS;
}

static int t_remote_mmap_dio(void)
{
	size_t al = g_ps > 4096 ? g_ps : 4096, n = 4 * al;
	unsigned char *model = amalloc(n), *rb = amalloc(n), *b = amalloc(al), *map;
	int lf, rd, r;

	pattern(model, n, 75);
	TRY(mkfile("f", model, n));
	lf = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, lf, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	memcpy(map + al + 10, "MAPSTORE", 8);
	memcpy(model + al + 10, "MAPSTORE", 8);
	rd = r_open("f", O_RDWR | O_DIRECT, 0);
	if (rd < 0) {
		if (errno == EINVAL)
			SKIP("node B: O_DIRECT not supported");
		FAIL("node B open: %s", en(errno));
	}
	CHECK(r_pread(rd, rb, al, al) == (ssize_t)al, "node B O_DIRECT read: %s", en(errno));
	if (memcmp(rb, model + al, al)) {
		TRY(msync(map, n, MS_SYNC));
		CHECK(r_pread(rd, rb, al, al) == (ssize_t)al && !memcmp(rb, model + al, al),
		      "node A's mapped store + msync(MS_SYNC) is not seen by node B's O_DIRECT read");
		SOFT("node B's O_DIRECT read saw node A's mapped store only after msync (POSIX allows this)");
	}
	fill_rnd(b, al);
	CHECK(r_pwrite(rd, b, al, 2 * al) == (ssize_t)al, "node B O_DIRECT write: %s", en(errno));
	memcpy(model + 2 * al, b, al);
	if (read_cmp(lf, model, n, n, "node A read() after node B's O_DIRECT write"))
		return R_FAIL;
	r = map_check_inval("node A's mapping after node B's O_DIRECT write", map, n, model, n, -1, rd);
	if (r < 0)
		return R_FAIL;
	if (r)
		SOFT("node A's mapping showed node B's O_DIRECT write only after fsync and msync(MS_INVALIDATE)");
	munmap(map, n);
	DONE();
}

static int t_remote_mmap_mlock(void)
{
	size_t ps = g_ps, n = 4 * ps;
	unsigned char *model = amalloc(n), *b = amalloc(n), *map;
	int lf, rf, id, r;

	pattern(model, n, 76);
	TRY(mkfile("f", model, n));
	lf = TRY(open("f", O_RDWR));
	map = mmap(NULL, n, RW, MAP_SHARED, lf, 0);
	CHECK(map != MAP_FAILED, "mmap: %s", en(errno));
	if (mlock(map, n)) {
		if (errno == EPERM || errno == ENOMEM || errno == EAGAIN)
			SKIP("mlock: %s (RLIMIT_MEMLOCK)", en(errno));
		FAIL("mlock: %s", en(errno));
	}
	rf = TRY(r_open("f", O_RDWR, 0));
	fill_rnd(b, 300);
	CHECK(r_pwrite(rf, b, 300, ps + 7) == 300, "node B pwrite: %s", en(errno));
	memcpy(model + ps + 7, b, 300);
	if (map_check("node A's locked mapping after node B's write", map, model, n)) {
		munlock(map, n);	/* MS_INVALIDATE fails with EBUSY on locked pages */
		r = map_check_inval("node A's mapping after node B's write", map, n, model, n, -1, rf);
		if (r < 0)
			return R_FAIL;
		SOFT("node A's locked mapping showed node B's write only after munlock, fsync and msync(MS_INVALIDATE)");
		mlock(map, n);
	}
	memset(map + 2 * ps + 3, 'L', 50);
	memset(model + 2 * ps + 3, 'L', 50);
	TRY(msync(map, n, MS_SYNC));
	if (r_read_cmp(rf, model, n, n + ps, "node B after node A's store into its locked mapping and msync"))
		return R_FAIL;
	id = TRY(r_mmap(rf, n, 1, 0));
	if (r_mlock(id, 1))
		addmsg("node B mlock: %s; ", en(errno));
	CHECK(r_mread(id, 0, b, 16) == 16, "node B mapped read: %s", en(errno));
	fill_rnd(b, 200);
	CHECK(pwrite(lf, b, 200, 3 * ps + 9) == 200, "node A pwrite: %s", en(errno));
	memcpy(model + 3 * ps + 9, b, 200);
	r = r_mread(id, 0, b, n) == (ssize_t)n && !memcmp(b, model, n) ? 0 : 1;
	if (r) {
		r_mlock(id, 0);
		r = r_map_check_inval("after node A's write", id, model, n, lf, -1);
		if (r < 0)
			return R_FAIL;
		SOFT("node B's locked mapping showed node A's write only after munlock, fsync and msync(MS_INVALIDATE)");
	}
	r_munmap(id);
	munlock(map, n);
	munmap(map, n);
	DONE();
}

/* whether node v's read() holds [o, o+4) of the model */
static int lu_has(const unsigned char *b, const unsigned char *model, size_t o)
{
	return !memcmp(b + o, model + o, 4);
}

static int lu_check(int lf, int rf, unsigned char *rb, const unsigned char *model, size_t n, int round, bool bmaps,
		    bool sync_between, size_t x, size_t y, size_t z)
{
	unsigned char *b[2] = { rb, rb + n + g_ps };
	char mn = bmaps ? 'B' : 'A', wn = bmaps ? 'A' : 'B';
	int m = bmaps, w = !bmaps;
	long d[2];
	char why[200];

	for (int v = 0; v < 2; v++) {
		ssize_t k = v ? r_pread_full(rf, b[v], n + g_ps, 0) : pread_full(lf, b[v], n + g_ps, 0);

		if (k != (ssize_t)n) {
			setmsg("round %d: node %c read returned %zd (%s)", round, 'A' + v, k, k < 0 ? en(errno) : "size");
			return -1;
		}
		d[v] = memdiff(b[v], model, n);
	}
	if (d[0] < 0 && d[1] < 0)
		return 0;
	if (!lu_has(b[w], model, y))
		snprintf(why, sizeof(why), "node %c's write() was lost: node %c wrote a stale copy of the page back",
			 wn, mn);
	else if (!lu_has(b[m], model, y))
		snprintf(why, sizeof(why), "node %c never saw node %c's write() (stale page on node %c)", mn, wn, mn);
	else if (!lu_has(b[m], model, z) || !lu_has(b[m], model, x))
		snprintf(why, sizeof(why), "node %c lost its own mapped store", mn);
	else if (!lu_has(b[w], model, z) || !lu_has(b[w], model, x))
		snprintf(why, sizeof(why), "node %c does not see node %c's mapped stores after its msync(MS_SYNC)", wn,
			 mn);
	else
		snprintf(why, sizeof(why), "data from an earlier round changed");
	setmsg("round %d (node %c stores through its mapping%s, node %c uses write())", round, mn,
	       sync_between ? " with msync between" : "", wn);
	for (int v = 0; v < 2; v++)
		if (d[v] >= 0)
			addmsg("node %c reads 0x%02x at %ld, want 0x%02x", 'A' + v, b[v][d[v]], d[v], model[d[v]]);
	addmsg("%s", why);
	return -1;
}

static int t_remote_mmap_lost_update(void)
{
	size_t ps = g_ps, n = 2 * ps;
	unsigned char *model = amalloc(n), *rb = amalloc(2 * (n + ps)), *amap;
	int lf, rf, id;

	memset(model, '.', n);
	TRY(mkfile("f", model, n));
	lf = TRY(open("f", O_RDWR));
	amap = mmap(NULL, n, RW, MAP_SHARED, lf, 0);
	CHECK(amap != MAP_FAILED, "mmap: %s", en(errno));
	rf = TRY(r_open("f", O_RDWR, 0));
	id = TRY(r_mmap(rf, n, 1, 0));
	for (int round = 0; round < 24; round++) {
		bool bmaps = round & 1, sync_between = round < 12;
		size_t x = (round * 131) % (ps - 300) + ((round / 2) % 2) * ps, y = x + 100, z = x + 200;
		char X[8], Y[8], Z[8];

		snprintf(X, sizeof(X), "X%03d", round);
		snprintf(Y, sizeof(Y), "Y%03d", round);
		snprintf(Z, sizeof(Z), "Z%03d", round);
		if (bmaps)
			CHECK(r_mwrite(id, x, X, 4) == 4, "node B mapped store: %s", en(errno));
		else
			CHECK(!safe_copy(amap + x, X, 4), "node A mapped store: SIGBUS");
		memcpy(model + x, X, 4);
		if (sync_between)
			TRY(bmaps ? r_msync(id, MS_SYNC) : msync(amap, n, MS_SYNC));
		if (bmaps)
			CHECK(pwrite(lf, Y, 4, y) == 4, "node A pwrite: %s", en(errno));
		else
			CHECK(r_pwrite(rf, Y, 4, y) == 4, "node B pwrite: %s", en(errno));
		memcpy(model + y, Y, 4);
		if (bmaps)
			CHECK(r_mwrite(id, z, Z, 4) == 4, "node B mapped store: %s", en(errno));
		else
			CHECK(!safe_copy(amap + z, Z, 4), "node A mapped store: SIGBUS");
		memcpy(model + z, Z, 4);
		TRY(bmaps ? r_msync(id, MS_SYNC) : msync(amap, n, MS_SYNC));
		if (lu_check(lf, rf, rb, model, n, round, bmaps, sync_between, x, y, z))
			return R_FAIL;
	}
	munmap(amap, n);
	return R_PASS;
}

/* ------------------------------------------------------------ tables */

#define F(x) "functions/" x ".html"

const struct test mmap_tests[] = {
	{ "mmap.long_lived", t_mmap_long_lived, 0, "XSH mmap(), msync(), ftruncate()", F("mmap"),
	  "One MAP_SHARED mapping kept across random stores, write(), read(), ftruncate(), msync() and fsync() shows "
	  "the file (write() data after msync(MS_INVALIDATE) at the latest), zero beyond EOF in the EOF page and "
	  "SIGBUS after it; read() shows write() data at once and stores after msync.  Pages whose end-of-file "
	  "status changed since mmap() are checked through a new mapping (unspecified for the old one)." },
	{ "mmap.multi_map", t_mmap_multi_map, 0, "XSH mmap() MAP_SHARED, msync() MS_INVALIDATE, ftruncate()", F("mmap"),
	  "Mappings of one file through different fds, offsets and names show every store, write() (after "
	  "msync(MS_INVALIDATE) at the latest) and truncate (SIGBUS on discarded pages)." },
	{ "mmap.grow", t_mmap_grow, 0, "XSH mmap() DESCRIPTION, msync()", F("mmap"),
	  "When the file grows, its new part shows through a mapping and takes stores that reach the file (through "
	  "a new mapping if the old one does not reach it: unspecified)." },
	{ "mmap.msync", t_mmap_msync, 0, "XSH msync(), munmap(), fsync()", F("msync"),
	  "msync flags work and bad flags and ranges fail (EINVAL, ENOMEM); MS_SYNC makes stores visible to read(); "
	  "stores survive munmap (after fsync at the latest) and close without msync." },
	{ "mmap.mprotect", t_mmap_mprotect, 0, "XSH mprotect(); XSH 2.8.3.3", F("mprotect"),
	  "Protection changes are enforced (SIGSEGV), and stores after write access comes back, also after write() "
	  "and fsync, reach the file." },
	{ "mmap.rewrite_cycles", t_mmap_rewrite_cycles, 0, "XSH mmap(), msync(), fsync()", F("msync"),
	  "Stores into a page after each writeback (msync, fsync, write() into the page, close) keep reaching the file "
	  "(after msync(MS_SYNC) at the latest); a write() into a dirty page is never lost." },
	{ "mmap.sparse", t_mmap_sparse, 0, "XSH mmap(), ftruncate()", F("ftruncate"),
	  "A mapping over holes reads zeros; stores into holes reach the file." },
	{ "mmap.mremap", t_mmap_mremap, T_LINUX, "mremap(2)", "man2/mremap.2.html",
	  "A grown file mapping shows the right pages and SIGBUS beyond EOF; a shrunk one stays in place and ends "
	  "with SIGSEGV." },
	{ "mmap.posix_madvise", t_mmap_posix_madvise, 0, "XSH posix_madvise()", F("posix_madvise"),
	  "Advice never changes the data seen through the mapping; an invalid advice returns EINVAL." },
	{ "mmap.madvise", t_mmap_madvise, T_LINUX, "madvise(2)", "man2/madvise.2.html",
	  "WILLNEED, POPULATE, COLD, PAGEOUT and DONTNEED keep the stores of a shared mapping; MADV_REMOVE frees the "
	  "range like a punch hole." },
	{ "mmap.mlock", t_mmap_mlock, 0, "XSH mlock(), msync() [EBUSY]", F("mlock"),
	  "A locked file mapping shows the file and write() (after munlock and msync(MS_INVALIDATE) at the latest), "
	  "its stores reach the file, and msync(MS_INVALIDATE) of it fails with EBUSY." },
	{ "mmap.map_locked", t_mmap_map_locked, T_LINUX, "mmap(2) MAP_LOCKED", "man2/mmap.2.html",
	  "A MAP_LOCKED mapping shows the file and write(), and its stores reach the file." },
	{ "mmap.fixed", t_mmap_fixed, 0, "XSH mmap() MAP_FIXED", F("mmap"),
	  "MAP_FIXED replaces part of an existing mapping with file pages at the given offset and nothing else." },
	{ "mmap.fixed_noreplace", t_mmap_fixed_noreplace, T_LINUX, "mmap(2) MAP_FIXED_NOREPLACE", "man2/mmap.2.html",
	  "MAP_FIXED_NOREPLACE over an existing mapping fails with EEXIST and leaves it alone; into a free range it "
	  "maps the file at that address." },
	{ "mmap.errors", t_mmap_errors, 0, "XSH mmap(), mprotect(), munmap(), msync() ERRORS", F("mmap"),
	  "EACCES for fd modes that do not allow the protection, also after close; EINVAL for no MAP_SHARED or "
	  "MAP_PRIVATE and a zero length, EBADF, EOVERFLOW; an offset that is not page aligned and a directory may "
	  "fail; a mapping beyond EOF is allowed and gives SIGBUS; a mapping outlives its fd; munmap: EINVAL for "
	  "length 0, SIGSEGV after it, no effect on an unmapped range; mprotect and msync of it fail with ENOMEM." },
};
const int n_mmap_tests = ARRAY_SIZE(mmap_tests);

const struct test remote_mmap_tests[] = {
	{ "remote.mmap_lost_update", t_remote_mmap_lost_update, T_REMOTE, "XSH mmap(), msync(), write() DESCRIPTION",
	  F("msync"),
	  "A store through a mapping after the other node's write() to the same page keeps that write: the mapping "
	  "node never writes back a stale copy of the page." },
	{ "remote.mmap_grow", t_remote_mmap_grow, T_REMOTE, "XSH mmap(), write(), ftruncate(); XBD 4.11", F("mmap"),
	  "After the other node grows the file, the new part shows through a mapping and takes stores that reach the "
	  "other node (through a new mapping if the old one does not reach it: unspecified)." },
	{ "remote.mmap_munmap_close", t_remote_mmap_munmap_close, T_REMOTE,
	  "XSH mmap() MAP_SHARED, munmap(), fsync(); XBD 4.11", F("munmap"),
	  "A mapped store without msync is visible on the other node at the latest after munmap and fsync." },
	{ "remote.mmap_private", t_remote_mmap_private, T_REMOTE, "XSH mmap() MAP_PRIVATE", F("mmap"),
	  "Stores to a MAP_PRIVATE mapping never reach the file on any node, and the other node's writes never "
	  "replace a privately modified page." },
	{ "remote.mmap_dio", t_remote_mmap_dio, T_REMOTE | T_LINUX, "open(2) O_DIRECT, XSH mmap()",
	  "man2/open.2.html",
	  "A mapped store is seen by O_DIRECT reads on the other node (after msync at the latest); O_DIRECT writes on "
	  "the other node show up in read() and the mapping (after msync(MS_INVALIDATE) at the latest)." },
	{ "remote.mmap_mlock", t_remote_mmap_mlock, T_REMOTE, "XSH mlock(), mmap(), msync()", F("mlock"),
	  "Locked mappings on either node show the other node's writes (after munlock and msync(MS_INVALIDATE) at "
	  "the latest), and their stores reach the other node." },
	{ "remote.mmap_long_lived", t_remote_mmap_long_lived, T_REMOTE, "XSH mmap(), msync(), ftruncate(); XBD 4.11",
	  F("mmap"),
	  "Long-lived mappings on both nodes and random stores, writes, truncates and syncs on either node match one "
	  "model of the file, by the same rules as mmap.long_lived." },
};
const int n_remote_mmap_tests = ARRAY_SIZE(remote_mmap_tests);
