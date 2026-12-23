// SPDX-License-Identifier: GPL-2.0
/*
 * fsx-lite: random write/read/truncate/mmap/fsync/reopen on one file,
 * checked against an in-memory model.  With two_nodes every operation runs
 * on a randomly chosen node, one at a time, so the model is exactly the
 * POSIX sequential view: a read must return what the last write stored,
 * no matter which node wrote it.
 */
#include "fp.h"

#define FSX_HIST 12
#define FSX_VWIN (4L << 20)	/* a verify of a larger window reads a random part this long */

long long g_fsx_size = 1 << 20, g_fsx_base;

struct fnode {
	int fd;
	bool remote;
};

struct fhist {
	long i;
	char node;
	const char *op;
	long long off;
	long len;
};

static ssize_t n_pwrite(struct fnode *n, const void *b, size_t len, off_t off)
{
	return n->remote ? r_pwrite(n->fd, b, len, off) : pwrite(n->fd, b, len, off);
}

static ssize_t n_pread(struct fnode *n, void *b, size_t len, off_t off)
{
	return n->remote ? r_pread_full(n->fd, b, len, off) : pread_full(n->fd, b, len, off);
}

static int n_ftruncate(struct fnode *n, off_t len)
{
	return n->remote ? r_ftruncate(n->fd, len) : ftruncate(n->fd, len);
}

static int n_fsync(struct fnode *n)
{
	return n->remote ? r_fsync(n->fd) : fsync(n->fd);
}

static int n_fstat(struct fnode *n, struct stat *st)
{
	return n->remote ? r_fstat(n->fd, st) : fstat(n->fd, st);
}

static int n_reopen(struct fnode *n)
{
	if (n->remote) {
		r_close(n->fd);
		n->fd = r_open("fsx", O_RDWR, 0);
	} else {
		close(n->fd);
		n->fd = open("fsx", O_RDWR);
	}
	return n->fd;
}

/* map [pg, pg+mlen) and copy it out, or store b at off_in and msync */
static int n_map(struct fnode *n, off_t pg, size_t mlen, size_t off_in,
		 void *b, size_t len, bool store)
{
	if (n->remote) {
		int id = r_mmap(n->fd, mlen, store, pg);
		ssize_t k;
		int e;

		if (id < 0)
			return -1;
		k = store ? r_mwrite(id, off_in, b, len) : r_mread(id, off_in, b, len);
		if (k == (ssize_t)len && store)
			k = r_msync(id, MS_SYNC) ? -1 : k;
		e = errno;
		r_munmap(id);
		errno = e;
		return k == (ssize_t)len ? 0 : -1;
	}
	char *p = mmap(NULL, mlen, store ? PROT_READ | PROT_WRITE : PROT_READ,
		       MAP_SHARED, n->fd, pg);
	int r = 0;

	if (p == MAP_FAILED)
		return -1;
	if (store) {
		if (safe_copy(p + off_in, b, len))
			r = -2;
		else
			r = msync(p, mlen, MS_SYNC);
	} else if (safe_copy(b, p + off_in, len)) {
		r = -2;
	}
	munmap(p, mlen);
	if (r == -2)
		errno = EFAULT;		/* SIGBUS inside the file size */
	return r ? -1 : 0;
}

static const char *hist_str(struct fhist *h, long upto)
{
	static char b[1024];
	size_t l = 0;

	b[0] = 0;
	for (long i = upto - FSX_HIST + 1; i <= upto; i++) {
		struct fhist *e;

		if (i < 0)
			continue;
		e = &h[i % FSX_HIST];
		l += snprintf(b + l, sizeof(b) - l, " [%ld %c %s 0x%llx+0x%lx]",
			      e->i, e->node, e->op, e->off, e->len);
		if (l >= sizeof(b))
			break;
	}
	return b;
}

int fsx_run(bool two_nodes)
{
	/* offsets below are within the window; B is where it starts in the file */
	const long FSX_MAX = g_fsx_size, FSX_LEN = g_fsx_size / 16 < (64 << 10) ? 64 << 10 :
						    g_fsx_size / 16 > (4 << 20) ? 4 << 20 : g_fsx_size / 16;
	const off_t B = g_fsx_base;
	unsigned char *model = calloc(1, FSX_MAX + g_ps), *buf = malloc(FSX_LEN);
	unsigned char *rb = malloc(FSX_MAX + g_ps);
	struct fnode nd[2] = { { .fd = -1 }, { .fd = -1, .remote = true } };
	struct fhist h[FSX_HIST];
	struct stat st;
	long size = 0, i;
	int ni = 0;

	CHECK(model && buf && rb, "fsx: no memory for a %ld byte model", FSX_MAX);
	nd[0].fd = TRY(open("fsx", O_RDWR | O_CREAT | O_TRUNC, 0644));
	if (B && ftruncate(nd[0].fd, B)) {
		if (errno == EFBIG || errno == EINVAL)
			SKIP("the file cannot reach the fsx window at %lld: %s", (long long)B, en(errno));
		FAIL("ftruncate to the fsx window at %lld: %s", (long long)B, en(errno));
	}
	if (two_nodes)
		nd[1].fd = TRY(r_open("fsx", O_RDWR, 0));

#define FSX_FAIL(...) do {						\
	char _m[600];							\
	snprintf(_m, sizeof(_m), __VA_ARGS__);				\
	FAIL("op %ld/%d on node %c: %s; seed %u%s; last ops:%s",	\
	     i, g_fsx_ops, "AB"[ni], _m, g_seed, B ? " (offsets from the window at --fsx-base)" : "", \
	     hist_str(h, i));						\
} while (0)

	for (i = 0; i <= g_fsx_ops; i++) {
		struct fnode *n;
		int op = rnd() % 100;
		long long off = 0;
		long len = 0;
		const char *name;

		ni = two_nodes ? (int)(rnd() & 1) : 0;
		n = &nd[ni];
		if (i == g_fsx_ops)
			op = 99;	/* final verify */

		if (op < 30) {
			name = "write";
			off = rnd() % FSX_MAX;
			len = 1 + rnd() % FSX_LEN;
			if (off + len > FSX_MAX)
				len = FSX_MAX - off;
		} else if (op < 52) {
			name = "read";
			off = rnd() % (size + 1);
			len = 1 + rnd() % FSX_LEN;
		} else if (op < 60) {
			name = "truncate";
			off = (rnd() & 1) ? (long long)(rnd() % (size + 1)) : (long long)(rnd() % FSX_MAX);
		} else if (op < 66) {
			name = "stat";
		} else if (op < 76) {
			name = "mapread";
		} else if (op < 86) {
			name = "mapwrite";
		} else if (op < 90) {
			name = "fsync";
		} else if (op < 94) {
			name = "reopen";
		} else {
			name = "verify";
		}
		if ((op >= 66 && op < 86) && size) {
			off = rnd() % size;
			len = 1 + rnd() % FSX_LEN;
			if (off + len > size)
				len = size - off;
		} else if (op >= 66 && op < 86) {
			name = "noop";
		}
		h[i % FSX_HIST] = (struct fhist){ i, "AB"[ni], name, off, len };

		if (!strcmp(name, "write")) {
			fill_rnd(buf, len);
			ssize_t k = n_pwrite(n, buf, len, B + off);
			if (k != len)
				FSX_FAIL("pwrite returned %zd (%s)", k, k < 0 ? en(errno) : "short");
			memcpy(model + off, buf, len);
			if (off + len > size)
				size = off + len;
		} else if (!strcmp(name, "read")) {
			long want = off + len > size ? size - off : len;
			ssize_t k = n_pread(n, rb, len, B + off);
			long d;

			if (k != want)
				FSX_FAIL("pread returned %zd, want %ld (size %ld)%s%s", k, want, size,
					 k < 0 ? ": " : "", k < 0 ? en(errno) : "");
			d = memdiff(rb, model + off, want);
			if (d >= 0)
				FSX_FAIL("read: byte 0x%llx is 0x%02x, want 0x%02x", off + d, rb[d], model[off + d]);
		} else if (!strcmp(name, "truncate")) {
			if (n_ftruncate(n, B + off))
				FSX_FAIL("ftruncate: %s", en(errno));
			if (off < size)
				memset(model + off, 0, size - off);
			size = off;
		} else if (!strcmp(name, "stat")) {
			if (n_fstat(n, &st))
				FSX_FAIL("fstat: %s", en(errno));
			if (st.st_size != B + size)
				FSX_FAIL("fstat size %lld, want %lld", (long long)st.st_size, (long long)(B + size));
		} else if (!strcmp(name, "mapread") || !strcmp(name, "mapwrite")) {
			bool store = name[3] == 'w';
			off_t pg = off & ~(g_ps - 1);
			long end = off + len, mend = end;
			bool tail = !store && end == size && (size % g_ps);
			long d;

			if (tail)
				mend = (size + g_ps - 1) & ~(g_ps - 1);
			if (store) {
				fill_rnd(buf, len);
				if (n_map(n, B + pg, end - pg, off - pg, buf, len, true))
					FSX_FAIL("mmap store: %s%s", en(errno), errno == EFAULT ? " (SIGBUS inside the file size this node reports)" : "");
				memcpy(model + off, buf, len);
			} else {
				if (n_map(n, B + pg, mend - pg, 0, rb, mend - pg, false))
					FSX_FAIL("mmap read: %s%s", en(errno), errno == EFAULT ? " (SIGBUS inside the file size this node reports)" : "");
				d = memdiff(rb + (off - pg), model + off, len);
				if (d >= 0)
					FSX_FAIL("mapread: byte 0x%llx is 0x%02x, want 0x%02x", off + d,
						 rb[off - pg + d], model[off + d]);
				if (tail) {
					d = first_not(rb + (size - pg), 0, mend - size);
					if (d >= 0)
						FSX_FAIL("mapread: byte 0x%lx beyond EOF 0x%lx is 0x%02x, want 0",
							 size + d, size, rb[size - pg + d]);
				}
			}
		} else if (!strcmp(name, "fsync")) {
			if (n_fsync(n))
				FSX_FAIL("fsync: %s", en(errno));
		} else if (!strcmp(name, "reopen")) {
			if (n_reopen(n) < 0)
				FSX_FAIL("reopen: %s", en(errno));
		} else if (!strcmp(name, "verify")) {
			/* all of it, or a random part of a large window; the last one all of it */
			long vo = size > FSX_VWIN && i < g_fsx_ops ? (long)(rnd() % (size - FSX_VWIN + 1)) : 0;
			long vl = size > FSX_VWIN && i < g_fsx_ops ? FSX_VWIN : size;
			ssize_t k = n_pread(n, rb, vl + 1, B + vo);
			long d;

			if (k != vl + (vo + vl < size))
				FSX_FAIL("verify: read %zd bytes at 0x%lx, want %ld", k, vo, vl + (vo + vl < size));
			d = memdiff(rb, model + vo, vl);
			if (d >= 0)
				FSX_FAIL("verify: byte 0x%lx is 0x%02x, want 0x%02x", vo + d, rb[d], model[vo + d]);
		}
	}
	if (two_nodes) {
		ni = 0;
		CHECK(pread_full(nd[0].fd, rb, size + 1, B) == size, "final read on node A: wrong size");
		CHECK(memdiff(rb, model, size) < 0, "final content on node A differs from the model");
	}
	if (B) {	/* the hole below the window reads as zeros */
		long n = B < (64 << 10) ? B : 64 << 10;

		CHECK(pread_full(nd[0].fd, rb, n, B - n) == n && first_not(rb, 0, n) < 0,
		      "the hole just below the fsx window at %lld does not read as zeros", (long long)B);
	}
	free(model);
	free(buf);
	free(rb);
	return R_PASS;
}
