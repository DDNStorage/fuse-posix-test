// SPDX-License-Identifier: GPL-2.0
/*
 * The peer: a process on the other node (or on a second mount) that executes
 * file system calls for the tests.  Binary request/response over a stream
 * (socketpair, ssh stdin/stdout or TCP).  Both ends are Linux, little endian
 * and LP64; open flags and lock commands are translated because they differ
 * between architectures.
 */
#include "fp.h"
#include <netdb.h>
#include <poll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/prctl.h>

#define RPC_MAGIC 0x46505031u
#define RPC_VERSION 2		/* bump when ops change: both nodes must match */
#define RPC_MAXDATA (16u << 20)

enum {
	ROP_HELLO = 1, ROP_RESET, ROP_OPEN, ROP_CLOSE, ROP_PREAD, ROP_PWRITE,
	ROP_WRITE, ROP_FTRUNCATE, ROP_TRUNCATE, ROP_FSYNC, ROP_STAT, ROP_LSTAT,
	ROP_FSTAT, ROP_UNLINK, ROP_RMDIR, ROP_MKDIR, ROP_RENAME, ROP_LINK,
	ROP_SYMLINK, ROP_READLINK, ROP_CHMOD, ROP_CHOWN, ROP_UTIMENS,
	ROP_READDIR, ROP_LOCK, ROP_FLOCK, ROP_MMAP, ROP_MREAD, ROP_MWRITE,
	ROP_MSYNC, ROP_MUNMAP, ROP_SETXATTR, ROP_GETXATTR, ROP_REMOVEXATTR,
	ROP_IORW, ROP_COPY_RANGE, ROP_FALLOCATE, ROP_STATX, ROP_EXEC, ROP_MLOCK,
	/* from here on the ops return -errno */
	ROP_APPEND_LOOP, ROP_BLOCK_LOOP, ROP_WRITE_LOOP, ROP_COUNTER_LOOP,
	ROP_OPEN_LOOP, ROP_RENAME_LOOP, ROP_READ_TORN,
};

struct rreq {
	uint32_t magic, op, seq, len;	/* len: payload bytes that follow */
	int64_t a[8];
	char p1[256], p2[256];
};

struct rrsp {
	uint32_t magic, seq;
	int32_t err;
	uint32_t len;
	int64_t ret;
	int64_t v[16];
};

enum {
	PO_WRONLY = 1 << 0, PO_RDWR = 1 << 1, PO_CREAT = 1 << 2,
	PO_EXCL = 1 << 3, PO_TRUNC = 1 << 4, PO_APPEND = 1 << 5,
	PO_DIRECT = 1 << 6, PO_DIRECTORY = 1 << 7, PO_NOFOLLOW = 1 << 8,
	PO_SYNC = 1 << 9, PO_DSYNC = 1 << 10,
};

static uint32_t of_to_p(int f)
{
	uint32_t p = 0;

	if ((f & O_ACCMODE) == O_WRONLY)
		p |= PO_WRONLY;
	if ((f & O_ACCMODE) == O_RDWR)
		p |= PO_RDWR;
	if (f & O_CREAT)
		p |= PO_CREAT;
	if (f & O_EXCL)
		p |= PO_EXCL;
	if (f & O_TRUNC)
		p |= PO_TRUNC;
	if (f & O_APPEND)
		p |= PO_APPEND;
	if (f & O_DIRECT)
		p |= PO_DIRECT;
	if (f & O_DIRECTORY)
		p |= PO_DIRECTORY;
	if (f & O_NOFOLLOW)
		p |= PO_NOFOLLOW;
	if ((f & O_SYNC) == O_SYNC)
		p |= PO_SYNC;
	else if (f & O_DSYNC)
		p |= PO_DSYNC;
	return p;
}

static int of_from_p(uint32_t p)
{
	int f = 0;

	if (p & PO_WRONLY)
		f |= O_WRONLY;
	if (p & PO_RDWR)
		f |= O_RDWR;
	if (p & PO_CREAT)
		f |= O_CREAT;
	if (p & PO_EXCL)
		f |= O_EXCL;
	if (p & PO_TRUNC)
		f |= O_TRUNC;
	if (p & PO_APPEND)
		f |= O_APPEND;
	if (p & PO_DIRECT)
		f |= O_DIRECT;
	if (p & PO_DIRECTORY)
		f |= O_DIRECTORY;
	if (p & PO_NOFOLLOW)
		f |= O_NOFOLLOW;
	if (p & PO_SYNC)
		f |= O_SYNC;
	if (p & PO_DSYNC)
		f |= O_DSYNC;
	return f;
}

static int lkcmd(int c)
{
	switch (c) {
	case RL_SETLK: return F_SETLK;
	case RL_SETLKW: return F_SETLKW;
	case RL_GETLK: return F_GETLK;
	case RL_OFD_SETLK: return F_OFD_SETLK;
	case RL_OFD_SETLKW: return F_OFD_SETLKW;
	case RL_OFD_GETLK: return F_OFD_GETLK;
	}
	return -1;
}

static void st_to_v(const struct stat *st, int64_t *v)
{
	v[0] = st->st_ino;
	v[1] = st->st_mode;
	v[2] = st->st_nlink;
	v[3] = st->st_uid;
	v[4] = st->st_gid;
	v[5] = st->st_size;
	v[6] = st->st_blocks;
	v[7] = st->st_atim.tv_sec;
	v[8] = st->st_atim.tv_nsec;
	v[9] = st->st_mtim.tv_sec;
	v[10] = st->st_mtim.tv_nsec;
	v[11] = st->st_ctim.tv_sec;
	v[12] = st->st_ctim.tv_nsec;
	v[13] = st->st_blksize;
	v[14] = st->st_dev;
}

static void v_to_st(const int64_t *v, struct stat *st)
{
	memset(st, 0, sizeof(*st));
	st->st_ino = v[0];
	st->st_mode = v[1];
	st->st_nlink = v[2];
	st->st_uid = v[3];
	st->st_gid = v[4];
	st->st_size = v[5];
	st->st_blocks = v[6];
	st->st_atim.tv_sec = v[7];
	st->st_atim.tv_nsec = v[8];
	st->st_mtim.tv_sec = v[9];
	st->st_mtim.tv_nsec = v[10];
	st->st_ctim.tv_sec = v[11];
	st->st_ctim.tv_nsec = v[12];
	st->st_blksize = v[13];
	st->st_dev = v[14];
}

static int xread_full(int fd, void *b, size_t n)
{
	char *p = b;

	while (n) {
		ssize_t k = read(fd, p, n);

		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return -1;
		p += k;
		n -= k;
	}
	return 0;
}

static int xwrite_full(int fd, const void *b, size_t n)
{
	const char *p = b;

	while (n) {
		ssize_t k = write(fd, p, n);

		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return -1;
		p += k;
		n -= k;
	}
	return 0;
}

/* page aligned, so O_DIRECT works on the peer */
static bool grow(unsigned char **b, size_t *cap, size_t need)
{
	void *n;

	if (need <= *cap)
		return true;
	need = (need + 65535) & ~(size_t)65535;
	if (posix_memalign(&n, 65536, need))
		return false;
	if (*b) {
		memcpy(n, *b, *cap);
		free(*b);
	}
	*b = n;
	*cap = need;
	return true;
}

/* ------------------------------------------------------------ server */

static struct { void *p; size_t len; } s_maps[64];
static bool s_open[4096];
static sigjmp_buf s_jb;

static void s_sigbus(int s)
{
	(void)s;
	siglongjmp(s_jb, 1);
}

/* the peer never leaves its root: no absolute paths, no ".." */
static bool path_ok(const char *p)
{
	const char *c = p;

	if (p[0] == '/')
		return false;
	while (*c) {
		size_t l = strcspn(c, "/");

		if (l == 2 && c[0] == '.' && c[1] == '.')
			return false;
		c += l;
		while (*c == '/')
			c++;
	}
	return true;
}

/* run path --probe code ms; exit status, 128 + signal, or -1 with errno */
static int s_exec(const char *path, long code, long ms)
{
	char cs[24], mss[24];
	int ep[2], ee = 0, st;
	pid_t pid;

	snprintf(cs, sizeof(cs), "%ld", code);
	snprintf(mss, sizeof(mss), "%ld", ms);
	if (pipe2(ep, O_CLOEXEC))
		return -1;
	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		int nul = open("/dev/null", O_RDWR), efd = fcntl(ep[1], F_DUPFD_CLOEXEC, 10);

		dup2(nul, 0);
		dup2(nul, 1);
		dup2(efd, 3);
		fcntl(3, F_SETFD, FD_CLOEXEC);
		close_range(4, ~0U, 0);
		signal(SIGBUS, SIG_DFL);
		signal(SIGSEGV, SIG_DFL);
		signal(SIGPIPE, SIG_DFL);
		execv(path, (char *[]){ (char *)path, "--probe", cs, mss, NULL });
		ee = errno;
		(void)!write(3, &ee, sizeof(ee));
		_exit(127);
	}
	close(ep[1]);
	if (read(ep[0], &ee, sizeof(ee)) != sizeof(ee))
		ee = 0;
	close(ep[0]);
	while (waitpid(pid, &st, 0) < 0)
		if (errno != EINTR)
			return -1;
	if (ee) {
		errno = ee;
		return -1;
	}
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

void serve(int in, int out, const char *root)
{
	unsigned char *ib = NULL, *ob = NULL;
	size_t icap = 0, ocap = 0;
	struct sigaction sa = { .sa_handler = s_sigbus };

	if (chdir(root)) {
		fprintf(stderr, "fuse_posix serve: chdir %s: %s\n", root, strerror(errno));
		_exit(1);
	}
	umask(022);
	signal(SIGPIPE, SIG_IGN);
	sigemptyset(&sa.sa_mask);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGSEGV, &sa, NULL);

	for (;;) {
		struct rreq q;
		struct rrsp r = { .magic = RPC_MAGIC };
		int64_t ret = 0;
		size_t olen = 0;
		int e = 0;

		if (xread_full(in, &q, sizeof(q)))
			_exit(0);
		if (q.magic != RPC_MAGIC || q.len > RPC_MAXDATA) {
			fprintf(stderr, "fuse_posix serve: protocol error\n");
			_exit(1);
		}
		if (!grow(&ib, &icap, q.len) || (q.len && xread_full(in, ib, q.len)))
			_exit(1);
		q.p1[255] = q.p2[255] = 0;
		r.seq = q.seq;

#define SV(x) do { ret = (x); if (ret < 0) e = errno; } while (0)
#define NEED_OB(n) do { if (!grow(&ob, &ocap, (n))) { ret = -1; e = ENOMEM; goto reply; } } while (0)
		if (!path_ok(q.p1) || !path_ok(q.p2)) {
			ret = -1;
			e = EPERM;
			goto reply;
		}
		switch (q.op) {
		case ROP_HELLO: {
			struct statfs sf;
			char h[256] = "";

			ret = 1;
			r.v[0] = getpid();
			r.v[1] = geteuid();
			r.v[2] = sysconf(_SC_PAGESIZE);
			r.v[4] = RPC_VERSION;
			if (!statfs(".", &sf))
				r.v[3] = sf.f_type;
			gethostname(h, sizeof(h) - 1);
			NEED_OB(sizeof(h));
			olen = strlen(h);
			memcpy(ob, h, olen);
			break;
		}
		case ROP_RESET:
			for (int i = 0; i < 4096; i++)
				if (s_open[i]) {
					close(i);
					s_open[i] = false;
				}
			for (int i = 0; i < 64; i++)
				if (s_maps[i].p) {
					munmap(s_maps[i].p, s_maps[i].len);
					s_maps[i].p = NULL;
				}
			break;
		case ROP_OPEN:
			SV(open(q.p1, of_from_p(q.a[0]), (mode_t)q.a[1]));
			if (ret >= 0 && ret < 4096)
				s_open[ret] = true;
			break;
		case ROP_CLOSE:
			SV(close(q.a[0]));
			if (q.a[0] >= 0 && q.a[0] < 4096)
				s_open[q.a[0]] = false;
			break;
		case ROP_PREAD:
			NEED_OB(q.a[1]);
			SV(pread(q.a[0], ob, q.a[1], q.a[2]));
			olen = ret > 0 ? ret : 0;
			break;
		case ROP_PWRITE:
			SV(pwrite(q.a[0], ib, q.len, q.a[2]));
			break;
		case ROP_WRITE:
			SV(write(q.a[0], ib, q.len));
			break;
		case ROP_FTRUNCATE:
			SV(ftruncate(q.a[0], q.a[1]));
			break;
		case ROP_TRUNCATE:
			SV(truncate(q.p1, q.a[1]));
			break;
		case ROP_FSYNC:
			SV(fsync(q.a[0]));
			break;
		case ROP_STAT:
		case ROP_LSTAT:
		case ROP_FSTAT: {
			struct stat st;

			if (q.op == ROP_STAT)
				SV(stat(q.p1, &st));
			else if (q.op == ROP_LSTAT)
				SV(lstat(q.p1, &st));
			else
				SV(fstat(q.a[0], &st));
			if (!ret)
				st_to_v(&st, r.v);
			break;
		}
		case ROP_UNLINK:
			SV(unlink(q.p1));
			break;
		case ROP_RMDIR:
			SV(rmdir(q.p1));
			break;
		case ROP_MKDIR:
			SV(mkdir(q.p1, q.a[0]));
			break;
		case ROP_RENAME:
			SV(rename(q.p1, q.p2));
			break;
		case ROP_LINK:
			SV(link(q.p1, q.p2));
			break;
		case ROP_SYMLINK:
			SV(symlink(q.p1, q.p2));
			break;
		case ROP_READLINK:
			NEED_OB(4096);
			SV(readlink(q.p1, (char *)ob, 4096));
			olen = ret > 0 ? ret : 0;
			break;
		case ROP_CHMOD:
			SV(chmod(q.p1, q.a[0]));
			break;
		case ROP_CHOWN:
			SV(chown(q.p1, (uid_t)q.a[0], (gid_t)q.a[1]));
			break;
		case ROP_UTIMENS: {
			struct timespec ts[2] = { { q.a[0], q.a[1] }, { q.a[2], q.a[3] } };

			SV(utimensat(AT_FDCWD, q.p1, q.a[4] ? NULL : ts, 0));
			break;
		}
		case ROP_READDIR: {
			DIR *d = opendir(q.p1);
			struct dirent *de;

			if (!d) {
				ret = -1;
				e = errno;
				break;
			}
			while ((de = readdir(d))) {
				size_t nl = strlen(de->d_name) + 1;
				uint64_t ino = de->d_ino;

				NEED_OB(olen + 9 + nl);
				memcpy(ob + olen, &ino, 8);
				ob[olen + 8] = de->d_type;
				memcpy(ob + olen + 9, de->d_name, nl);
				olen += 9 + nl;
				ret++;
			}
			closedir(d);
			break;
		}
		case ROP_LOCK: {
			struct flock fl = {
				.l_type = q.a[2], .l_whence = SEEK_SET,
				.l_start = q.a[3], .l_len = q.a[4],
			};
			int c = lkcmd(q.a[1]);

			if (c < 0) {
				ret = -1;
				e = EINVAL;
				break;
			}
			SV(fcntl(q.a[0], c, &fl));
			r.v[0] = fl.l_type;
			r.v[1] = fl.l_start;
			r.v[2] = fl.l_len;
			r.v[3] = fl.l_pid;
			break;
		}
		case ROP_FLOCK:
			SV(flock(q.a[0], q.a[1]));
			break;
		case ROP_MMAP: {
			void *p;
			int i;

			for (i = 0; i < 64 && s_maps[i].p; i++)
				;
			if (i == 64) {
				ret = -1;
				e = ENOMEM;
				break;
			}
			p = mmap(NULL, q.a[1], q.a[2] ? PROT_READ | PROT_WRITE : PROT_READ,
				 q.a[4] ? MAP_PRIVATE : MAP_SHARED, q.a[0], q.a[3]);
			if (p == MAP_FAILED) {
				ret = -1;
				e = errno;
				break;
			}
			s_maps[i].p = p;
			s_maps[i].len = q.a[1];
			ret = i;
			break;
		}
		case ROP_MREAD:
		case ROP_MWRITE:
		case ROP_MSYNC:
		case ROP_MLOCK:
		case ROP_MUNMAP: {
			int64_t i = q.a[0];
			size_t off = q.a[1], len = q.op == ROP_MREAD ? (size_t)q.a[2] : q.len;
			char *p;

			if (i < 0 || i >= 64 || !s_maps[i].p) {
				ret = -1;
				e = EBADF;
				break;
			}
			p = s_maps[i].p;
			if (q.op == ROP_MSYNC) {
				SV(msync(p, s_maps[i].len, q.a[1]));
				break;
			}
			if (q.op == ROP_MLOCK) {
				SV(q.a[1] ? mlock(p, s_maps[i].len) : munlock(p, s_maps[i].len));
				break;
			}
			if (q.op == ROP_MUNMAP) {
				SV(munmap(p, s_maps[i].len));
				s_maps[i].p = NULL;
				break;
			}
			if (off + len > s_maps[i].len) {
				ret = -1;
				e = EINVAL;
				break;
			}
			NEED_OB(len);
			if (sigsetjmp(s_jb, 1) == 0) {
				if (q.op == ROP_MREAD)
					memcpy(ob, p + off, len);
				else
					memcpy(p + off, ib, len);
				ret = len;
				olen = q.op == ROP_MREAD ? len : 0;
			} else {
				ret = -1;	/* SIGBUS/SIGSEGV */
				e = EFAULT;
				olen = 0;
			}
			break;
		}
		case ROP_SETXATTR:
			SV(setxattr(q.p1, q.p2, ib, q.len, q.a[0]));
			break;
		case ROP_GETXATTR:
			NEED_OB(65536);
			SV(getxattr(q.p1, q.p2, ob, 65536));
			olen = ret > 0 ? ret : 0;
			break;
		case ROP_REMOVEXATTR:
			SV(removexattr(q.p1, q.p2));
			break;
		case ROP_IORW:
			if (q.a[4]) {
				SV(io_rw(q.a[3], q.a[0], ib, q.len, q.a[2], true));
			} else {
				NEED_OB(q.a[1]);
				SV(io_rw(q.a[3], q.a[0], ob, q.a[1], q.a[2], false));
				olen = ret > 0 ? ret : 0;
			}
			break;
		case ROP_COPY_RANGE: {
			off_t oi = q.a[1], oo = q.a[3];

			SV(copy_file_range(q.a[0], q.a[1] < 0 ? NULL : &oi, q.a[2],
					   q.a[3] < 0 ? NULL : &oo, q.a[4], q.a[5]));
			r.v[0] = oi;
			r.v[1] = oo;
			break;
		}
		case ROP_FALLOCATE:
			SV(fallocate(q.a[0], q.a[1], q.a[2], q.a[3]));
			break;
		case ROP_STATX: {
			struct statx sx;

			NEED_OB(sizeof(sx));
			SV(statx(q.a[0] >= 0 ? (int)q.a[0] : AT_FDCWD, q.p1, q.a[1], q.a[2], &sx));
			if (!ret) {
				memcpy(ob, &sx, sizeof(sx));
				olen = sizeof(sx);
			}
			break;
		}
		case ROP_EXEC:
			ret = s_exec(q.p1, q.a[0], q.a[1]);
			if (ret < 0)
				e = errno;
			break;
		case ROP_APPEND_LOOP:
			ret = append_loop(q.a[0], q.a[1], q.a[2], q.a[3]);
			break;
		case ROP_BLOCK_LOOP:
			ret = block_loop(q.a[0], q.a[1], q.a[2], q.a[3], q.a[4], q.a[5]);
			break;
		case ROP_WRITE_LOOP:
			ret = write_loop(q.a[0], q.a[1], q.a[2], q.a[3], q.a[4]);
			break;
		case ROP_COUNTER_LOOP:
			ret = counter_loop(q.p1, q.a[0], q.a[1]);
			break;
		case ROP_OPEN_LOOP: {
			long a, b, c;

			ret = open_loop(q.p1, q.a[0], q.a[1], &a, &b, &c);
			r.v[0] = a;
			r.v[1] = b;
			r.v[2] = c;
			break;
		}
		case ROP_RENAME_LOOP:
			ret = rename_loop(q.p1, q.p2, q.a[0]);
			break;
		case ROP_READ_TORN: {
			long torn;

			ret = read_torn_loop(q.a[0], q.a[1], q.a[2], q.a[3], &torn);
			r.v[0] = torn;
			break;
		}
		default:
			ret = -1;
			e = ENOSYS;
		}
		/* the loops return -errno */
		if (q.op >= ROP_APPEND_LOOP && ret < 0) {
			e = -ret;
			ret = -1;
		}
#undef SV
#undef NEED_OB
reply:
		r.ret = ret;
		r.err = ret < 0 ? e : 0;
		r.len = olen;
		if (xwrite_full(out, &r, sizeof(r)) || (olen && xwrite_full(out, ob, olen)))
			_exit(0);
	}
}

static int split_hostport(const char *s, char *host, size_t hl, char *port, size_t pl)
{
	const char *c = strrchr(s, ':');

	if (!c) {
		snprintf(host, hl, "%s", "");
		snprintf(port, pl, "%s", s);
		return 0;
	}
	snprintf(host, hl, "%.*s", (int)(c - s), s);
	snprintf(port, pl, "%s", c + 1);
	return 0;
}

int listen_serve(const char *spec, const char *root)
{
	struct addrinfo hints = {
		.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_flags = AI_PASSIVE,
	}, *ai;
	char host[256], port[32];
	int s, one = 1, rc;

	split_hostport(spec, host, sizeof(host), port, sizeof(port));
	rc = getaddrinfo(host[0] ? host : NULL, port, &hints, &ai);
	if (rc) {
		fprintf(stderr, "fuse_posix: %s: %s\n", spec, gai_strerror(rc));
		return 1;
	}
	s = socket(ai->ai_family, ai->ai_socktype, 0);
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (s < 0 || bind(s, ai->ai_addr, ai->ai_addrlen) || listen(s, 4)) {
		perror("fuse_posix: listen");
		return 1;
	}
	freeaddrinfo(ai);
	fprintf(stderr, "fuse_posix: serving %s on %s; UNAUTHENTICATED, use on a trusted test network only\n",
		root, spec);
	signal(SIGCHLD, SIG_IGN);
	for (;;) {
		int c = accept(s, NULL, NULL);

		if (c < 0)
			continue;
		if (fork() == 0) {
			close(s);
			signal(SIGCHLD, SIG_DFL);	/* exec and loop ops wait for their children */
			setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			serve(c, c, root);
		}
		close(c);
	}
}

/* ------------------------------------------------------------ client */

static int g_pin = -1, g_pout = -1;
static uint32_t g_ctr;
static unsigned char *g_junk;
static size_t g_junkcap;

static uint32_t next_seq(void)
{
	return ((uint32_t)getpid() << 16) | (++g_ctr & 0xffff);
}

int peer_connect(const char *spec, const char *rbin)
{
	if (!strncmp(spec, "tcp:", 4)) {
		struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *ai;
		char host[256], port[32];
		int s, one = 1, rc;

		split_hostport(spec + 4, host, sizeof(host), port, sizeof(port));
		rc = getaddrinfo(host, port, &hints, &ai);
		if (rc) {
			fprintf(stderr, "fuse_posix: %s: %s\n", spec, gai_strerror(rc));
			return -1;
		}
		s = socket(ai->ai_family, ai->ai_socktype, 0);
		if (s < 0 || connect(s, ai->ai_addr, ai->ai_addrlen)) {
			perror("fuse_posix: connect");
			return -1;
		}
		freeaddrinfo(ai);
		setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		g_pin = g_pout = s;
	} else if (spec[0] != '/' && strchr(spec, ':')) {
		const char *c = strchr(spec, ':');
		char host[256];
		int to[2], from[2];

		snprintf(host, sizeof(host), "%.*s", (int)(c - spec), spec);
		if (pipe(to) || pipe(from))
			return -1;
		fflush(NULL);
		if (fork() == 0) {
			dup2(to[0], 0);
			dup2(from[1], 1);
			close(to[0]); close(to[1]); close(from[0]); close(from[1]);
			execlp("ssh", "ssh", "-T", "-o", "BatchMode=yes", host,
			       rbin, "--serve", c + 1, (char *)NULL);
			perror("exec ssh");
			_exit(127);
		}
		close(to[0]);
		close(from[1]);
		g_pin = from[0];
		g_pout = to[1];
	} else {
		int sv[2];

		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv))
			return -1;
		fflush(NULL);
		if (fork() == 0) {
			prctl(PR_SET_PDEATHSIG, SIGKILL);
			close(sv[0]);
			serve(sv[1], sv[1], spec);
		}
		close(sv[1]);
		g_pin = g_pout = sv[0];
	}
	g_have_peer = true;
	return 0;
}

static long rsend(struct rreq *q, const void *in, size_t inlen)
{
	if (!g_have_peer || g_peer_dead) {
		errno = ENOTCONN;
		return -1;
	}
	q->magic = RPC_MAGIC;
	q->seq = next_seq();
	q->len = inlen;
	if (xwrite_full(g_pout, q, sizeof(*q)) || (inlen && xwrite_full(g_pout, in, inlen))) {
		g_peer_dead = true;
		errno = EPIPE;
		return -1;
	}
	return q->seq;
}

static int64_t rwait(long seq, void *out, size_t outmax, struct rrsp *r)
{
	if (seq < 0)
		return -1;
	for (;;) {
		struct pollfd pfd = { .fd = g_pin, .events = POLLIN };
		size_t take, rest;
		int pr = poll(&pfd, 1, g_timeout * 1000);

		if (pr <= 0) {
			fprintf(stderr, "fuse_posix: peer timed out\n");
			g_peer_dead = true;
			errno = ETIMEDOUT;
			return -1;
		}
		if (xread_full(g_pin, r, sizeof(*r)) || r->magic != RPC_MAGIC || r->len > RPC_MAXDATA) {
			fprintf(stderr, "fuse_posix: peer connection lost\n");
			g_peer_dead = true;
			errno = EPIPE;
			return -1;
		}
		take = r->seq == (uint32_t)seq ? (r->len < outmax ? r->len : outmax) : 0;
		if (take && xread_full(g_pin, out, take))
			goto lost;
		rest = r->len - take;
		if (rest) {
			if (!grow(&g_junk, &g_junkcap, rest) || xread_full(g_pin, g_junk, rest))
				goto lost;
		}
		if (r->seq != (uint32_t)seq)
			continue;	/* stale answer from a killed test */
		if (r->ret < 0)
			errno = r->err;
		return r->ret;
	}
lost:
	g_peer_dead = true;
	errno = EPIPE;
	return -1;
}

static int64_t rcall(struct rreq *q, const void *in, size_t inlen, void *out,
		     size_t outmax, struct rrsp *r)
{
	return rwait(rsend(q, in, inlen), out, outmax, r);
}

bool rready(void)
{
	struct pollfd pfd = { .fd = g_pin, .events = POLLIN };

	return poll(&pfd, 1, 0) > 0;
}

static void rpath(char *dst, const char *p)
{
	snprintf(dst, 256, "%s/%s", g_rdir, p);
}

#define RQ(op_) struct rreq q; struct rrsp r; memset(&q, 0, sizeof(q)); q.op = (op_)

int peer_hello(char *info, size_t len)
{
	char host[256] = "";
	int64_t ret;
	RQ(ROP_HELLO);

	ret = rcall(&q, NULL, 0, host, sizeof(host) - 1, &r);
	if (ret < 0)
		return -1;
	host[r.len < sizeof(host) ? r.len : sizeof(host) - 1] = 0;
	if (r.v[4] != RPC_VERSION) {
		fprintf(stderr, "fuse_posix: node B runs protocol version %lld, this binary %d: rebuild fuse_posix on node B\n",
			(long long)r.v[4], RPC_VERSION);
		return -1;
	}
	snprintf(info, len, "host %s, pid %lld, euid %lld, page size %lld, fs magic 0x%llx",
		 host, (long long)r.v[0], (long long)r.v[1], (long long)r.v[2],
		 (long long)r.v[3]);
	return 0;
}

int peer_reset(void)
{
	RQ(ROP_RESET);
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_open(const char *p, int flags, mode_t mode)
{
	return r_wait(r_open_send(p, flags, mode), NULL);
}

long r_open_send(const char *p, int flags, mode_t mode)
{
	RQ(ROP_OPEN);
	(void)r;
	rpath(q.p1, p);
	q.a[0] = of_to_p(flags);
	q.a[1] = mode;
	return rsend(&q, NULL, 0);
}

long r_wait(long seq, int64_t v[16])
{
	struct rrsp r;
	int64_t ret = rwait(seq, NULL, 0, &r);

	if (v && seq >= 0)
		memcpy(v, r.v, sizeof(r.v));
	return ret;
}

int r_close(int fd)
{
	RQ(ROP_CLOSE);
	q.a[0] = fd;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

ssize_t r_pread(int fd, void *b, size_t n, off_t off)
{
	RQ(ROP_PREAD);
	q.a[0] = fd;
	q.a[1] = n;
	q.a[2] = off;
	return rcall(&q, NULL, 0, b, n, &r);
}

ssize_t r_pread_full(int fd, void *b, size_t n, off_t off)
{
	size_t done = 0;

	while (done < n) {
		size_t c = n - done > (4u << 20) ? (4u << 20) : n - done;
		ssize_t k = r_pread(fd, (char *)b + done, c, off + done);

		if (k < 0)
			return -1;
		if (k == 0)
			break;
		done += k;
	}
	return done;
}

ssize_t r_pwrite(int fd, const void *b, size_t n, off_t off)
{
	RQ(ROP_PWRITE);
	q.a[0] = fd;
	q.a[2] = off;
	return rcall(&q, b, n, NULL, 0, &r);
}

ssize_t r_write(int fd, const void *b, size_t n)
{
	RQ(ROP_WRITE);
	q.a[0] = fd;
	return rcall(&q, b, n, NULL, 0, &r);
}

int r_ftruncate(int fd, off_t len)
{
	RQ(ROP_FTRUNCATE);
	q.a[0] = fd;
	q.a[1] = len;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_truncate(const char *p, off_t len)
{
	RQ(ROP_TRUNCATE);
	rpath(q.p1, p);
	q.a[1] = len;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_fsync(int fd)
{
	RQ(ROP_FSYNC);
	q.a[0] = fd;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

static int r_statop(int op, const char *p, int fd, struct stat *st)
{
	int64_t ret;
	RQ(op);

	if (p)
		rpath(q.p1, p);
	q.a[0] = fd;
	ret = rcall(&q, NULL, 0, NULL, 0, &r);
	if (ret == 0)
		v_to_st(r.v, st);
	return ret;
}

int r_stat(const char *p, struct stat *st) { return r_statop(ROP_STAT, p, -1, st); }
int r_lstat(const char *p, struct stat *st) { return r_statop(ROP_LSTAT, p, -1, st); }
int r_fstat(int fd, struct stat *st) { return r_statop(ROP_FSTAT, NULL, fd, st); }

static int r_pathop(int op, const char *a, const char *b, int64_t a0, int64_t a1)
{
	RQ(op);
	if (a)
		rpath(q.p1, a);
	if (b)
		rpath(q.p2, b);
	q.a[0] = a0;
	q.a[1] = a1;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

long r_mkdir_send(const char *p, mode_t mode)
{
	RQ(ROP_MKDIR);
	(void)r;
	rpath(q.p1, p);
	q.a[0] = mode;
	return rsend(&q, NULL, 0);
}

int r_unlink(const char *p) { return r_pathop(ROP_UNLINK, p, NULL, 0, 0); }
int r_rmdir(const char *p) { return r_pathop(ROP_RMDIR, p, NULL, 0, 0); }
int r_mkdir(const char *p, mode_t m) { return r_pathop(ROP_MKDIR, p, NULL, m, 0); }
int r_rename(const char *a, const char *b) { return r_pathop(ROP_RENAME, a, b, 0, 0); }
int r_link(const char *a, const char *b) { return r_pathop(ROP_LINK, a, b, 0, 0); }
int r_chmod(const char *p, mode_t m) { return r_pathop(ROP_CHMOD, p, NULL, m, 0); }
int r_chown(const char *p, uid_t u, gid_t g)
{
	return r_pathop(ROP_CHOWN, p, NULL, u == (uid_t)-1 ? -1 : (int64_t)u,
			g == (gid_t)-1 ? -1 : (int64_t)g);
}

int r_symlink(const char *target, const char *lp)
{
	RQ(ROP_SYMLINK);
	snprintf(q.p1, sizeof(q.p1), "%s", target);	/* content, not a path */
	rpath(q.p2, lp);
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

ssize_t r_readlink(const char *p, char *buf, size_t sz)
{
	RQ(ROP_READLINK);
	rpath(q.p1, p);
	return rcall(&q, NULL, 0, buf, sz, &r);
}

int r_utimens(const char *p, const struct timespec ts[2])
{
	RQ(ROP_UTIMENS);
	rpath(q.p1, p);
	if (ts) {
		q.a[0] = ts[0].tv_sec;
		q.a[1] = ts[0].tv_nsec;
		q.a[2] = ts[1].tv_sec;
		q.a[3] = ts[1].tv_nsec;
	} else {
		q.a[4] = 1;
	}
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_readdir(const char *p, struct rdent **out)
{
	unsigned char *b = malloc(RPC_MAXDATA);
	int64_t n;
	size_t off = 0;
	RQ(ROP_READDIR);

	rpath(q.p1, p);
	n = rcall(&q, NULL, 0, b, RPC_MAXDATA, &r);
	if (n < 0) {
		free(b);
		return -1;
	}
	*out = calloc(n + 1, sizeof(**out));
	for (int64_t i = 0; i < n && off < r.len; i++) {
		memcpy(&(*out)[i].ino, b + off, 8);
		(*out)[i].type = b[off + 8];
		snprintf((*out)[i].name, sizeof((*out)[i].name), "%s", (char *)b + off + 9);
		off += 9 + strlen((char *)b + off + 9) + 1;
	}
	free(b);
	return n;
}

long r_lock_send(int fd, int cmd, short type, off_t start, off_t len)
{
	RQ(ROP_LOCK);
	(void)r;
	q.a[0] = fd;
	q.a[1] = cmd;
	q.a[2] = type;
	q.a[3] = start;
	q.a[4] = len;
	return rsend(&q, NULL, 0);
}

int r_lock(int fd, int cmd, short type, off_t start, off_t len, struct flock *out)
{
	int64_t v[16];
	long ret = r_wait(r_lock_send(fd, cmd, type, start, len), v);

	if (out && ret == 0) {
		memset(out, 0, sizeof(*out));
		out->l_type = v[0];
		out->l_start = v[1];
		out->l_len = v[2];
		out->l_pid = v[3];
	}
	return ret;
}

int r_flock(int fd, int op)
{
	RQ(ROP_FLOCK);
	q.a[0] = fd;
	q.a[1] = op;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_mmap(int fd, size_t len, int rw, off_t off)
{
	RQ(ROP_MMAP);
	q.a[0] = fd;
	q.a[1] = len;
	q.a[2] = rw;
	q.a[3] = off;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

ssize_t r_mread(int id, size_t off, void *b, size_t n)
{
	RQ(ROP_MREAD);
	q.a[0] = id;
	q.a[1] = off;
	q.a[2] = n;
	return rcall(&q, NULL, 0, b, n, &r);
}

ssize_t r_mwrite(int id, size_t off, const void *b, size_t n)
{
	RQ(ROP_MWRITE);
	q.a[0] = id;
	q.a[1] = off;
	return rcall(&q, b, n, NULL, 0, &r);
}

int r_msync(int id, int flags)
{
	RQ(ROP_MSYNC);
	q.a[0] = id;
	q.a[1] = flags;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_munmap(int id)
{
	RQ(ROP_MUNMAP);
	q.a[0] = id;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_setxattr(const char *p, const char *name, const void *v, size_t n, int flags)
{
	RQ(ROP_SETXATTR);
	rpath(q.p1, p);
	snprintf(q.p2, sizeof(q.p2), "%s", name);
	q.a[0] = flags;
	return rcall(&q, v, n, NULL, 0, &r);
}

ssize_t r_getxattr(const char *p, const char *name, void *v, size_t n)
{
	RQ(ROP_GETXATTR);
	rpath(q.p1, p);
	snprintf(q.p2, sizeof(q.p2), "%s", name);
	return rcall(&q, NULL, 0, v, n, &r);
}

int r_removexattr(const char *p, const char *name)
{
	RQ(ROP_REMOVEXATTR);
	rpath(q.p1, p);
	snprintf(q.p2, sizeof(q.p2), "%s", name);
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_mkfile(const char *p, const void *b, size_t n)
{
	int fd = r_open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (fd < 0)
		return -1;
	if (n && r_pwrite(fd, b, n, 0) != (ssize_t)n) {
		int e = errno;

		r_close(fd);
		errno = e ? e : EIO;
		return -1;
	}
	return r_close(fd);
}

long r_append_loop_send(int fd, long n, int reclen, int id)
{
	RQ(ROP_APPEND_LOOP);
	(void)r;
	q.a[0] = fd; q.a[1] = n; q.a[2] = reclen; q.a[3] = id;
	return rsend(&q, NULL, 0);
}

long r_block_loop_send(int fd, long nb, long bs, int parity, long iters, int tag)
{
	RQ(ROP_BLOCK_LOOP);
	(void)r;
	q.a[0] = fd; q.a[1] = nb; q.a[2] = bs; q.a[3] = parity; q.a[4] = iters; q.a[5] = tag;
	return rsend(&q, NULL, 0);
}

long r_write_loop_send(int fd, off_t off, size_t len, long count, int byte)
{
	RQ(ROP_WRITE_LOOP);
	(void)r;
	q.a[0] = fd; q.a[1] = off; q.a[2] = len; q.a[3] = count; q.a[4] = byte;
	return rsend(&q, NULL, 0);
}

long r_counter_loop_send(const char *p, long count, int kind)
{
	RQ(ROP_COUNTER_LOOP);
	(void)r;
	rpath(q.p1, p);
	q.a[0] = count; q.a[1] = kind;
	return rsend(&q, NULL, 0);
}

long r_open_loop_send(const char *p, long ms, long expect_len)
{
	RQ(ROP_OPEN_LOOP);
	(void)r;
	rpath(q.p1, p);
	q.a[0] = ms; q.a[1] = expect_len;
	return rsend(&q, NULL, 0);
}

long r_rename_loop_send(const char *prefix, const char *target, long ms)
{
	RQ(ROP_RENAME_LOOP);
	(void)r;
	rpath(q.p1, prefix);
	rpath(q.p2, target);
	q.a[0] = ms;
	return rsend(&q, NULL, 0);
}

long r_read_torn_send(int fd, off_t off, size_t len, long ms)
{
	RQ(ROP_READ_TORN);
	(void)r;
	q.a[0] = fd; q.a[1] = off; q.a[2] = len; q.a[3] = ms;
	return rsend(&q, NULL, 0);
}

ssize_t r_iorw(int m, int fd, void *b, size_t n, off_t off, bool wr)
{
	RQ(ROP_IORW);
	q.a[0] = fd; q.a[1] = n; q.a[2] = off; q.a[3] = m; q.a[4] = wr;
	return wr ? rcall(&q, b, n, NULL, 0, &r) : rcall(&q, NULL, 0, b, n, &r);
}

ssize_t r_copy_file_range(int fi, off_t *oi, int fo, off_t *oo, size_t len, unsigned flags)
{
	int64_t ret;
	RQ(ROP_COPY_RANGE);

	q.a[0] = fi; q.a[1] = oi ? *oi : -1; q.a[2] = fo; q.a[3] = oo ? *oo : -1;
	q.a[4] = len; q.a[5] = flags;
	ret = rcall(&q, NULL, 0, NULL, 0, &r);
	if (ret >= 0) {
		if (oi)
			*oi = r.v[0];
		if (oo)
			*oo = r.v[1];
	}
	return ret;
}

int r_fallocate(int fd, int mode, off_t off, off_t len)
{
	RQ(ROP_FALLOCATE);
	q.a[0] = fd; q.a[1] = mode; q.a[2] = off; q.a[3] = len;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

/* p NULL: statx of fd (pass AT_EMPTY_PATH in flags) */
int r_statx(const char *p, int fd, int flags, unsigned mask, struct statx *sx)
{
	RQ(ROP_STATX);
	if (p) {
		rpath(q.p1, p);
		q.a[0] = -1;
	} else {
		q.a[0] = fd;
	}
	q.a[1] = flags;
	q.a[2] = mask;
	memset(sx, 0, sizeof(*sx));
	return rcall(&q, NULL, 0, sx, sizeof(*sx), &r);
}

long r_exec_send(const char *p, int code, int ms)
{
	RQ(ROP_EXEC);
	(void)r;
	rpath(q.p1, p);
	q.a[0] = code;
	q.a[1] = ms;
	return rsend(&q, NULL, 0);
}

int r_exec(const char *p, int code, int ms)
{
	return r_wait(r_exec_send(p, code, ms), NULL);
}

int r_mlock(int id, int lock)
{
	RQ(ROP_MLOCK);
	q.a[0] = id;
	q.a[1] = lock;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_mmap_private(int fd, size_t len, off_t off)
{
	RQ(ROP_MMAP);
	q.a[0] = fd; q.a[1] = len; q.a[2] = 1; q.a[3] = off; q.a[4] = 1;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}
