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
#define RPC_NOTE 0x4650504eu	/* a note about a request (v[0]: NOTE_*) before its reply */
#define RPC_VERSION 9		/* bump when ops change: both nodes must match */
#define RPC_MAXDATA (16u << 20)

enum {
	ROP_HELLO = 1, ROP_RESET, ROP_OPEN, ROP_CLOSE, ROP_PREAD, ROP_PWRITE,
	ROP_WRITE, ROP_FTRUNCATE, ROP_TRUNCATE, ROP_FSYNC, ROP_STAT, ROP_LSTAT,
	ROP_FSTAT, ROP_UNLINK, ROP_RMDIR, ROP_MKDIR, ROP_RENAME, ROP_LINK,
	ROP_SYMLINK, ROP_READLINK, ROP_CHMOD, ROP_CHOWN, ROP_UTIMENS,
	ROP_READDIR, ROP_LOCK, ROP_FLOCK, ROP_MMAP, ROP_MREAD, ROP_MWRITE,
	ROP_MSYNC, ROP_MUNMAP, ROP_SETXATTR, ROP_GETXATTR, ROP_REMOVEXATTR,
	ROP_IORW, ROP_COPY_RANGE, ROP_FALLOCATE, ROP_STATX, ROP_EXEC, ROP_MLOCK,
	ROP_DUP, ROP_FORK, ROP_SUB, ROP_KILL, ROP_LSEEK, ROP_ACCESS, ROP_SETID,
	ROP_DIR,
	/* from here on the ops return -errno */
	ROP_APPEND_LOOP, ROP_BLOCK_LOOP, ROP_WRITE_LOOP, ROP_COUNTER_LOOP,
	ROP_OPEN_LOOP, ROP_RENAME_LOOP, ROP_READ_TORN, ROP_RACE_LOOP,
	ROP_EXTEND_LOOP, ROP_RECORD_LOOP,
};

/* ROP_DIR: a[0] */
enum { DOP_OPEN, DOP_READ, DOP_REWIND, DOP_CLOSE, DOP_CREAT, DOP_FSTAT };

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
static DIR *s_dirs[16];
static bool s_open[4096];
static sigjmp_buf s_jb;

/*
 * Sub-processes (ROP_FORK): children of the server, each serving its own
 * requests over a pipe pair, so node B can have more than one process (lock
 * owner) and one of them can block while the others go on.  The server
 * forwards ROP_SUB requests without waiting and relays the replies as they
 * come; the client matches them by sequence number.
 */
#define MAXSUB 8
static struct sub {
	pid_t pid;
	int to, from;
	int npend;
	uint32_t pend[32];
} s_sub[MAXSUB];
static bool s_is_sub;

static int xwrite_full(int fd, const void *b, size_t n);
static int xread_full(int fd, void *b, size_t n);
static bool grow(unsigned char **b, size_t *cap, size_t need);

static void s_pend_del(struct sub *s, uint32_t seq)
{
	for (int k = 0; k < s->npend; k++)
		if (s->pend[k] == seq) {
			s->pend[k] = s->pend[--s->npend];
			return;
		}
}

/* relay one reply of sub i to out; false when the sub is gone */
static bool s_relay(int i, int out)
{
	static unsigned char *b;
	static size_t cap;
	struct sub *s = &s_sub[i];
	struct rrsp r;

	if (xread_full(s->from, &r, sizeof(r)) || (r.magic != RPC_MAGIC && r.magic != RPC_NOTE) ||
	    r.len > RPC_MAXDATA || !grow(&b, &cap, r.len ? r.len : 1) || (r.len && xread_full(s->from, b, r.len)))
		return false;
	if (r.magic == RPC_MAGIC)
		s_pend_del(s, r.seq);
	if (xwrite_full(out, &r, sizeof(r)) || (r.len && xwrite_full(out, b, r.len)))
		_exit(0);
	return true;
}

/* sub i exited: relay what it still wrote, fail what it never answered */
static void s_sub_gone(int i, int out, bool reply)
{
	struct sub *s = &s_sub[i];

	kill(s->pid, SIGKILL);
	while (waitpid(s->pid, NULL, 0) < 0 && errno == EINTR)
		;
	while (reply && s_relay(i, out))
		;
	for (int k = 0; reply && k < s->npend; k++) {
		struct rrsp r = { .magic = RPC_MAGIC, .seq = s->pend[k], .err = ECHILD, .ret = -1 };

		if (xwrite_full(out, &r, sizeof(r)))
			_exit(0);
	}
	close(s->to);
	close(s->from);
	memset(s, 0, sizeof(*s));
}

/* relay replies of sub-processes until a request arrives on in */
static void s_pump(int in, int out)
{
	for (;;) {
		struct pollfd p[1 + MAXSUB];
		int map[MAXSUB], n = 1;

		p[0] = (struct pollfd){ .fd = in, .events = POLLIN };
		for (int i = 0; i < MAXSUB; i++)
			if (s_sub[i].pid > 0) {
				map[n - 1] = i;
				p[n++] = (struct pollfd){ .fd = s_sub[i].from, .events = POLLIN };
			}
		if (n == 1)
			return;
		if (poll(p, n, -1) < 0) {
			if (errno == EINTR)
				continue;
			return;
		}
		for (int k = 1; k < n; k++)
			if (p[k].revents && !s_relay(map[k - 1], out))
				s_sub_gone(map[k - 1], out, true);
		if (p[0].revents)
			return;
	}
}

static int s_fork(int in, int out, bool inherit)
{
	int to[2], from[2], i;
	pid_t pid;

	if (s_is_sub) {
		errno = EPERM;
		return -1;
	}
	for (i = 0; i < MAXSUB && s_sub[i].pid > 0; i++)
		;
	if (i == MAXSUB) {
		errno = EAGAIN;
		return -1;
	}
	if (pipe2(to, O_CLOEXEC))
		return -1;
	if (pipe2(from, O_CLOEXEC)) {
		close(to[0]);
		close(to[1]);
		return -1;
	}
	fflush(NULL);
	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		int nul = open("/dev/null", O_RDWR);

		prctl(PR_SET_PDEATHSIG, SIGKILL);
		s_is_sub = true;
		close(to[1]);
		close(from[0]);
		for (int k = 0; k < MAXSUB; k++)
			if (s_sub[k].pid > 0) {
				close(s_sub[k].to);
				close(s_sub[k].from);
			}
		memset(s_sub, 0, sizeof(s_sub));
		/* keep 0 and 1 taken, so no test file lands there */
		dup2(nul, in);
		dup2(nul, out);
		close(nul);
		if (!inherit)
			for (int k = 0; k < 4096; k++)
				if (s_open[k]) {
					close(k);
					s_open[k] = false;
				}
		serve(to[0], from[1], ".");
	}
	close(to[0]);
	close(from[1]);
	s_sub[i] = (struct sub){ .pid = pid, .to = to[1], .from = from[0] };
	return i + 1;
}

static timer_t s_tmr[2];
static pid_t s_tmr_pid[2];
volatile sig_atomic_t g_intr_hits;

static void intr_handler(int s)
{
	(void)s;
	g_intr_hits++;
}

static void intr_set(int k, int ms)
{
	static const int sig[2] = { SIGUSR2, SIGUSR1 };
	struct sigaction sa = { .sa_handler = intr_handler, .sa_flags = k ? SA_RESTART : 0 };
	struct sigevent sev = { .sigev_notify = SIGEV_SIGNAL, .sigev_signo = sig[k] };
	struct itimerspec its = { .it_value = { ms / 1000, (ms % 1000) * 1000000L } };

	sigemptyset(&sa.sa_mask);
	sigaction(sig[k], &sa, NULL);
	if (s_tmr_pid[k] != getpid()) {	/* timers are not inherited by fork() */
		if (timer_create(CLOCK_MONOTONIC, &sev, &s_tmr[k]))
			return;
		s_tmr_pid[k] = getpid();
	}
	timer_settime(s_tmr[k], 0, &its, NULL);
}

/*
 * Interrupt the next blocking call of this process: after ms with a signal
 * whose handler has no SA_RESTART (the call fails with EINTR), after
 * restart_ms with one whose handler has SA_RESTART (Linux restarts F_SETLKW).
 * 0 leaves that one out.
 */
void intr_arm(int ms, int restart_ms)
{
	if (ms > 0)
		intr_set(0, ms);
	if (restart_ms > 0)
		intr_set(1, restart_ms);
}

void intr_disarm(void)
{
	struct itimerspec z = { { 0, 0 }, { 0, 0 } };
	int e = errno;

	for (int k = 0; k < 2; k++)
		if (s_tmr_pid[k] == getpid())
			timer_settime(s_tmr[k], 0, &z, NULL);
	errno = e;
}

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
/* the request being served, for s_note() */
static int s_out = -1;
static uint32_t s_seq;

/*
 * Tell node A something about the request being served before its reply:
 * from the main thread, or from a watcher thread while the main thread is
 * blocked in a call (asleep_stop() joins it before the reply is written).
 */
static void s_note(int what)
{
	struct rrsp n = { .magic = RPC_NOTE, .seq = s_seq };

	n.v[0] = what;
	(void)!xwrite_full(s_out, &n, sizeof(n));
}

static void s_note_asleep(void *arg)
{
	(void)arg;
	s_note(NOTE_ASLEEP);
}

/* run path --probe code ms; NOTE_RUNNING once the exec has succeeded */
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
	if (!ee)	/* FD_CLOEXEC closed the pipe: the program runs */
		s_note(NOTE_RUNNING);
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
		struct asleep_watch aw = { .started = false };
		struct rreq q;
		struct rrsp r = { .magic = RPC_MAGIC };
		int64_t ret = 0;
		size_t olen = 0;
		int e = 0;

		s_pump(in, out);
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
		s_out = out;
		s_seq = q.seq;

#define SV(x) do { ret = (x); if (ret < 0) e = errno; } while (0)
#define NEED_OB(n) do { if (!grow(&ob, &ocap, (n))) { ret = -1; e = ENOMEM; goto reply; } } while (0)
		if (!path_ok(q.p1) || !path_ok(q.p2)) {
			ret = -1;
			e = EPERM;
			goto reply;
		}
		switch (q.op) {
		case ROP_HELLO: {
			struct timespec ts;
			struct statfs sf;
			struct stat st;
			uint64_t bid[2];
			char h[256] = "";

			ret = 1;
			r.v[0] = getpid();
			r.v[1] = geteuid();
			r.v[2] = sysconf(_SC_PAGESIZE);
			r.v[4] = RPC_VERSION;
			if (!statfs(".", &sf))
				r.v[3] = sf.f_type;
			if (!stat(".", &st))
				r.v[5] = st.st_dev;
			boot_id(bid);
			r.v[6] = bid[0];
			r.v[7] = bid[1];
			clock_gettime(CLOCK_REALTIME, &ts);
			r.v[8] = ts.tv_sec * 1000000000LL + ts.tv_nsec;
			gethostname(h, sizeof(h) - 1);
			NEED_OB(sizeof(h));
			olen = strlen(h);
			memcpy(ob, h, olen);
			break;
		}
		case ROP_RESET:
			for (int i = 0; i < MAXSUB; i++)
				if (s_sub[i].pid > 0)
					s_sub_gone(i, out, false);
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
			for (int i = 0; i < 16; i++)
				if (s_dirs[i]) {
					closedir(s_dirs[i]);
					s_dirs[i] = NULL;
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
				.l_type = q.a[2], .l_whence = q.a[5],
				.l_start = q.a[3], .l_len = q.a[4],
			};
			int c = lkcmd(q.a[1]);

			if (c < 0) {
				ret = -1;
				e = EINVAL;
				break;
			}
			if (c == F_SETLKW || c == F_OFD_SETLKW)
				asleep_start(&aw, s_note_asleep, NULL);
			intr_arm(q.a[6], q.a[7]);
			SV(fcntl(q.a[0], c, &fl));
			intr_disarm();
			asleep_stop(&aw);
			r.v[0] = fl.l_type;
			r.v[1] = fl.l_start;
			r.v[2] = fl.l_len;
			r.v[3] = fl.l_pid;
			r.v[4] = fl.l_whence;
			break;
		}
		case ROP_FLOCK:
			if ((q.a[1] & (LOCK_SH | LOCK_EX)) && !(q.a[1] & LOCK_NB))
				asleep_start(&aw, s_note_asleep, NULL);
			intr_arm(q.a[2], 0);
			SV(flock(q.a[0], q.a[1]));
			intr_disarm();
			asleep_stop(&aw);
			break;
		case ROP_LSEEK:
			SV(lseek(q.a[0], q.a[1], q.a[2]));
			break;
		case ROP_ACCESS:
			SV(faccessat(AT_FDCWD, q.p1, q.a[0], 0));
			break;
		case ROP_SETID:
			if (!s_is_sub) {	/* the server itself keeps its ids */
				ret = -1;
				e = EPERM;
				break;
			}
			SV(setgroups(0, NULL));
			if (!ret)
				SV(setresgid(q.a[1], q.a[1], q.a[1]));
			if (!ret)
				SV(setresuid(q.a[0], q.a[0], q.a[0]));
			break;
		case ROP_DIR: {
			int64_t i = q.a[1];
			struct dirent *de;
			struct stat st;

			if (q.a[0] == DOP_OPEN) {
				for (i = 0; i < 16 && s_dirs[i]; i++)
					;
				if (i == 16) {
					ret = -1;
					e = EMFILE;
				} else if (!(s_dirs[i] = opendir(q.p1))) {
					ret = -1;
					e = errno;
				} else {
					ret = i;
				}
				break;
			}
			if (i < 0 || i >= 16 || !s_dirs[i]) {
				ret = -1;
				e = EBADF;
				break;
			}
			switch (q.a[0]) {
			case DOP_READ:
				while (ret < q.a[2]) {
					size_t nl;
					uint64_t ino;

					errno = 0;
					if (!(de = readdir(s_dirs[i]))) {
						if (errno) {
							ret = -1;
							e = errno;
							olen = 0;
						}
						break;
					}
					nl = strlen(de->d_name) + 1;
					ino = de->d_ino;
					NEED_OB(olen + 9 + nl);
					memcpy(ob + olen, &ino, 8);
					ob[olen + 8] = de->d_type;
					memcpy(ob + olen + 9, de->d_name, nl);
					olen += 9 + nl;
					ret++;
				}
				break;
			case DOP_REWIND:
				rewinddir(s_dirs[i]);
				break;
			case DOP_CLOSE:
				SV(closedir(s_dirs[i]));
				s_dirs[i] = NULL;
				break;
			case DOP_CREAT:
				SV(openat(dirfd(s_dirs[i]), q.p2, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644));
				if (ret >= 0 && ret < 4096)
					s_open[ret] = true;
				break;
			case DOP_FSTAT:
				SV(fstat(dirfd(s_dirs[i]), &st));
				if (!ret)
					st_to_v(&st, r.v);
				break;
			default:
				ret = -1;
				e = EINVAL;
			}
			break;
		}
		case ROP_DUP:
			SV(dup(q.a[0]));
			if (ret >= 0 && ret < 4096)
				s_open[ret] = true;
			break;
		case ROP_FORK:
			SV(s_fork(in, out, q.a[0]));
			break;
		case ROP_SUB: {
			int64_t i = q.a[0] - 1;

			if (i < 0 || i >= MAXSUB || s_sub[i].pid <= 0 || q.len < sizeof(struct rreq)) {
				ret = -1;
				e = ESRCH;
				break;
			}
			if (s_sub[i].npend == (int)ARRAY_SIZE(s_sub[i].pend) ||
			    xwrite_full(s_sub[i].to, ib, q.len)) {
				ret = -1;
				e = EPIPE;
				break;
			}
			s_sub[i].pend[s_sub[i].npend++] = q.seq;
			continue;	/* the sub answers, s_pump() relays */
		}
		case ROP_KILL: {
			int64_t i = q.a[0] - 1;

			if (i < 0 || i >= MAXSUB || s_sub[i].pid <= 0) {
				ret = -1;
				e = ESRCH;
				break;
			}
			SV(kill(s_sub[i].pid, q.a[1]));
			if (!ret && q.a[1] == SIGKILL)
				s_sub_gone(i, out, true);
			break;
		}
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
		case ROP_COUNTER_LOOP: {
			long busy;

			ret = counter_run(q.p1, q.a[0], q.a[1], NULL, NULL, &busy);
			r.v[0] = busy;
			break;
		}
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
		case ROP_RACE_LOOP:
			s_note(NOTE_RUNNING);
			ret = race_loop(q.a[0], q.a[1], q.p1, q.p2, q.a[2], q.a[3], q.a[4], q.a[5]);
			break;
		case ROP_EXTEND_LOOP: {
			long behind;

			ret = extend_run(q.a[0], q.a[1], q.a[2], q.a[3], q.a[4], NULL, NULL, &behind);
			r.v[0] = behind;
			break;
		}
		case ROP_RECORD_LOOP: {
			long bad, seen;

			ret = record_run(q.p1, q.a[0], q.a[5], q.a[1], q.a[2], q.a[3], q.a[4], NULL, NULL, &bad, &seen);
			r.v[0] = bad;
			r.v[1] = seen;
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
static int g_sub;		/* r_on(): requests go to this sub-process of the peer, 0 the peer */

/* replies that arrived while waiting for another one (sub-processes answer out of order) */
static struct stashed {
	bool used;
	struct rrsp r;
	unsigned char *d;
} g_stash[32];

/* notes that arrived for requests of this process, see r_note_wait() */
static struct {
	uint32_t seq;
	int what;
} g_notes[16];
static unsigned g_nnote;

static void note_add(uint32_t seq, int what)
{
	g_notes[g_nnote++ % ARRAY_SIZE(g_notes)] = (typeof(g_notes[0])){ seq, what };
}

static bool note_take(uint32_t seq, int what)
{
	for (unsigned i = 0; i < ARRAY_SIZE(g_notes); i++)
		if (g_notes[i].what && g_notes[i].seq == seq && (g_notes[i].what == what || what < 0)) {
			g_notes[i].what = 0;
			return true;
		}
	return false;
}

static uint32_t next_seq(void)
{
	return ((uint32_t)getpid() << 16) | (++g_ctr & 0xffff);
}

static char g_spec[PATH_MAX], g_rbin[PATH_MAX];
static pid_t g_peer_pid = -1;	/* the local server or the ssh client, -1 over TCP */

int peer_connect(const char *spec, const char *rbin)
{
	if (spec != g_spec) {
		snprintf(g_spec, sizeof(g_spec), "%s", spec);
		snprintf(g_rbin, sizeof(g_rbin), "%s", rbin ? rbin : "");
	}
	g_peer_pid = -1;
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
		if ((g_peer_pid = fork()) == 0) {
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
		if ((g_peer_pid = fork()) == 0) {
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
	struct rreq o;

	if (!g_have_peer || g_peer_dead) {
		errno = ENOTCONN;
		return -1;
	}
	q->magic = RPC_MAGIC;
	q->seq = next_seq();
	q->len = inlen;
	if (g_sub) {	/* wrapped: the peer forwards q to the sub, which answers with q's seq */
		memset(&o, 0, sizeof(o));
		o.magic = RPC_MAGIC;
		o.op = ROP_SUB;
		o.seq = q->seq;
		o.len = sizeof(*q) + inlen;
		o.a[0] = g_sub;
		if (xwrite_full(g_pout, &o, sizeof(o)))
			goto dead;
	}
	if (xwrite_full(g_pout, q, sizeof(*q)) || (inlen && xwrite_full(g_pout, in, inlen)))
		goto dead;
	return q->seq;
dead:
	g_peer_dead = true;
	errno = EPIPE;
	return -1;
}

static bool mine(uint32_t seq)
{
	return seq >> 16 == ((uint32_t)getpid() & 0xffff);
}

static struct stashed *stash_find(uint32_t seq)
{
	for (unsigned i = 0; i < ARRAY_SIZE(g_stash); i++)
		if (g_stash[i].used && g_stash[i].r.seq == seq)
			return &g_stash[i];
	return NULL;
}

/*
 * Read one reply.  The one for want is copied to out and r (returns 1); a
 * reply to another request of this process is stashed for its own wait, a
 * stale one from a killed test dropped (returns 0); -1: connection lost.
 */
static int rrecv(long want, void *out, size_t outmax, struct rrsp *r)
{
	struct rrsp h;
	size_t take;

	if (xread_full(g_pin, &h, sizeof(h)) || (h.magic != RPC_MAGIC && h.magic != RPC_NOTE) ||
	    h.len > RPC_MAXDATA) {
		fprintf(stderr, "fuse_posix: peer connection lost\n");
		goto lost;
	}
	if (h.magic == RPC_NOTE) {
		if (h.len && (!grow(&g_junk, &g_junkcap, h.len) || xread_full(g_pin, g_junk, h.len)))
			goto lost;
		if (mine(h.seq))
			note_add(h.seq, h.v[0]);
		return 0;
	}
	if (h.seq == (uint32_t)want) {
		take = h.len < outmax ? h.len : outmax;
		if (take && xread_full(g_pin, out, take))
			goto lost;
		if (h.len > take && (!grow(&g_junk, &g_junkcap, h.len - take) ||
				     xread_full(g_pin, g_junk, h.len - take)))
			goto lost;
		*r = h;
		return 1;
	}
	if (mine(h.seq)) {
		unsigned i;

		for (i = 0; i < ARRAY_SIZE(g_stash) && g_stash[i].used; i++)
			;
		if (i < ARRAY_SIZE(g_stash)) {
			g_stash[i].d = h.len ? malloc(h.len) : NULL;
			if (h.len && (!g_stash[i].d || xread_full(g_pin, g_stash[i].d, h.len)))
				goto lost;
			g_stash[i].r = h;
			g_stash[i].used = true;
			return 0;
		}
	}
	if (h.len && (!grow(&g_junk, &g_junkcap, h.len) || xread_full(g_pin, g_junk, h.len)))
		goto lost;
	return 0;
lost:
	g_peer_dead = true;
	errno = EPIPE;
	return -1;
}

static int64_t rwait(long seq, void *out, size_t outmax, struct rrsp *r)
{
	struct stashed *s;

	if (seq < 0)
		return -1;
	for (;;) {
		struct pollfd pfd = { .fd = g_pin, .events = POLLIN };
		int k;

		s = stash_find(seq);
		if (s) {
			*r = s->r;
			if (r->len && out)
				memcpy(out, s->d, r->len < outmax ? r->len : outmax);
			free(s->d);
			memset(s, 0, sizeof(*s));
			break;
		}
		if (poll(&pfd, 1, g_timeout * 1000) <= 0) {
			fprintf(stderr, "fuse_posix: peer timed out\n");
			g_peer_dead = true;
			errno = ETIMEDOUT;
			return -1;
		}
		k = rrecv(seq, out, outmax, r);
		if (k < 0)
			return -1;
		if (k)
			break;
	}
	while (note_take(seq, -1))	/* the request is over: its notes too */
		;
	if (r->ret < 0)
		errno = r->err;
	return r->ret;
}

/* the reply to seq is there: r_wait() returns without blocking */
bool r_done(long seq)
{
	struct rrsp r;

	if (seq < 0 || g_peer_dead)
		return true;
	while (!stash_find(seq)) {
		struct pollfd pfd = { .fd = g_pin, .events = POLLIN };

		if (poll(&pfd, 1, 0) <= 0)
			return false;
		/* stash it, also when it is seq itself */
		if (rrecv(-2, NULL, 0, &r) < 0)
			return true;
	}
	return true;
}

static int64_t rcall(struct rreq *q, const void *in, size_t inlen, void *out,
		     size_t outmax, struct rrsp *r)
{
	return rwait(rsend(q, in, inlen), out, outmax, r);
}

bool r_running(void *seq)
{
	return !r_done(*(long *)seq);
}

/*
 * Wait up to ms for node B's note what about request seq: 1 it came,
 * 0 it did not (the request is still running), -1 the reply came without
 * it (r_wait() then returns it at once) or the peer is gone.
 */
int r_note_wait(long seq, int what, int ms)
{
	double end = now_s() + ms / 1000.0;
	struct rrsp r;

	if (seq < 0)
		return -1;
	for (;;) {
		struct pollfd pfd = { .fd = g_pin, .events = POLLIN };
		double left = end - now_s();

		if (note_take(seq, what))
			return 1;
		if (stash_find(seq) || g_peer_dead)
			return -1;
		if (left <= 0 || poll(&pfd, 1, (int)(left * 1000) + 1) <= 0)
			return 0;
		if (rrecv(-2, NULL, 0, &r) < 0)
			return -1;
	}
}

static void rpath(char *dst, const char *p)
{
	snprintf(dst, 256, "%s/%s", g_rdir, p);
}

#define RQ(op_) struct rreq q; struct rrsp r; memset(&q, 0, sizeof(q)); q.op = (op_)

struct peer_id g_peer_id;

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
	g_peer_id.dev = r.v[5];
	g_peer_id.fstype = r.v[3];
	g_peer_id.euid = r.v[1];
	g_peer_id.boot[0] = r.v[6];
	g_peer_id.boot[1] = r.v[7];
	snprintf(info, len, "host %s, pid %lld, euid %lld, page size %lld, fs magic 0x%llx",
		 host, (long long)r.v[0], (long long)r.v[1], (long long)r.v[2],
		 (long long)r.v[3]);
	return 0;
}

double g_clock_off, g_clock_err;

static double realtime(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* node B's clock against this one's: the tightest of 5 round trips */
int peer_clock(void)
{
	g_clock_err = 1e9;
	for (int i = 0; i < 5; i++) {
		char h[256];
		double t0, t1, tb;
		RQ(ROP_HELLO);

		t0 = realtime();
		if (rcall(&q, NULL, 0, h, sizeof(h), &r) < 0)
			return -1;
		t1 = realtime();
		tb = r.v[8] / 1e9;
		if ((t1 - t0) / 2 < g_clock_err) {
			g_clock_err = (t1 - t0) / 2;
			g_clock_off = tb - (t0 + t1) / 2;
		}
	}
	return 0;
}

/* the clocks may be further apart than the timestamp delay between two steps of a test */
bool clocks_differ(void)
{
	return g_have_peer && (g_clock_off < 0 ? -g_clock_off : g_clock_off) + g_clock_err >= g_tsdelay_ms / 1000.0;
}

int peer_reset(void)
{
	RQ(ROP_RESET);
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

/*
 * Node B hangs (a call that never returns) or the connection broke: drop
 * it and start a new node B the same way.  The old server is killed where
 * it runs here (a second mount, or the ssh client); over TCP it ends once
 * its call returns and it finds the connection closed.
 */
int peer_reconnect(void)
{
	char info[512];
	int save = g_timeout, rc;

	close(g_pin);
	if (g_pout != g_pin)
		close(g_pout);
	g_pin = g_pout = -1;
	if (g_peer_pid > 0) {
		kill(g_peer_pid, SIGKILL);
		waitpid(g_peer_pid, NULL, WNOHANG);
	}
	for (unsigned i = 0; i < ARRAY_SIZE(g_stash); i++)
		free(g_stash[i].d);
	memset(g_stash, 0, sizeof(g_stash));
	memset(g_notes, 0, sizeof(g_notes));
	g_sub = 0;
	g_peer_dead = false;
	if (peer_connect(g_spec, g_rbin[0] ? g_rbin : NULL))
		goto dead;
	g_timeout = 30;		/* a new node B answers at once, unless its mount hangs */
	rc = peer_hello(info, sizeof(info));
	g_timeout = save;
	if (!rc)
		return 0;
dead:
	g_peer_dead = true;
	return -1;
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

/* intr_ms, restart_ms > 0: the peer interrupts the call, see intr_arm() */
long r_lockx_send(int fd, int cmd, short type, int whence, off_t start, off_t len, int intr_ms,
		  int restart_ms)
{
	RQ(ROP_LOCK);
	(void)r;
	q.a[0] = fd;
	q.a[1] = cmd;
	q.a[2] = type;
	q.a[3] = start;
	q.a[4] = len;
	q.a[5] = whence;
	q.a[6] = intr_ms;
	q.a[7] = restart_ms;
	return rsend(&q, NULL, 0);
}

/* a blocking command ends after SAFE_MS at the latest (EINTR) */
long r_lock_send(int fd, int cmd, short type, off_t start, off_t len)
{
	bool wait = cmd == RL_SETLKW || cmd == RL_OFD_SETLKW;

	return r_lockx_send(fd, cmd, type, SEEK_SET, start, len, wait ? SAFE_MS : 0, 0);
}

long r_lock_wait(long seq, struct flock *out)
{
	int64_t v[16];
	long ret = r_wait(seq, v);

	if (out && ret == 0) {
		memset(out, 0, sizeof(*out));
		out->l_type = v[0];
		out->l_start = v[1];
		out->l_len = v[2];
		out->l_pid = v[3];
		out->l_whence = v[4];
	}
	return ret;
}

int r_lockx(int fd, int cmd, short type, int whence, off_t start, off_t len, int intr_ms,
	    struct flock *out)
{
	return r_lock_wait(r_lockx_send(fd, cmd, type, whence, start, len, intr_ms, 0), out);
}

int r_lock(int fd, int cmd, short type, off_t start, off_t len, struct flock *out)
{
	return r_lock_wait(r_lock_send(fd, cmd, type, start, len), out);
}

long r_flock_send(int fd, int op, int intr_ms)
{
	RQ(ROP_FLOCK);
	(void)r;
	q.a[0] = fd;
	q.a[1] = op;
	q.a[2] = intr_ms;
	return rsend(&q, NULL, 0);
}

/* a blocking LOCK_SH or LOCK_EX ends after SAFE_MS at the latest (EINTR) */
int r_flock(int fd, int op)
{
	bool wait = (op & (LOCK_SH | LOCK_EX)) && !(op & LOCK_NB);

	return r_wait(r_flock_send(fd, op, wait ? SAFE_MS : 0), NULL);
}

int r_dup(int fd)
{
	RQ(ROP_DUP);
	q.a[0] = fd;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_getpid(void)
{
	char h[256];
	RQ(ROP_HELLO);

	if (rcall(&q, NULL, 0, h, sizeof(h), &r) < 0)
		return -1;
	return r.v[0];
}

/* select where the r_* calls go: a sub-process from r_fork(), or 0 the peer itself */
int r_on(int sub)
{
	int old = g_sub;

	g_sub = sub;
	return old;
}

/*
 * A new process on the peer's node, a child of the peer: inherit keeps the
 * peer's descriptors (as fork() does), otherwise they are closed at once.
 * Returns its id for r_on() and r_kill().
 */
int r_fork(bool inherit)
{
	int old = r_on(0), ret;
	RQ(ROP_FORK);

	q.a[0] = inherit;
	ret = rcall(&q, NULL, 0, NULL, 0, &r);
	r_on(old);
	return ret;
}

/* SIGKILL also waits for it; its unanswered requests then fail with ECHILD */
int r_kill(int sub, int sig)
{
	int old = r_on(0), ret;
	RQ(ROP_KILL);

	q.a[0] = sub;
	q.a[1] = sig;
	ret = rcall(&q, NULL, 0, NULL, 0, &r);
	r_on(old);
	return ret;
}

/*
 * Process B of the single-node lock tests: a second process on this node,
 * served like the peer.  The r_* calls of this test process go to it from
 * now on, relative to the current directory.
 */
int lpeer_start(void)
{
	int sv[2];
	pid_t pid;

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv))
		return -1;
	fflush(NULL);
	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		close(sv[0]);
		serve(sv[1], sv[1], ".");
	}
	close(sv[1]);
	g_pin = g_pout = sv[0];
	g_have_peer = true;
	g_peer_dead = false;
	g_sub = 0;
	snprintf(g_rdir, sizeof(g_rdir), ".");
	return pid;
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

off_t r_lseek(int fd, off_t off, int whence)
{
	RQ(ROP_LSEEK);
	q.a[0] = fd; q.a[1] = off; q.a[2] = whence;	/* SEEK_* are the same on every Linux */
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_access(const char *p, int mode)
{
	RQ(ROP_ACCESS);
	rpath(q.p1, p);
	q.a[0] = mode;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

int r_setid(uid_t u, gid_t g)
{
	RQ(ROP_SETID);
	q.a[0] = u; q.a[1] = g;
	return rcall(&q, NULL, 0, NULL, 0, &r);
}

static int64_t r_dirop(int op, int id, const char *p, const char *name, int64_t a2, void *out, size_t outmax,
		       struct rrsp *rr)
{
	RQ(ROP_DIR);
	q.a[0] = op; q.a[1] = id; q.a[2] = a2;
	if (p)
		rpath(q.p1, p);
	if (name)
		snprintf(q.p2, sizeof(q.p2), "%s", name);
	return rcall(&q, NULL, 0, out, outmax, rr ? rr : &r);
}

int r_opendir(const char *p) { return r_dirop(DOP_OPEN, 0, p, NULL, 0, NULL, 0, NULL); }
int r_rewinddir(int id) { return r_dirop(DOP_REWIND, id, NULL, NULL, 0, NULL, 0, NULL); }
int r_closedir(int id) { return r_dirop(DOP_CLOSE, id, NULL, NULL, 0, NULL, 0, NULL); }
int r_dir_creat(int id, const char *name) { return r_dirop(DOP_CREAT, id, NULL, name, 0, NULL, 0, NULL); }

int r_dir_fstat(int id, struct stat *st)
{
	struct rrsp r;
	int64_t ret = r_dirop(DOP_FSTAT, id, NULL, NULL, 0, NULL, 0, &r);

	if (!ret)
		v_to_st(r.v, st);
	return ret;
}

int r_readdir_next(int id, int max, struct rdent **out)
{
	unsigned char *b = malloc(RPC_MAXDATA);
	struct rrsp r;
	int64_t n = b ? r_dirop(DOP_READ, id, NULL, NULL, max, b, RPC_MAXDATA, &r) : -1;
	size_t off = 0;

	*out = NULL;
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

long r_extend_loop_send(int fd, int reclen, int parity, long count, int tag)
{
	RQ(ROP_EXTEND_LOOP);
	(void)r;
	q.a[0] = fd; q.a[1] = reclen; q.a[2] = parity; q.a[3] = count; q.a[4] = tag;
	return rsend(&q, NULL, 0);
}

long r_record_loop_send(const char *p, off_t off, off_t other, int reclen, long count, int kind, int tag)
{
	RQ(ROP_RECORD_LOOP);
	(void)r;
	rpath(q.p1, p);
	q.a[0] = off; q.a[1] = reclen; q.a[2] = count; q.a[3] = kind; q.a[4] = tag; q.a[5] = other;
	return rsend(&q, NULL, 0);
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

long r_race_loop_send(int kind, int fd, const char *p, const char *stop, off_t off, size_t len, int byte,
		      long ms)
{
	RQ(ROP_RACE_LOOP);
	(void)r;
	if (p)
		rpath(q.p1, p);
	if (stop)
		rpath(q.p2, stop);
	q.a[0] = kind; q.a[1] = fd; q.a[2] = off; q.a[3] = len; q.a[4] = byte; q.a[5] = ms;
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
