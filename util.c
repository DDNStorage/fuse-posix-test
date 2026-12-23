// SPDX-License-Identifier: GPL-2.0
#include "fp.h"
#include <ctype.h>
#include <sys/syscall.h>

const char *en(int e)
{
	const char *s = strerrorname_np(e);

	return s ? s : "E?";
}

void setmsg(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(g_msg, sizeof(g_msg), fmt, ap);
	va_end(ap);
}

void addmsg(const char *fmt, ...)
{
	size_t l = strlen(g_msg);
	va_list ap;

	if (l && l < sizeof(g_msg) - 3) {
		strcpy(g_msg + l, "; ");
		l += 2;
	}
	if (l >= sizeof(g_msg) - 1)
		return;
	va_start(ap, fmt);
	vsnprintf(g_msg + l, sizeof(g_msg) - l, fmt, ap);
	va_end(ap);
}

int errin(int e, const int *l, int n)
{
	for (int i = 0; i < n; i++)
		if (l[i] == e)
			return 1;
	return 0;
}

const char *errlist(const int *l, int n)
{
	static char b[256];

	b[0] = 0;
	for (int i = 0; i < n; i++) {
		if (i)
			strcat(b, " or ");
		strcat(b, en(l[i]));
	}
	return b;
}

int mkfile(const char *p, const void *buf, size_t len)
{
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (fd < 0)
		return -1;
	if (len && write(fd, buf, len) != (ssize_t)len) {
		int e = errno ? errno : EIO;

		close(fd);
		errno = e;
		return -1;
	}
	return close(fd);
}

int mkfile_c(const char *p, int c, size_t len)
{
	char *b = malloc(len ? len : 1);
	int r, e;

	memset(b, c, len);
	r = mkfile(p, b, len);
	e = errno;
	free(b);
	errno = e;
	return r;
}

ssize_t pread_full(int fd, void *buf, size_t len, off_t off)
{
	size_t done = 0;

	while (done < len) {
		ssize_t k = pread(fd, (char *)buf + done, len - done, off + done);

		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0)
			return -1;
		if (k == 0)
			break;
		done += k;
	}
	return done;
}

ssize_t readfile(const char *p, void *buf, size_t max)
{
	int fd = open(p, O_RDONLY);
	ssize_t k;
	int e;

	if (fd < 0)
		return -1;
	k = pread_full(fd, buf, max, 0);
	e = errno;
	close(fd);
	errno = e;
	return k;
}

long first_not(const void *b, int c, size_t len)
{
	const unsigned char *p = b;

	for (size_t i = 0; i < len; i++)
		if (p[i] != (unsigned char)c)
			return (long)i;
	return -1;
}

long memdiff(const void *a, const void *b, size_t len)
{
	const unsigned char *x = a, *y = b;

	for (size_t i = 0; i < len; i++)
		if (x[i] != y[i])
			return (long)i;
	return -1;
}

static uint64_t s_rng = 88172645463325252ull;

uint64_t rnd(void)
{
	s_rng ^= s_rng << 13;
	s_rng ^= s_rng >> 7;
	s_rng ^= s_rng << 17;
	return s_rng;
}

void rnd_seed(uint64_t s)
{
	s_rng = s ? s : 88172645463325252ull;
	for (int i = 0; i < 8; i++)
		rnd();
}

void fill_rnd(void *b, size_t n)
{
	unsigned char *p = b;
	size_t i = 0;

	for (; i + 8 <= n; i += 8) {
		uint64_t x = rnd();

		memcpy(p + i, &x, 8);
	}
	for (; i < n; i++)
		p[i] = (unsigned char)rnd();
}

void pattern(void *b, size_t n, uint64_t seed)
{
	uint64_t save = s_rng;

	rnd_seed(seed * 0x9E3779B97F4A7C15ull + 1);
	fill_rnd(b, n);
	s_rng = save;
}

void tsleep(void)
{
	if (g_tsdelay_ms > 0)
		usleep(g_tsdelay_ms * 1000);
}

int tscmp(struct timespec a, struct timespec b)
{
	if (a.tv_sec != b.tv_sec)
		return a.tv_sec < b.tv_sec ? -1 : 1;
	if (a.tv_nsec != b.tv_nsec)
		return a.tv_nsec < b.tv_nsec ? -1 : 1;
	return 0;
}

double now_s(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

int drop_to(uid_t u, gid_t g)
{
	if (setgroups(0, NULL) || setresgid(g, g, g) || setresuid(u, u, u))
		return -1;
	return 0;
}

int count_entries(const char *dir, char *first, size_t fl)
{
	DIR *d = opendir(dir);
	struct dirent *de;
	int n = 0;

	if (!d)
		return -1;
	if (first && fl)
		first[0] = 0;
	while ((de = readdir(d))) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (!n && first)
			snprintf(first, fl, "%s", de->d_name);
		n++;
	}
	closedir(d);
	return n;
}

static sigjmp_buf s_jb;
static volatile sig_atomic_t s_sig;

static void sig_jump(int s)
{
	s_sig = s;
	siglongjmp(s_jb, 1);
}

/* touch *p; 0 if fine, else the signal it raised */
int probe_access(volatile char *p, int write)
{
	struct sigaction sa = { .sa_handler = sig_jump }, obus, osegv;

	sigemptyset(&sa.sa_mask);
	sigaction(SIGBUS, &sa, &obus);
	sigaction(SIGSEGV, &sa, &osegv);
	s_sig = 0;
	if (sigsetjmp(s_jb, 1) == 0) {
		if (write)
			*p = 1;
		else
			(void)*p;
	}
	sigaction(SIGBUS, &obus, NULL);
	sigaction(SIGSEGV, &osegv, NULL);
	return s_sig;
}

/* memcpy that survives SIGBUS/SIGSEGV; 0 if fine, else the signal */
int safe_copy(void *dst, const void *src, size_t len)
{
	struct sigaction sa = { .sa_handler = sig_jump }, obus, osegv;

	sigemptyset(&sa.sa_mask);
	sigaction(SIGBUS, &sa, &obus);
	sigaction(SIGSEGV, &sa, &osegv);
	s_sig = 0;
	if (sigsetjmp(s_jb, 1) == 0)
		memcpy(dst, src, len);
	sigaction(SIGBUS, &obus, NULL);
	sigaction(SIGSEGV, &osegv, NULL);
	return s_sig;
}

int lk(int fd, int cmd, short type, off_t start, off_t len)
{
	struct flock fl = {
		.l_type = type, .l_whence = SEEK_SET,
		.l_start = start, .l_len = len,
	};

	return fcntl(fd, cmd, &fl);
}

/* an OFD-owned lock (l_pid must be 0) */
int ofd(int fd, int cmd, short type, off_t start, off_t len)
{
	struct flock fl = {
		.l_type = type, .l_whence = SEEK_SET,
		.l_start = start, .l_len = len,
	};

	return fcntl(fd, cmd, &fl);
}

int lk_get(int fd, short type, off_t start, off_t len, struct flock *out)
{
	memset(out, 0, sizeof(*out));
	out->l_type = type;
	out->l_whence = SEEK_SET;
	out->l_start = start;
	out->l_len = len;
	return fcntl(fd, F_GETLK, out);
}

/* run fn in a child process (another POSIX process: its own locks) */
int in_child(int (*fn)(void *), void *arg)
{
	char buf[sizeof(g_msg)];
	int pfd[2], st;
	ssize_t n;
	pid_t pid;

	if (pipe(pfd))
		FAIL("pipe: %s", en(errno));
	fflush(NULL);
	pid = fork();
	if (pid < 0)
		FAIL("fork: %s", en(errno));
	if (pid == 0) {
		int r;

		close(pfd[0]);
		g_msg[0] = 0;
		g_soft = 0;
		r = fn(arg);
		if (r == R_PASS && g_soft)
			r = R_WARN;
		if (write(pfd[1], g_msg, strlen(g_msg)) < 0)
			r = R_FAIL;
		_exit(r);
	}
	close(pfd[1]);
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	n = read(pfd[0], buf, sizeof(buf) - 1);
	close(pfd[0]);
	buf[n > 0 ? n : 0] = 0;
	if (!WIFEXITED(st))
		FAIL("child killed by signal %d", WTERMSIG(st));
	if (WEXITSTATUS(st) == R_WARN)
		SOFT("%s", buf);
	else if (buf[0])
		setmsg("%s", buf);
	return WEXITSTATUS(st) == R_WARN ? R_PASS : WEXITSTATUS(st);
}

/* ------------------------------------------------------------ loops */

long append_loop(int fd, long n, int reclen, int id)
{
	return append_run(fd, n, reclen, id, NULL, NULL);
}

long append_run(int fd, long n, int reclen, int id, more_fn more, void *arg)
{
	char rec[512];
	long i;

	if (reclen > (int)sizeof(rec) || reclen < 16)
		return -EINVAL;
	for (i = 0; i < n || (more && more(arg)); i++) {
		int k;

		memset(rec, 'a' + id, reclen);
		k = snprintf(rec, reclen, "W%d:%06ld:", id, i);
		rec[k] = 'a' + id;
		rec[reclen - 1] = '\n';
		ssize_t w = write(fd, rec, reclen);
		if (w != reclen)
			return w < 0 ? -errno : -EIO;
	}
	return i;
}

long block_loop(int fd, long nblocks, long bs, int parity, long iters, int tag)
{
	return block_run(fd, nblocks, bs, parity, iters, tag, NULL, NULL);
}

long block_run(int fd, long nblocks, long bs, int parity, long iters, int tag, more_fn more, void *arg)
{
	char *b = malloc(bs);
	long it;

	for (it = 0; it < iters || (more && more(arg)); it++) {
		memset(b, (tag + it) & 0xff, bs);
		for (long k = parity; k < nblocks; k += 2) {
			if (pwrite(fd, b, bs, k * bs) != bs) {
				int e = errno ? errno : EIO;

				free(b);
				return -e;
			}
		}
	}
	free(b);
	return it;
}

long write_loop(int fd, off_t off, size_t len, long count, int byte)
{
	return write_run(fd, off, len, count, byte, NULL, NULL);
}

long write_run(int fd, off_t off, size_t len, long count, int byte, more_fn more, void *arg)
{
	char *b = malloc(len);
	long i;

	memset(b, byte, len);
	for (i = 0; i < count || (more && more(arg)); i++) {
		if (pwrite(fd, b, len, off) != (ssize_t)len) {
			int e = errno ? errno : EIO;

			free(b);
			return -e;
		}
	}
	free(b);
	return i;
}

/* 1: thread tid sleeps inside fcntl() or flock(); 0: not now; -1: /proc cannot tell */
static int lock_asleep(pid_t tid)
{
	char p[64], b[256];
	ssize_t n;
	long nr;
	int fd;

	snprintf(p, sizeof(p), "/proc/self/task/%d/syscall", tid);
	fd = open(p, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = read(fd, b, sizeof(b) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	b[n] = 0;
	if (!isdigit((unsigned char)b[0]))	/* "running", or -1: blocked outside a syscall */
		return 0;
	nr = strtol(b, NULL, 10);
	return nr == SYS_fcntl || nr == SYS_flock;
}

/* thread tid is in state S or D */
static bool sleeping(pid_t tid)
{
	char p[64], b[512], *c;
	ssize_t n;
	int fd;

	snprintf(p, sizeof(p), "/proc/self/task/%d/stat", tid);
	fd = open(p, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	n = read(fd, b, sizeof(b) - 1);
	close(fd);
	if (n <= 0)
		return false;
	b[n] = 0;
	c = strrchr(b, ')');
	return c && (c[2] == 'S' || c[2] == 'D');
}

static int wait_asleep_until(pid_t tid, int ms, volatile int *stop)
{
	double end = now_s() + ms / 1000.0;
	int seen = 0;

	while (!(stop && *stop) && now_s() < end) {
		int k = lock_asleep(tid);

		if (k < 0)
			k = (seen = sleeping(tid) ? seen + 1 : 0) >= 20;
		if (k > 0)
			return 1;
		usleep(1000);
	}
	return 0;
}

int wait_asleep(pid_t tid, int ms)
{
	return wait_asleep_until(tid, ms, NULL);
}

static void *asleep_thread(void *p)
{
	struct asleep_watch *w = p;

	if (wait_asleep_until(w->tid, SAFE_MS, &w->stop))
		w->fn(w->arg);
	return NULL;
}

void asleep_start(struct asleep_watch *w, void (*fn)(void *), void *arg)
{
	sigset_t all, old;

	w->tid = gettid();
	w->stop = 0;
	w->fn = fn;
	w->arg = arg;
	sigfillset(&all);
	pthread_sigmask(SIG_BLOCK, &all, &old);	/* inherited: signals stay with the caller */
	w->started = !pthread_create(&w->th, NULL, asleep_thread, w);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
}

void asleep_stop(struct asleep_watch *w)
{
	if (!w->started)
		return;
	w->stop = 1;
	pthread_join(w->th, NULL);
	w->started = false;
}

/* this kernel's boot id (one per boot, shared by all containers): zeros if unknown */
void boot_id(uint64_t id[2])
{
	char b[64] = "", hex[33];
	int n = 0;
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");

	id[0] = id[1] = 0;
	if (!f)
		return;
	if (!fgets(b, sizeof(b), f))
		b[0] = 0;
	fclose(f);
	for (char *p = b; *p && n < 32; p++)
		if (isxdigit((unsigned char)*p))
			hex[n++] = *p;
	hex[n] = 0;
	if (n != 32)
		return;
	id[1] = strtoull(hex + 16, NULL, 16);
	hex[16] = 0;
	id[0] = strtoull(hex, NULL, 16);
}

long counter_loop(const char *path, long count, int kind)
{
	return counter_run(path, count, kind, NULL, NULL, NULL);
}

/*
 * lock, read counter, increment, write, unlock; kind 0 fcntl, 1 flock, 2 OFD.
 * busy counts the increments that found the lock held (a try without
 * waiting comes first): proof that the other side was in its loop too.  The
 * increment sleeps between read and write, which widens the window for lost
 * updates.  A lock wait ends after SAFE_MS at the latest: -EINTR.
 */
long counter_run(const char *path, long count, int kind, more_fn more, void *arg, long *busy)
{
	int fd = open(path, O_RDWR);
	long i;

	if (fd < 0)
		return -errno;
	if (busy)
		*busy = 0;
	for (i = 0; i < count || (more && more(arg)); i++) {
		char b[24] = { 0 };
		long v;
		int r;

		r = kind == 0 ? lk(fd, F_SETLK, F_WRLCK, 0, 0) :
		    kind == 1 ? flock(fd, LOCK_EX | LOCK_NB) : ofd(fd, F_OFD_SETLK, F_WRLCK, 0, 0);
		if (r && (errno == EAGAIN || errno == EACCES || errno == EWOULDBLOCK)) {
			if (busy)
				(*busy)++;
			intr_arm(SAFE_MS, 0);
			r = kind == 0 ? lk(fd, F_SETLKW, F_WRLCK, 0, 0) :
			    kind == 1 ? flock(fd, LOCK_EX) : ofd(fd, F_OFD_SETLKW, F_WRLCK, 0, 0);
			intr_disarm();
		}
		if (r)
			goto err;
		if (pread(fd, b, 16, 0) < 0)
			goto err;
		v = strtol(b, NULL, 10);
		snprintf(b, sizeof(b), "%-16ld", v + 1);
		usleep(200);
		if (pwrite(fd, b, 16, 0) != 16)
			goto err;
		if (kind == 0 ? lk(fd, F_SETLK, F_UNLCK, 0, 0) :
		    kind == 1 ? flock(fd, LOCK_UN) : ofd(fd, F_OFD_SETLK, F_UNLCK, 0, 0))
			goto err;
	}
	close(fd);
	return i;
err:
	i = errno ? -errno : -EIO;
	close(fd);
	return i;
}

/* record k of a writer: tag, k and the record's offset, repeated */
void ext_record(char *b, int reclen, int tag, long k)
{
	char h[48];
	int l = snprintf(h, sizeof(h), "%c%ld:", tag, k);

	for (int i = 0; i < reclen; i++)
		b[i] = h[i % l];
}

#define EXT_LEAD 2

long extend_run(int fd, int reclen, int parity, long count, int tag, more_fn more, void *arg, long *behind)
{
	char *b = malloc(reclen);
	bool pace = true;
	struct stat st;
	long k;

	*behind = 0;
	if (!b)
		return -ENOMEM;
	for (k = 0; k < count || (more && more(arg)); k++) {
		off_t off = (2 * k + parity) * (off_t)reclen;
		/* at most EXT_LEAD records ahead: the other node's record k - EXT_LEAD must be there */
		off_t lag = (2 * (k - EXT_LEAD) + !parity) * (off_t)reclen;
		double until = now_s() + 2;
		char c = 0;

		while (pace && k >= EXT_LEAD && (pread(fd, &c, 1, lag) != 1 || !c) &&
		       !(k >= count && more && !more(arg)))
			if (now_s() > until)
				pace = false;	/* not seen in 2 s: the checks afterwards tell why */
			else
				usleep(50);
		usleep(rnd() % 200);	/* so that either node may get ahead */
		ext_record(b, reclen, tag, k);
		if (!fstat(fd, &st) && st.st_size > off)
			(*behind)++;	/* the other node wrote past this record already */
		if (pwrite(fd, b, reclen, off) != reclen) {
			k = errno ? -errno : -EIO;
			break;
		}
	}
	free(b);
	return k;
}

/* the record at off holds value v: v in decimal, then the writer's tag */
void rec_fill(char *b, int reclen, int tag, long v)
{
	int l = snprintf(b, reclen, "%ld|", v);

	memset(b + l, tag, reclen - l);
}

long record_run(const char *path, off_t off, off_t other, int reclen, long count, int kind, int tag, more_fn more,
		void *arg, long *bad, long *seen)
{
	int fd = open(path, O_RDWR);
	char *b = malloc(reclen), *w = malloc(reclen), *o = calloc(2, reclen);
	long i;

	*bad = -1;
	*seen = 0;
	if (fd < 0 || !b || !w) {
		i = -errno;
		goto out;
	}
	for (i = 0; i < count || (more && more(arg)); i++) {
		intr_arm(SAFE_MS, 0);
		if (kind ? ofd(fd, F_OFD_SETLKW, F_WRLCK, off, reclen) : lk(fd, F_SETLKW, F_WRLCK, off, reclen)) {
			intr_disarm();
			goto err;
		}
		intr_disarm();
		if (pread_full(fd, b, reclen, off) != reclen)
			goto err;
		rec_fill(w, reclen, tag, i);
		if (*bad < 0 && memcmp(b, w, reclen))
			*bad = i;	/* only this writer writes the record: it must hold its last value */
		rec_fill(w, reclen, tag, i + 1);
		usleep(100);
		if (pwrite(fd, w, reclen, off) != reclen)
			goto err;
		if (kind ? ofd(fd, F_OFD_SETLK, F_UNLCK, off, reclen) : lk(fd, F_SETLK, F_UNLCK, off, reclen))
			goto err;
		/* the neighbour's record changed since the last round: the other node ran meanwhile */
		if (other >= 0 && pread_full(fd, o + reclen, reclen, other) == reclen) {
			if (i && memcmp(o, o + reclen, reclen))
				(*seen)++;
			memcpy(o, o + reclen, reclen);
		}
	}
	goto out;
err:
	i = errno ? -errno : -EIO;
out:
	if (fd >= 0)
		close(fd);
	free(b);
	free(w);
	free(o);
	return i;
}

/* the record at off of path as rec_fill(tag, v) wrote it: 0, else -1 */
int record_check(const char *rec, int reclen, int tag, long v)
{
	char *w = malloc(reclen);
	int r;

	rec_fill(w, reclen, tag, v);
	r = memcmp(rec, w, reclen) ? -1 : 0;
	free(w);
	return r;
}

long open_loop(const char *path, long ms, long expect_len,
	       long *enoent, long *other, long *bad)
{
	double end = now_s() + ms / 1000.0;
	char b[64];
	long n = 0;

	*enoent = *other = *bad = 0;
	while (now_s() < end) {
		int fd = open(path, O_RDONLY);

		n++;
		if (fd < 0) {
			if (errno != ENOENT) {
				*other = errno;		/* first other error stops the loop */
				break;
			}
			(*enoent)++;
			continue;
		}
		if (read(fd, b, sizeof(b)) != expect_len)
			(*bad)++;
		close(fd);
	}
	return n;
}

long rename_loop(const char *prefix, const char *target, long ms)
{
	double end = now_s() + ms / 1000.0;
	char tmp[300], val[16];
	long i = 0;

	while (now_s() < end) {
		snprintf(tmp, sizeof(tmp), "%s%ld", prefix, i);
		snprintf(val, sizeof(val), "V%07ld", i % 10000000);
		if (mkfile(tmp, val, 8) || rename(tmp, target))
			return -errno;
		i++;
	}
	return i;
}

long read_torn_loop(int fd, off_t off, size_t len, long ms, long *torn)
{
	double end = now_s() + ms / 1000.0;
	char *b = malloc(len);
	long n = 0;

	*torn = 0;
	while (now_s() < end) {
		/* one call: a mix across two pread() calls is no violation */
		ssize_t k = pread(fd, b, len, off);

		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0) {
			free(b);
			return -errno;
		}
		n++;
		if (k == (ssize_t)len && first_not(b, b[0], len) >= 0)
			(*torn)++;
	}
	free(b);
	return n;
}

long race_loop(int kind, int fd, const char *path, const char *stop, off_t off, size_t len, int byte, long ms)
{
	double end = now_s() + ms / 1000.0;
	char *b = malloc(len ? len : 1);
	struct statx sx;
	struct stat st;
	long n = 0;
	int e = 0;

	memset(b, byte, len);
	while (now_s() < end) {
		if (stop && stop[0] && (n & 15) == 0 && stat(stop, &st) == 0)
			break;
		if (kind == RL_STATX) {
			if (statx(AT_FDCWD, path, AT_STATX_FORCE_SYNC, STATX_BASIC_STATS, &sx)) {
				e = errno;
				break;
			}
			usleep(500);
		} else {
			if (pwrite(fd, b, len, off) != (ssize_t)len ||
			    (kind == RL_PWRITE2 && pwrite(fd, b, len, off + g_ps) != (ssize_t)len)) {
				e = errno ? errno : EIO;
				break;
			}
		}
		n++;
	}
	free(b);
	return e ? -e : n;
}

/* records written by append_loop() of nw writers must all be intact */
int verify_append(const char *path, int nw, long n, int reclen)
{
	long ns[16];

	for (int w = 0; w < nw && w < 16; w++)
		ns[w] = n;
	return verify_appends(path, nw, ns, reclen, NULL);
}

/* the same, writer w wrote n[w] records; runs: how many runs of one writer's records the file has */
int verify_appends(const char *path, int nw, const long *n, int reclen, long *runs)
{
	long next[16] = { 0 }, total = 0;
	int last = -1;
	size_t want;
	struct stat st;
	char *b;

	for (int w = 0; w < nw; w++)
		total += n[w];
	want = (size_t)total * reclen;
	if (runs)
		*runs = 0;
	TRY(stat(path, &st));
	CHECK((size_t)st.st_size == want,
	      "size %lld after %ld appends of %d bytes by %d writers, want %zu: appends overwrote each other",
	      (long long)st.st_size, total, reclen, nw, want);
	b = malloc(want + 1);
	CHECK(readfile(path, b, want + 1) == (ssize_t)want, "short read of %s", path);
	for (size_t k = 0; k < want / reclen; k++) {
		char *r = b + k * reclen;
		long i;
		int w;

		if (sscanf(r, "W%d:%06ld:", &w, &i) != 2 || w < 0 || w >= nw)
			FAIL("record %zu at offset %zu is garbage: '%.10s'", k, k * reclen, r);
		if (first_not(r + 10, 'a' + w, reclen - 11) >= 0 || r[reclen - 1] != '\n')
			FAIL("record %zu (writer %d seq %ld) at offset %zu is torn", k, w, i, k * reclen);
		if (i != next[w])
			FAIL("writer %d: seq %ld at offset %zu where %ld was due (lost or reordered append)",
			     w, i, k * reclen, next[w]);
		next[w]++;
		if (runs && w != last)
			(*runs)++;
		last = w;
	}
	free(b);
	return R_PASS;
}
