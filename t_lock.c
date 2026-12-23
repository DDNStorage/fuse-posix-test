// SPDX-License-Identifier: GPL-2.0
/*
 * Advisory locks: process-owned record locks (fcntl F_GETLK, F_SETLK,
 * F_SETLKW), the OFD-owned locks of Issue 8 (F_OFD_*) and flock(), on one
 * node (lock.*) and across two nodes (remote.lock_*, remote.flock*).
 */
#include "fp.h"
#include <poll.h>
#include <pthread.h>

/*
 * A waiter must be asleep in its lock call before the holder releases the
 * lock: the waiting side reports it (asleep_start(), NOTE_ASLEEP), and it
 * must still wait WAIT_US later.  Without that report within ASLEEP_MS the
 * check rests on a timeout only (WARN).  After an unrelated release it must
 * still wait STILL_US later.
 */
#define WAIT_US   300000
#define STILL_US  1000000

/* no report that a waiter fell asleep: once per test */
static void unproven(const char *who)
{
	static bool once;

	if (once)
		return;
	once = true;
	SOFT("%s's lock call was not seen asleep within %d s, so the checks that it waits rest on a timeout only",
	     who, ASLEEP_MS / 1000);
}

/* process B's blocking request seq fell asleep and still waits WAIT_US later: 0, else -1 (message set) */
static int b_blocked(long seq, const char *who, int line)
{
	int k = r_note_wait(seq, NOTE_ASLEEP, ASLEEP_MS);
	long r;

	if (k == 0)
		unproven(who);
	if (k >= 0)
		usleep(WAIT_US);
	if (!r_done(seq))
		return 0;
	r = r_lock_wait(seq, NULL);
	setmsg("line %d: %s's blocking request returned (%s) while the conflicting lock was held", line, who,
	       r ? en(errno) : "granted");
	return -1;
}

/* ------------------------------------------------------------ single node, in-process probes */

struct lkq {
	off_t start, len;
	short type;
	bool locked;
};

static int child_probe(void *arg)
{
	struct lkq *q = arg;
	int fd = TRY(open("f", O_RDWR));
	int r = lk(fd, F_SETLK, q->type, q->start, q->len);

	if (q->locked)
		CHECK(r < 0 && (errno == EACCES || errno == EAGAIN),
		      "another process got a %s lock on [%lld,+%lld) that should conflict (%s)",
		      q->type == F_RDLCK ? "read" : "write", (long long)q->start, (long long)q->len,
		      r < 0 ? en(errno) : "succeeded");
	else
		CHECK(r == 0, "another process cannot take a %s lock on [%lld,+%lld): %s",
		      q->type == F_RDLCK ? "read" : "write", (long long)q->start, (long long)q->len,
		      en(errno));
	return R_PASS;
}

static int probe(off_t start, off_t len, short type, bool locked)
{
	struct lkq q = { start, len, type, locked };

	return in_child(child_probe, &q);
}

#define PROBE(...) do { int _r = probe(__VA_ARGS__); if (_r != R_PASS) return _r; } while (0)

struct getq {
	off_t start, len;
	struct flock want;
};

static int child_getlk(void *arg)
{
	struct getq *g = arg;
	int fd = TRY(open("f", O_RDWR));
	struct flock fl;

	TRY(lk_get(fd, F_WRLCK, g->start, g->len, &fl));
	CHECK(fl.l_type == g->want.l_type, "F_GETLK on [%lld,+%lld): type %d, want %d",
	      (long long)g->start, (long long)g->len, fl.l_type, g->want.l_type);
	if (fl.l_type == F_UNLCK)
		CHECK(fl.l_whence == SEEK_SET && fl.l_start == g->start && fl.l_len == g->len && fl.l_pid == 0,
		      "F_GETLK on the free range [%lld,+%lld) changed more than l_type: whence %d start %lld len %lld pid %d",
		      (long long)g->start, (long long)g->len, fl.l_whence, (long long)fl.l_start, (long long)fl.l_len,
		      fl.l_pid);
	else
		CHECK(fl.l_start == g->want.l_start && fl.l_len == g->want.l_len &&
		      (!g->want.l_pid || fl.l_pid == g->want.l_pid),
		      "F_GETLK: start %lld len %lld pid %d, want %lld %lld pid %d",
		      (long long)fl.l_start, (long long)fl.l_len, fl.l_pid,
		      (long long)g->want.l_start, (long long)g->want.l_len, g->want.l_pid);
	return R_PASS;
}

static int getlk_check(off_t start, off_t len, short type, off_t ws, off_t wl, pid_t pid)
{
	struct getq g = { start, len, { .l_type = type, .l_start = ws, .l_len = wl, .l_pid = pid } };

	return in_child(child_getlk, &g);
}

#define GETLK(...) do { int _r = getlk_check(__VA_ARGS__); if (_r != R_PASS) return _r; } while (0)

static int t_lock_posix_basic(void)
{
	int fd, fd2;

	TRY(mkfile_c("f", 'l', 1000));
	fd = TRY(open("f", O_RDWR));
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 100));
	fd2 = TRY(open("f", O_RDWR));
	CHECK(lk(fd2, F_SETLK, F_WRLCK, 0, 100) == 0,
	      "the same process conflicts with its own lock through a second fd: %s", en(errno));
	PROBE(0, 100, F_WRLCK, true);
	PROBE(50, 10, F_RDLCK, true);
	PROBE(100, 100, F_WRLCK, false);
	GETLK(0, 1000, F_WRLCK, 0, 100, getpid());
	GETLK(500, 10, F_UNLCK, 0, 0, 0);
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 100));
	PROBE(0, 100, F_WRLCK, false);
	return R_PASS;
}

static int t_lock_close_releases(void)
{
	int fd1, fd2, pfd[2], s;
	char c;
	pid_t p;

	TRY(mkfile_c("f", 'l', 100));
	fd1 = TRY(open("f", O_RDWR));
	fd2 = TRY(open("f", O_RDONLY));
	TRY(lk(fd1, F_SETLK, F_WRLCK, 0, 10));
	PROBE(0, 10, F_WRLCK, true);
	close(fd2);
	if (probe(0, 10, F_WRLCK, false) != R_PASS)
		FAIL("closing another descriptor of the file did not release the process's lock");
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
	PROBE(20, 10, F_WRLCK, true);
	kill(p, SIGKILL);
	waitpid(p, &s, 0);
	if (probe(20, 10, F_WRLCK, false) != R_PASS)
		FAIL("lock of a terminated process was not released");
	return R_PASS;
}

static int t_lock_split(void)
{
	int fd;

	TRY(mkfile_c("f", 'l', 1000));
	fd = TRY(open("f", O_RDWR));
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 100));
	TRY(lk(fd, F_SETLK, F_UNLCK, 40, 20));
	PROBE(40, 20, F_WRLCK, false);
	PROBE(0, 10, F_WRLCK, true);
	PROBE(60, 40, F_WRLCK, true);
	PROBE(30, 15, F_WRLCK, true);
	GETLK(50, 1000, F_WRLCK, 60, 40, getpid());
	TRY(lk(fd, F_SETLK, F_RDLCK, 200, 100));
	PROBE(200, 100, F_RDLCK, false);
	PROBE(200, 100, F_WRLCK, true);
	TRY(lk(fd, F_SETLK, F_WRLCK, 200, 100));
	PROBE(200, 100, F_RDLCK, true);
	TRY(lk(fd, F_SETLK, F_RDLCK, 200, 100));
	PROBE(200, 100, F_RDLCK, false);
	TRY(lk(fd, F_SETLK, F_WRLCK, 1000, 0));
	PROBE(1LL << 30, 1, F_WRLCK, true);
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));
	PROBE(0, 0, F_WRLCK, false);
	return R_PASS;
}

static void noop_handler(int s)
{
	(void)s;
}

static int child_eintr(void *arg)
{
	struct sigaction sa = { .sa_handler = noop_handler };
	struct itimerval it = { .it_value = { 0, 200000 } };
	int fd = TRY(open("f", O_RDWR));

	(void)arg;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGALRM, &sa, NULL);
	setitimer(ITIMER_REAL, &it, NULL);
	EXPECT_ERR(lk(fd, F_SETLKW, F_WRLCK, 0, 10), EINTR);
	return R_PASS;
}

static void setlkw_asleep(void *p)
{
	(void)!write(*(int *)p, "A", 1);
}

/* fd is readable within ms */
static bool readable(int fd, int ms)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };

	return poll(&p, 1, ms) > 0;
}

static int t_lock_setlkw(void)
{
	int fd, apfd[2], rpfd[2], s, res[2];
	double tu;
	char c;
	pid_t p;

	TRY(mkfile_c("f", 'l', 100));
	fd = TRY(open("f", O_RDWR));
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
	TRY(pipe(apfd));
	TRY(pipe(rpfd));
	fflush(NULL);
	p = fork();
	if (p == 0) {
		struct asleep_watch aw = { .started = false };
		int f = open("f", O_RDWR), r[2] = { -1, errno };

		if (f >= 0) {
			asleep_start(&aw, setlkw_asleep, &apfd[1]);
			intr_arm(SAFE_MS, 0);	/* a lost wakeup ends in EINTR */
			r[0] = lk(f, F_SETLKW, F_WRLCK, 0, 10);
			r[1] = errno;
			intr_disarm();
			asleep_stop(&aw);
		}
		(void)!write(rpfd[1], r, sizeof(r));
		_exit(0);
	}
	close(apfd[1]);
	close(rpfd[1]);
	/* the child sleeps in F_SETLKW, and still does WAIT_US later: it waits for the lock */
	if (!readable(apfd[0], ASLEEP_MS) || read(apfd[0], &c, 1) != 1)
		SOFT("the child's F_SETLKW was not seen asleep within %d s, so the check that it waits rests on a timeout only",
		     ASLEEP_MS / 1000);
	usleep(WAIT_US);
	if (readable(rpfd[0], 0)) {
		CHECK(read(rpfd[0], res, sizeof(res)) == sizeof(res), "child result");
		FAIL("F_SETLKW on a range another process holds a write lock on returned %d (%s) without waiting",
		     res[0], res[0] ? en(res[1]) : "granted");
	}
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 10));
	tu = now_s();
	CHECK(read(rpfd[0], res, sizeof(res)) == sizeof(res), "child result");
	tu = now_s() - tu;
	waitpid(p, &s, 0);
	CHECK(res[0] != -1 || res[1] != EINTR,
	      "F_SETLKW did not return within %d s after the unlock, so a signal ended it (lost wakeup?)", SAFE_MS / 1000);
	CHECK(res[0] == 0, "F_SETLKW failed after the unlock: %s", en(res[1]));
	if (tu > 3)
		SOFT("F_SETLKW woke up %.1f s after the unlock", tu);
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
	if (in_child(child_eintr, NULL) != R_PASS)
		return R_FAIL;
	DONE();
}

static int t_lock_ofd(void)
{
	struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 100 };
	struct flock f2 = fl, q = fl;
	int fd1, fd2, fd3;

	TRY(mkfile_c("f", 'l', 1000));
	fd1 = TRY(open("f", O_RDWR));
	fd2 = TRY(open("f", O_RDWR));
	if (fcntl(fd1, F_OFD_SETLK, &fl))
		FAIL("F_OFD_SETLK on a regular file: %s (POSIX.1-2024 requires OFD-owned record locks on regular files)",
		     en(errno));
	errno = 0;
	CHECK(fcntl(fd2, F_OFD_SETLK, &f2) < 0, "a second open file description got a conflicting OFD lock");
	if (errno == EACCES)
		SOFT("F_OFD_SETLK reported a conflict with EACCES; POSIX gives only EAGAIN (lock.ofd_life fails it)");
	else
		CHECK(errno == EAGAIN, "conflicting F_OFD_SETLK: %s, want EAGAIN", en(errno));
	TRY(fcntl(fd2, F_OFD_GETLK, &q));
	CHECK(q.l_type == F_WRLCK && q.l_pid == -1 && q.l_whence == SEEK_SET && q.l_start == 0 && q.l_len == 100,
	      "F_OFD_GETLK: type %d pid %d whence %d start %lld len %lld, want F_WRLCK, -1, SEEK_SET, 0 and 100", q.l_type,
	      q.l_pid, q.l_whence, (long long)q.l_start, (long long)q.l_len);
	EXPECT_ERR(lk(fd2, F_SETLK, F_WRLCK, 0, 10), EAGAIN, EACCES);
	fd3 = TRY(open("f", O_RDONLY));
	close(fd3);
	PROBE(0, 10, F_WRLCK, true);
	close(fd1);
	CHECK(fcntl(fd2, F_OFD_SETLK, &f2) == 0, "OFD lock not released by closing its descriptor: %s", en(errno));
	DONE();
}

static int child_flock(void *arg)
{
	int fd = TRY(open("f", O_RDWR));

	(void)arg;
	EXPECT_ERR(flock(fd, LOCK_SH | LOCK_NB), EWOULDBLOCK);
	return R_PASS;
}

static int t_lock_flock(void)
{
	int fd1, fd2, fd3;

	TRY(mkfile("f", "x", 1));
	fd1 = TRY(open("f", O_RDWR));
	fd2 = TRY(open("f", O_RDWR));
	TRY(flock(fd1, LOCK_EX));
	EXPECT_ERR(flock(fd2, LOCK_EX | LOCK_NB), EWOULDBLOCK);
	if (in_child(child_flock, NULL) != R_PASS)
		return R_FAIL;
	TRY(flock(fd1, LOCK_UN));
	TRY(flock(fd2, LOCK_EX | LOCK_NB));
	fd3 = TRY(dup(fd2));
	TRY(flock(fd3, LOCK_UN));
	CHECK(flock(fd1, LOCK_EX | LOCK_NB) == 0, "LOCK_UN through a dup()ed fd did not release the lock");
	return R_PASS;
}

/* ------------------------------------------------------------ two nodes, basic */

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
	if (b_blocked(seq, "node B", __LINE__))
		return R_FAIL;
	tu = now_s();
	TRY(lk(lf, F_SETLK, F_UNLCK, 0, 10));
	r = r_wait(seq, NULL);
	t1 = now_s();
	CHECK(r == 0 || errno != EINTR, "node B's F_SETLKW was not woken when node A unlocked: the safety signal ended its wait after %d s",
	      SAFE_MS / 1000);
	CHECK(r == 0, "node B F_SETLKW: %s", en(errno));
	CHECK(t1 - t0 >= WAIT_US / 1e6, "node B's F_SETLKW returned after %.3f s, before node A unlocked", t1 - t0);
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

/* why a counter loop ended early: its -errno, or a failed exchange with node B (errno) */
static const char *loop_err(long r)
{
	if (r == -EINTR)
		return "a lock wait did not end within 15 s, so the safety signal ended it (lost wakeup?)";
	return en(r == -1 && errno ? errno : -r);
}

/* node A increments until node B's N increments are done, so that all of them race with node A's */
static int counter(int kind)
{
	const long N = 200;
	char b[17] = { 0 };
	long seq, lr, rr, v, busy;
	int64_t bv[16];

	TRY(mkfile("ctr", "0               ", 16));
	seq = r_counter_loop_send("ctr", N, kind);
	CHECK(seq >= 0, "send: %s", en(errno));
	lr = counter_run("ctr", N, kind, r_running, &seq, &busy);
	rr = r_wait(seq, bv);
	CHECK(lr >= N, "node A loop: %s", loop_err(lr));
	CHECK(rr == N, "node B loop: %s", loop_err(rr));
	CHECK(readfile("ctr", b, 16) == 16, "read counter");
	v = strtol(b, NULL, 10);
	CHECK(v == lr + rr, "counter is %ld after %ld locked increments on node A and %ld on node B, want %ld: lost updates (%s locks or data coherence broken across nodes)",
	      v, lr, rr, lr + rr, kind ? "flock" : "fcntl");
	if (!busy && !bv[0])
		SOFT("neither node ever found the lock held by the other in %ld and %ld increments: the loops did not contend",
		     lr, rr);
	addmsg("node A %ld, node B %ld increments; the lock was busy %ld and %lld times", lr, rr, busy,
	       (long long)bv[0]);
	DONE();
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

/* ================================================================ two processes
 *
 * The scenarios below run twice: lock.X with process B a second process on
 * this node (lpeer_start(), the peer's server forked here), remote.lock_X
 * with process B the peer on node B.  Process A is the test process.  B's
 * calls are the r_* functions either way; r_fork() gives B a child of its
 * own, which inherits B's descriptors or not.
 *
 * A probe is a process that holds no locks and tries a lock without waiting:
 * a_try() forks one on node A, b_try() asks a clean child of process B.
 * Either one conflicts with every lock anybody else holds.  Every child
 * process closes its copies of the parent's descriptors (as fork() and exit
 * do anyway): a correct file system releases nothing of the parent's then.
 */

static const char *NA = "node A", *NB = "node B";
static const char *P = "f";	/* the file the probes and waiters open */
static bool g_local;		/* process B runs on this node */
static int g_bprobe;		/* process B's lock-free child, see b_try() */
static char g_self[PATH_MAX];

#define WAKE_SOFT 2.0		/* a waiter woken later than this after the release: WARN */
#define TAIL      (1LL << 40)
#define OFFMAX    ((off_t)0x7fffffffffffffffLL)

enum { K_POSIX, K_OFD, K_FLOCK };
static const char *const kname[] = { "fcntl", "OFD", "flock" };

enum { E_OPEN = 250, E_PEER, E_GONE };

static const char *tn(short t)
{
	return t == F_RDLCK ? "read" : t == F_WRLCK ? "write" : t == F_UNLCK ? "unlock" : "?";
}

/* a lock range as [start,end); l_len 0 reaches the largest offset */
static const char *rg(off_t s, off_t l)
{
	static char b[8][64];
	static int k;
	char *p = b[k++ & 7];

	if (l == 0)
		snprintf(p, 64, "[%lld,inf)", (long long)s);
	else if (l < 0)
		snprintf(p, 64, "[%lld,%lld)", (long long)(s + l), (long long)s);
	else
		snprintf(p, 64, "[%lld,%llu)", (long long)s, (unsigned long long)s + (unsigned long long)l);
	return p;
}

static const char *lkdesc(int kind, short type, off_t s, off_t l)
{
	static char b[4][96];
	static int k;
	char *p = b[k++ & 3];

	if (kind == K_FLOCK)
		snprintf(p, 96, "flock() %s", type == F_RDLCK ? "LOCK_SH" : "LOCK_EX");
	else
		snprintf(p, 96, "a %s%s lock on %s", kind == K_OFD ? "OFD " : "", tn(type), rg(s, l));
	return p;
}

static bool busy(int e)
{
	return e == EAGAIN || e == EACCES;
}

static int lkw(int fd, int cmd, short type, int whence, off_t s, off_t l)
{
	struct flock fl = { .l_type = type, .l_whence = whence, .l_start = s, .l_len = l };

	return fcntl(fd, cmd, &fl);
}

static int flock_op(short type)
{
	return type == F_UNLCK ? LOCK_UN : type == F_RDLCK ? LOCK_SH : LOCK_EX;
}

/* one lock call of kind; wait: the blocking form */
static int do_lock(int fd, int kind, bool wait, short type, off_t s, off_t l)
{
	if (kind == K_FLOCK)
		return flock(fd, flock_op(type) | (wait || type == F_UNLCK ? 0 : LOCK_NB));
	if (kind == K_OFD)
		return ofd(fd, wait ? F_OFD_SETLKW : F_OFD_SETLK, type, s, l);
	return lk(fd, wait ? F_SETLKW : F_SETLK, type, s, l);
}

/* the same by process B, or by the child of B that r_on() selected */
static long b_lock_send(int fd, int kind, bool wait, short type, off_t s, off_t l, int intr_ms)
{
	if (kind == K_FLOCK)
		return r_flock_send(fd, flock_op(type) | (wait || type == F_UNLCK ? 0 : LOCK_NB), intr_ms);
	return r_lockx_send(fd, kind == K_OFD ? (wait ? RL_OFD_SETLKW : RL_OFD_SETLK) :
			    (wait ? RL_SETLKW : RL_SETLK), type, SEEK_SET, s, l, intr_ms, 0);
}

static int b_lock(int fd, int kind, short type, off_t s, off_t l)
{
	return r_lock_wait(b_lock_send(fd, kind, false, type, s, l, 0), NULL);
}

/* B waits for a lock; returns the request, see B_BLOCKED and B_WOKEN */
static long b_waits(int fd, int kind, short type, off_t s, off_t l)
{
	return b_lock_send(fd, kind, true, type, s, l, SAFE_MS);
}

static void close_others(int keep)
{
	if (keep > 3)
		close_range(3, keep - 1, 0);
	close_range(keep + 1, ~0U, 0);
}

/* a fresh process on node A tries a lock: 0 granted (and unlocked again), else errno */
static int a_try(int kind, short type, off_t s, off_t l)
{
	int st;
	pid_t p;

	fflush(NULL);
	p = fork();
	if (p < 0)
		return errno;
	if (p == 0) {
		int fd;

		close_range(3, ~0U, 0);
		fd = open(P, O_RDWR);
		if (fd < 0)
			_exit(E_OPEN);
		if (do_lock(fd, kind, false, type, s, l))
			_exit(errno);
		do_lock(fd, kind, false, F_UNLCK, s, l);
		_exit(0);
	}
	while (waitpid(p, &st, 0) < 0 && errno == EINTR)
		;
	return WIFEXITED(st) ? WEXITSTATUS(st) : E_GONE;
}

/* the same on B's side, by a child of B that holds nothing */
static int b_try(int kind, short type, off_t s, off_t l)
{
	int old, fd, e;

	if (!g_bprobe) {
		int b = r_fork(false);

		if (b < 0)
			return E_PEER;
		g_bprobe = b;
	}
	old = r_on(g_bprobe);
	fd = r_open(P, O_RDWR, 0);
	if (fd < 0) {
		r_on(old);
		return g_peer_dead ? E_PEER : E_OPEN;
	}
	e = b_lock(fd, kind, type, s, l) ? errno : 0;
	if (!e)
		b_lock(fd, kind, F_UNLCK, s, l);
	r_close(fd);
	r_on(old);
	return g_peer_dead ? E_PEER : e;
}

static int probe_on(char side, int kind, short type, off_t s, off_t l)
{
	return side == 'A' ? a_try(kind, type, s, l) : b_try(kind, type, s, l);
}

/* a probe on side 'A' or 'B' must (held) or must not find a conflicting lock */
static int expect(char side, int kind, short type, off_t s, off_t l, bool held, int line)
{
	int r = probe_on(side, kind, type, s, l);
	const char *who = side == 'A' ? NA : NB;

	if (held ? busy(r) : r == 0) {
		static bool warned;

		if (held && kind == K_OFD && r == EACCES && !warned) {
			warned = true;
			SOFT("F_OFD_SETLK reported a conflict with EACCES; POSIX gives only EAGAIN (lock.ofd_life fails it)");
		}
		return 0;
	}
	if (r >= E_OPEN)
		setmsg("line %d: the probe process on %s failed: %s", line, who,
		       r == E_OPEN ? "cannot open the file" : r == E_PEER ? "peer lost" : "killed");
	else if (held && !r)
		setmsg("line %d: a lock-free process on %s got %s, which must conflict", line, who,
		       lkdesc(kind, type, s, l));
	else if (held)
		setmsg("line %d: a lock-free process on %s: %s failed with %s, want %s",
		       line, who, lkdesc(kind, type, s, l), en(r),
		       kind == K_OFD ? "EAGAIN" : kind == K_FLOCK ? "EWOULDBLOCK" : "EAGAIN or EACCES");
	else
		setmsg("line %d: a lock-free process on %s cannot take %s: %s", line, who,
		       lkdesc(kind, type, s, l), en(r));
	return -1;
}

/* like FREE; now: it must be free at the first try, not just within 3 s */
static int expect_gone(char side, int kind, short type, off_t s, off_t l, bool now, int line)
{
	double t0 = now_s();
	int r, tries = 0;

	while ((r = probe_on(side, kind, type, s, l))) {
		if (!busy(r))
			return expect(side, kind, type, s, l, false, line);
		if (now_s() - t0 > 3) {
			setmsg("line %d: a lock-free process on %s still cannot take %s 3 s later", line,
			       side == 'A' ? NA : NB, lkdesc(kind, type, s, l));
			return -1;
		}
		tries++;
		usleep(20000);
	}
	if (tries && now) {
		setmsg("line %d: a lock-free process on %s still found %s held, and only %.0f ms later not",
		       line, side == 'A' ? NA : NB, lkdesc(kind, type, s, l), (now_s() - t0) * 1000);
		return -1;
	}
	return 0;
}

#define HELD(side, kind, type, s, l, ...) do {				\
	if (expect(side, kind, type, s, l, true, __LINE__)) {		\
		addmsg(__VA_ARGS__);					\
		return R_FAIL;						\
	}								\
} while (0)
#define FREE(side, kind, type, s, l, ...) do {				\
	if (expect(side, kind, type, s, l, false, __LINE__)) {		\
		addmsg(__VA_ARGS__);					\
		return R_FAIL;						\
	}								\
} while (0)
#define GONE(side, kind, type, s, l, ...) do {				\
	if (expect_gone(side, kind, type, s, l, true, __LINE__)) {	\
		addmsg(__VA_ARGS__);					\
		return R_FAIL;						\
	}								\
} while (0)
#define SOON(side, kind, type, s, l, ...) do {				\
	if (expect_gone(side, kind, type, s, l, false, __LINE__)) {	\
		addmsg(__VA_ARGS__);					\
		return R_FAIL;						\
	}								\
} while (0)

/* ------------------------------------------------------------ processes on node A */

struct wres {
	int ret, err;
};

#define W_ASLEEP 1	/* a waiter's report before its result: asleep in the lock call */

struct waiter {
	pid_t pid;
	int fd;
	bool asleep, done;	/* it fell asleep in its lock call; it returned res */
	struct wres res;
};

static void report_asleep(void *p)
{
	struct wres m = { W_ASLEEP, 0 };

	(void)!write(*(int *)p, &m, sizeof(m));
}

/*
 * A process on node A locks P (wait: the blocking form, with a SA_RESTART
 * signal after restart_ms) and holds what it got until waiter_end().
 */
/* when set, the next waiter's signal comes after this many ms instead of SAFE_MS */
static int s_waiter_intr_ms;

static int waiter_start(struct waiter *w, int kind, bool wait, short type, off_t s, off_t l,
			int restart_ms)
{
	int pfd[2];

	w->pid = 0;
	if (pipe(pfd))
		return -1;
	fflush(NULL);
	w->pid = fork();
	if (w->pid < 0)
		return -1;
	if (w->pid == 0) {
		struct wres res = { -1, 0 };
		int fd;

		close_others(pfd[1]);
		fd = open(P, O_RDWR);
		if (fd >= 0) {
			struct asleep_watch aw = { .started = false };

			if (wait)
				asleep_start(&aw, report_asleep, &pfd[1]);
			intr_arm(s_waiter_intr_ms ? s_waiter_intr_ms : SAFE_MS, restart_ms);
			res.ret = do_lock(fd, kind, wait, type, s, l);
			res.err = errno;
			intr_disarm();
			asleep_stop(&aw);
		} else {
			res.err = errno;
		}
		(void)!write(pfd[1], &res, sizeof(res));
		for (;;)
			pause();
	}
	close(pfd[1]);
	w->fd = pfd[0];
	w->asleep = w->done = false;
	return 0;
}

/* read the reports of w for up to ms, until it returned (or fell asleep, if asleep) */
static void waiter_until(struct waiter *w, int ms, bool asleep)
{
	double end = now_s() + ms / 1000.0;

	while (!w->done && !(asleep && w->asleep)) {
		struct pollfd p = { .fd = w->fd, .events = POLLIN };
		int left = (int)((end - now_s()) * 1000);
		struct wres m;

		if (poll(&p, 1, left > 0 ? left : 0) <= 0)
			return;
		if (read(w->fd, &m, sizeof(m)) != sizeof(m)) {
			m.ret = -1;
			m.err = EPIPE;
		}
		if (m.ret == W_ASLEEP) {
			w->asleep = true;
		} else {
			w->res = m;
			w->done = true;
		}
	}
}

static bool waiter_blocked(struct waiter *w)
{
	waiter_until(w, 0, false);
	return !w->done;
}

static bool waiter_result(struct waiter *w, int ms, struct wres *res)
{
	waiter_until(w, ms, false);
	if (w->done)
		*res = w->res;
	return w->done;
}

/* kill it: process termination releases its locks */
static void waiter_end(struct waiter *w)
{
	if (w->pid > 0) {
		kill(w->pid, SIGKILL);
		while (waitpid(w->pid, NULL, 0) < 0 && errno == EINTR)
			;
		close(w->fd);
	}
	w->pid = 0;
}

/* a process on node A takes a lock without waiting and holds it: 0 or errno */
static int a_hold(struct waiter *w, int kind, short type, off_t s, off_t l)
{
	struct wres res;

	if (waiter_start(w, kind, false, type, s, l, 0))
		return errno;
	if (!waiter_result(w, 5000, &res)) {
		waiter_end(w);
		return ETIMEDOUT;
	}
	if (res.ret) {
		waiter_end(w);
		return res.err;
	}
	return 0;
}

#define A_HOLD(w, kind, type, s, l) do {				\
	int _e = a_hold(w, kind, type, s, l);				\
	if (_e)								\
		FAIL("line %d: a process on %s cannot take %s: %s",	\
		     __LINE__, NA, lkdesc(kind, type, s, l), en(_e));	\
} while (0)

/* a process on node A waits for a lock: it falls asleep in the call and still waits WAIT_US later */
static int a_waits(struct waiter *w, int kind, short type, off_t s, off_t l, int line)
{
	if (waiter_start(w, kind, true, type, s, l, 0)) {
		setmsg("line %d: fork: %s", line, en(errno));
		return -1;
	}
	waiter_until(w, ASLEEP_MS, true);
	if (!w->asleep && !w->done)
		unproven(NA);
	if (!w->done)
		usleep(WAIT_US);
	if (waiter_blocked(w))
		return 0;
	setmsg("line %d: a process on %s waiting for %s returned (%s) while the conflicting lock was held",
	       line, NA, lkdesc(kind, type, s, l), w->res.ret ? en(w->res.err) : "granted");
	return -1;
}

#define A_WAITS(w, kind, type, s, l, ...) do {				\
	if (a_waits(w, kind, type, s, l, __LINE__)) {			\
		addmsg(__VA_ARGS__);					\
		return R_FAIL;						\
	}								\
} while (0)

/*
 * A wait returned 0: the waiter (on side) must now hold what it waited for,
 * so a lock-free process on the other side conflicts with it.  A write lock
 * is probed with a read lock, which other readers do not hide.
 */
static int woken_holds(char side, int kind, short type, off_t s, off_t l, int line, const char *what)
{
	short probe = type == F_WRLCK ? F_RDLCK : F_WRLCK;

	if (!expect(side == 'A' ? 'B' : 'A', kind, probe, s, l, true, line))
		return R_PASS;
	addmsg("the wait on %s for %s returned 0 after %s, but the lock was not granted", side == 'A' ? NA : NB,
	       lkdesc(kind, type, s, l), what);
	return R_FAIL;
}

static int a_woken(struct waiter *w, double t0, int line, const char *what, int kind, short type, off_t s,
		   off_t l)
{
	struct wres res;
	double d;

	if (!waiter_result(w, SAFE_MS + 2000, &res))
		FAIL("line %d: the waiting process on %s still waits after %s", line, NA, what);
	d = now_s() - t0;
	if (res.ret)
		FAIL("line %d: the waiting process on %s %s after %s", line, NA,
		     res.err == EINTR ? "was not woken (the safety signal ended its wait)" : en(res.err), what);
	if (woken_holds('A', kind, type, s, l, line, what))
		return R_FAIL;
	if (d > WAKE_SOFT)
		SOFT("the waiting process on %s woke up %.1f s after %s", NA, d, what);
	return R_PASS;
}

/* the waiter w, waiting for a kind lock of type on [s,+l), returns 0 and holds it */
#define A_WOKEN(w, t0, kind, type, s, l, what) do {			\
	if (a_woken(w, t0, __LINE__, what, kind, type, s, l))		\
		return R_FAIL;						\
} while (0)

/* ------------------------------------------------------------ waits of process B */

/* B's request seq falls asleep in its lock call and still waits WAIT_US later */
#define B_BLOCKED(seq, ...) do {					\
	if (b_blocked(seq, NB, __LINE__)) {				\
		addmsg(__VA_ARGS__);					\
		return R_FAIL;						\
	}								\
} while (0)

/* B's request seq, already seen waiting, still waits STILL_US after an unrelated release */
#define B_STILL(seq, ...) do {						\
	usleep(STILL_US);						\
	if (r_done(seq)) {						\
		long _r = r_lock_wait(seq, NULL);			\
		setmsg("line %d: %s's blocking request returned (%s) although nothing it waits for was released", \
		       __LINE__, NB, _r ? en(errno) : "granted");	\
		addmsg(__VA_ARGS__);					\
		return R_FAIL;						\
	}								\
} while (0)

static int b_woken(long seq, double t0, int line, const char *what, int kind, short type, off_t s, off_t l)
{
	double d;
	long r;
	int e;

	while (!r_done(seq) && now_s() - t0 < SAFE_MS / 1000.0 + 5)
		usleep(10000);
	if (!r_done(seq))
		FAIL("line %d: %s's blocking request neither returned after %s nor ended on the safety signal %d s later (a FUSE server must answer FUSE_INTERRUPT)",
		     line, NB, what, SAFE_MS / 1000);
	r = r_lock_wait(seq, NULL);
	e = errno;
	d = now_s() - t0;

	if (r)
		FAIL("line %d: %s's blocking request %s after %s", line, NB,
		     e == EINTR ? "was not woken (the safety signal ended its wait)" : en(e), what);
	if (woken_holds('B', kind, type, s, l, line, what))
		return R_FAIL;
	if (d > WAKE_SOFT)
		SOFT("%s woke up %.1f s after %s", NB, d, what);
	return R_PASS;
}

/* B's request seq, waiting for a kind lock of type on [s,+l), returns 0 and holds it */
#define B_WOKEN(seq, t0, kind, type, s, l, what) do {			\
	if (b_woken(seq, t0, __LINE__, what, kind, type, s, l))		\
		return R_FAIL;						\
} while (0)

/*
 * n times: one side opens the file, locks [100,110) with kind and closes the
 * descriptor; the other side tries the same lock at once.  Returns how often
 * it found the lock still held, -1 (message set) if it never went away.
 * Closing releases all the closer's process-owned locks on the file.
 */
static int close_race(bool a_closes, int kind, int n)
{
	int other, misses = 0;

	other = a_closes ? r_open("f", O_RDWR, 0) : open("f", O_RDWR);
	if (other < 0) {
		setmsg("open: %s", en(errno));
		return -1;
	}
	for (int i = 0; i < n; i++) {
		double t0;
		bool first = true;
		int f;

		if (a_closes) {
			f = open("f", O_RDWR);
			if (f < 0 || do_lock(f, kind, false, F_WRLCK, 100, 10)) {
				setmsg("%s cannot take %s: %s", NA, lkdesc(kind, F_WRLCK, 100, 10), en(errno));
				return -1;
			}
		} else {
			f = r_open("f", O_RDWR, 0);
			if (f < 0 || b_lock(f, kind, F_WRLCK, 100, 10)) {
				setmsg("%s cannot take %s: %s", NB, lkdesc(kind, F_WRLCK, 100, 10), en(errno));
				return -1;
			}
		}
		/* the other side must see it held, or the test below proves nothing */
		if (a_closes ? !b_lock(other, kind, F_WRLCK, 100, 10) :
		    !do_lock(other, kind, false, F_WRLCK, 100, 10)) {
			setmsg("%s got %s while %s holds it: the two do not share locks", a_closes ? NB : NA,
			       lkdesc(kind, F_WRLCK, 100, 10), a_closes ? NA : NB);
			return -1;
		}
		if (a_closes)
			close(f);
		else if (r_close(f)) {
			setmsg("%s: close: %s", NB, en(errno));
			return -1;
		}
		for (t0 = now_s();; first = false, usleep(10000)) {
			int r = a_closes ? b_lock(other, kind, F_WRLCK, 100, 10) :
				do_lock(other, kind, false, F_WRLCK, 100, 10);

			if (!r)
				break;
			if (!busy(errno)) {
				setmsg("%s: %s failed with %s", a_closes ? NB : NA,
				       lkdesc(kind, F_WRLCK, 100, 10), en(errno));
				return -1;
			}
			if (now_s() - t0 > 3) {
				setmsg("%s still finds %s of %s 3 s after the descriptor was closed",
				       a_closes ? NB : NA, lkdesc(kind, F_WRLCK, 100, 10), a_closes ? NA : NB);
				return -1;
			}
		}
		misses += !first;
		if (a_closes)
			b_lock(other, kind, F_UNLCK, 100, 10);
		else
			do_lock(other, kind, false, F_UNLCK, 100, 10);
	}
	if (a_closes)
		r_close(other);
	else
		close(other);
	return misses;
}

#define RACE(a_closes, kind, n) do {					\
	int _m = close_race(a_closes, kind, n);				\
	if (_m < 0)							\
		return R_FAIL;						\
	CHECK(!_m, "%d of %d times %s still found %s's %s lock right after close() of %s descriptor returned (see xfstests generic/478)", \
	      _m, n, (a_closes) ? NB : NA, (a_closes) ? NA : NB, kname[kind], \
	      kind == K_POSIX ? "a" : "its only");			\
} while (0)

/*
 * A failed check that does not stop the scenario: a wrong l_pid.  The rest
 * still deserves a run, and the test FAILs at the end, on every file system.
 */
static char g_late[1024];

static void __attribute__((format(printf, 1, 2))) late(const char *fmt, ...)
{
	size_t l = strlen(g_late);
	va_list ap;

	if (l > sizeof(g_late) - 64)
		return;
	if (l)
		l += snprintf(g_late + l, sizeof(g_late) - l, "; ");
	va_start(ap, fmt);
	vsnprintf(g_late + l, sizeof(g_late) - l, fmt, ap);
	va_end(ap);
}

#define LATE(c, ...) do { if (!(c)) late(__VA_ARGS__); } while (0)

static int finish(int r)
{
	char keep[sizeof(g_msg)];

	if (!g_late[0] || r == R_SKIP)
		return r;
	if (r == R_FAIL) {
		addmsg("also: %s", g_late);
		return r;
	}
	snprintf(keep, sizeof(keep), "%s", g_msg);
	setmsg("%s", g_late);
	if (keep[0])
		addmsg("%s", keep);
	return R_FAIL;
}

static int as_local(int (*fn)(void))
{
	g_local = true;
	NA = "process A";
	NB = "process B";
	if (lpeer_start() < 0)
		FAIL("cannot start process B: %s", en(errno));
	return fn();
}

/* lock.X with process B on this node, remote.lock_X with process B on node B */
#define BOTH(x)								\
	static int t_lock_##x(void) { return finish(as_local(sc_##x)); } \
	static int t_remote_lock_##x(void) { return finish(sc_##x()); }

/* ------------------------------------------------------------ ranges */

static int sc_range(void)
{
	static const char *cur = "SEEK_CUR at offset 150 with l_start -50 and l_len 100 locks [100,200)";
	static const char *end = "SEEK_END -100 with l_len 50 on a 1000-byte file locks [900,950)";
	static const char *neg = "l_start 500 with l_len -100 locks [400,500)";
	struct flock g;
	int fd, bf;
	double t0;
	long seq;

	TRY(mkfile_c("f", 'r', 1000));
	fd = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));

	/* SEEK_CUR is relative to the file offset */
	TRY(lseek(fd, 150, SEEK_SET));
	TRY(lkw(fd, F_SETLK, F_WRLCK, SEEK_CUR, -50, 100));
	FREE('B', K_POSIX, F_WRLCK, 99, 1, "%s", cur);
	HELD('B', K_POSIX, F_WRLCK, 100, 1, "%s", cur);
	HELD('B', K_POSIX, F_WRLCK, 199, 1, "%s", cur);
	FREE('B', K_POSIX, F_WRLCK, 200, 1, "%s", cur);
	/* the blocking lock comes back as SEEK_SET, whatever the request used */
	TRY(r_lockx(bf, RL_GETLK, F_WRLCK, SEEK_END, -1000, 0, 0, &g));
	CHECK(g.l_type == F_WRLCK && g.l_whence == SEEK_SET && g.l_start == 100 && g.l_len == 100,
	      "%s's F_GETLK on the whole file given as SEEK_END -1000: %s %s l_whence %d, want %s's write lock [100,200) with l_whence SEEK_SET",
	      NB, tn(g.l_type), rg(g.l_start, g.l_len), g.l_whence, NA);
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	/* SEEK_END is relative to the size at the time of the call: the lock does not move */
	TRY(lkw(fd, F_SETLK, F_RDLCK, SEEK_END, -100, 50));
	FREE('B', K_POSIX, F_WRLCK, 899, 1, "%s", end);
	HELD('B', K_POSIX, F_WRLCK, 900, 1, "%s", end);
	HELD('B', K_POSIX, F_WRLCK, 949, 1, "%s", end);
	FREE('B', K_POSIX, F_WRLCK, 950, 1, "%s", end);
	FREE('B', K_POSIX, F_RDLCK, 900, 50, "%s, a read lock: shared", end);
	CHECK(pwrite(fd, "x", 1, 2999) == 1, "pwrite: %s", en(errno));
	HELD('B', K_POSIX, F_WRLCK, 900, 1, "the file grew to 3000 bytes: a SEEK_END lock stays where it was set");
	FREE('B', K_POSIX, F_WRLCK, 2900, 50, "the file grew to 3000 bytes: a SEEK_END lock stays where it was set");
	TRY(ftruncate(fd, 0));
	HELD('B', K_POSIX, F_WRLCK, 920, 1, "the file was truncated to 0 bytes: the size does not change locks");
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	/* F_SETLKW fixes its range before it blocks: a size change while it waits does not move it */
	TRY(ftruncate(fd, 1000));
	TRY(lk(fd, F_SETLK, F_WRLCK, 900, 50));
	seq = r_lockx_send(bf, RL_SETLKW, F_WRLCK, SEEK_END, -100, 50, SAFE_MS, 0);
	B_BLOCKED(seq, "%s holds [900,950); %s waits for SEEK_END -100 with l_len 50 of 1000 bytes", NA, NB);
	CHECK(pwrite(fd, "x", 1, 2999) == 1, "pwrite: %s", en(errno));
	t0 = now_s();
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));
	B_WOKEN(seq, t0, K_POSIX, F_WRLCK, 900, 50, "the holder unlocked");
	FREE('A', K_POSIX, F_WRLCK, 2900, 50,
	     "%s's F_SETLKW for SEEK_END -100 blocked at 1000 bytes and the file grew to 3000 meanwhile: the range stays [900,950)", NB);
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	TRY(ftruncate(fd, 0));

	/* negative l_len: [l_start + l_len, l_start) */
	TRY(lk(fd, F_SETLK, F_WRLCK, 500, -100));
	FREE('B', K_POSIX, F_WRLCK, 399, 1, "%s", neg);
	HELD('B', K_POSIX, F_WRLCK, 400, 1, "%s", neg);
	HELD('B', K_POSIX, F_WRLCK, 499, 1, "%s", neg);
	FREE('B', K_POSIX, F_WRLCK, 500, 1, "%s", neg);
	TRY(r_lock(bf, RL_GETLK, F_WRLCK, 450, 1, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 400 && g.l_len == 100,
	      "%s's F_GETLK at 450: %s %s, want %s's write lock [400,500)", NB, tn(g.l_type),
	      rg(g.l_start, g.l_len), NA);
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	/* beyond the end of the file, l_len 0 to the largest offset, the last byte */
	TRY(lk(fd, F_SETLK, F_WRLCK, TAIL, 10));
	HELD('B', K_POSIX, F_WRLCK, TAIL + 5, 1, "locks may start beyond the end of the file");
	FREE('B', K_POSIX, F_WRLCK, TAIL + 10, 1, "%s holds [2^40,2^40+10)", NA);
	FREE('B', K_POSIX, F_WRLCK, 0, 1000, "%s holds [2^40,2^40+10)", NA);
	TRY(lk(fd, F_SETLK, F_WRLCK, 5000, 0));
	HELD('B', K_POSIX, F_WRLCK, 1LL << 62, 1, "l_len 0 locks up to the largest offset");
	FREE('B', K_POSIX, F_WRLCK, 4999, 1, "%s holds [5000,inf)", NA);
	TRY(r_lock(bf, RL_GETLK, F_WRLCK, TAIL + 100, 1, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 5000 && g.l_len == 0,
	      "%s's F_GETLK at 2^40+100: %s %s, want the write lock [5000,inf) (l_len 0), which replaced [2^40,2^40+10)",
	      NB, tn(g.l_type), rg(g.l_start, g.l_len));
	/* an unlock ending at the largest offset, of a lock with l_len 0, unlocks to the end */
	TRY(lk(fd, F_SETLK, F_UNLCK, 6000, OFFMAX - 6000 + 1));
	HELD('B', K_POSIX, F_WRLCK, 5999, 1, "%s unlocked [6000,OFFMAX] of its lock [5000,inf)", NA);
	FREE('B', K_POSIX, F_WRLCK, 6000, 0, "%s unlocked [6000,OFFMAX] of its lock [5000,inf) (l_len 0): that unlocks from 6000 with l_len 0", NA);
	TRY(r_lock(bf, RL_GETLK, F_WRLCK, 0, 0, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 5000 && g.l_len == 1000,
	      "%s's F_GETLK after %s unlocked [6000,OFFMAX] of [5000,inf): %s %s, want [5000,6000)", NB, NA, tn(g.l_type),
	      rg(g.l_start, g.l_len));
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));
	TRY(lk(fd, F_SETLK, F_WRLCK, OFFMAX, 1));
	HELD('B', K_POSIX, F_WRLCK, OFFMAX, 1, "the largest offset off_t can address can be locked");
	FREE('B', K_POSIX, F_WRLCK, OFFMAX - 1, 1, "%s holds only the last byte", NA);
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	/* process B resolves SEEK_END against the size process A just set */
	CHECK(pwrite(fd, "x", 1, 8099) == 1, "pwrite: %s", en(errno));
	TRY(r_lockx(bf, RL_SETLK, F_WRLCK, SEEK_END, -100, 50, 0, NULL));
	HELD('A', K_POSIX, F_WRLCK, 8000, 1, "%s extended the file to 8100 bytes, then %s locked SEEK_END -100 with l_len 50: [8000,8050), unless it used a stale size", NA, NB);
	HELD('A', K_POSIX, F_WRLCK, 8049, 1, "%s locked SEEK_END -100 with l_len 50 of 8100 bytes", NB);
	FREE('A', K_POSIX, F_WRLCK, 7999, 1, "%s locked SEEK_END -100 with l_len 50 of 8100 bytes", NB);
	FREE('A', K_POSIX, F_WRLCK, 8050, 1, "%s locked SEEK_END -100 with l_len 50 of 8100 bytes", NB);
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	TRY(ftruncate(fd, 300));
	TRY(r_lockx(bf, RL_SETLK, F_WRLCK, SEEK_END, -100, 10, 0, NULL));
	HELD('A', K_POSIX, F_WRLCK, 200, 1, "%s truncated the file to 300 bytes, then %s locked SEEK_END -100 with l_len 10: [200,210), unless it used a stale size", NA, NB);
	HELD('A', K_POSIX, F_WRLCK, 209, 1, "%s locked SEEK_END -100 with l_len 10 of 300 bytes", NB);
	FREE('A', K_POSIX, F_WRLCK, 210, 1, "%s locked SEEK_END -100 with l_len 10 of 300 bytes", NB);
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 1000, -10, NULL));
	HELD('A', K_POSIX, F_WRLCK, 990, 1, "%s locked l_start 1000 with l_len -10: [990,1000)", NB);
	HELD('A', K_POSIX, F_WRLCK, 999, 1, "%s locked l_start 1000 with l_len -10: [990,1000)", NB);
	FREE('A', K_POSIX, F_WRLCK, 1000, 1, "%s locked l_start 1000 with l_len -10: [990,1000)", NB);
	FREE('A', K_POSIX, F_WRLCK, 989, 1, "%s locked l_start 1000 with l_len -10: [990,1000)", NB);
	TRY(lk_get(fd, F_WRLCK, 995, 1, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 990 && g.l_len == 10,
	      "%s's F_GETLK at 995: %s %s, want %s's write lock [990,1000)", NA, tn(g.l_type),
	      rg(g.l_start, g.l_len), NB);
	DONE();
}

/* ------------------------------------------------------------ split, replace, upgrade */

static int sc_replace(void)
{
	struct waiter w;
	struct flock g;
	double t0;
	long seq;
	int fd, bf, r;

	TRY(mkfile_c("f", 's', 1000));
	fd = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));

	/* unlocking the middle of a lock splits it */
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 100));
	TRY(lk(fd, F_SETLK, F_UNLCK, 40, 20));
	HELD('B', K_POSIX, F_WRLCK, 39, 1, "%s unlocked [40,60) of its write lock [0,100)", NA);
	FREE('B', K_POSIX, F_WRLCK, 40, 20, "%s unlocked [40,60) of its write lock [0,100)", NA);
	HELD('B', K_POSIX, F_WRLCK, 60, 1, "%s unlocked [40,60) of its write lock [0,100)", NA);
	TRY(r_lock(bf, RL_GETLK, F_WRLCK, 50, 1000, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 60 && g.l_len == 40,
	      "%s's F_GETLK on [50,1050): %s %s, want [60,100), the part of %s's lock left after the split",
	      NB, tn(g.l_type), rg(g.l_start, g.l_len), NA);
	CHECK(r_lock(bf, RL_SETLK, F_WRLCK, 40, 20, NULL) == 0, "%s cannot lock the hole [40,60) %s unlocked: %s",
	      NB, NA, en(errno));
	r = r_lock(bf, RL_SETLK, F_WRLCK, 30, 15, NULL);
	CHECK(r < 0 && busy(errno), "%s's write lock on [30,45): %s, but %s still holds [0,40)", NB,
	      r ? en(errno) : "granted", NA);
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	/* adjacent locks go with one unlock */
	TRY(lk(fd, F_SETLK, F_WRLCK, 200, 10));
	TRY(lk(fd, F_SETLK, F_WRLCK, 210, 10));
	TRY(lk(fd, F_SETLK, F_RDLCK, 220, 10));
	TRY(lk(fd, F_SETLK, F_UNLCK, 200, 30));
	FREE('B', K_POSIX, F_WRLCK, 200, 30, "%s held [200,210), [210,220) and [220,230) and unlocked [200,230) in one call", NA);

	/* a new lock replaces the type of each byte it covers */
	TRY(lk(fd, F_SETLK, F_WRLCK, 300, 20));
	TRY(lk(fd, F_SETLK, F_RDLCK, 310, 20));
	HELD('B', K_POSIX, F_RDLCK, 309, 1, "%s locked [300,320) for writing, then [310,330) for reading: [300,310) stays a write lock", NA);
	FREE('B', K_POSIX, F_RDLCK, 310, 20, "%s locked [300,320) for writing, then [310,330) for reading: [310,330) is a read lock, shared", NA);
	HELD('B', K_POSIX, F_WRLCK, 329, 1, "%s holds a read lock on [310,330)", NA);
	FREE('B', K_POSIX, F_WRLCK, 330, 1, "%s holds [300,330)", NA);
	TRY(lk(fd, F_SETLK, F_RDLCK, 300, 40));
	FREE('B', K_POSIX, F_RDLCK, 300, 40, "%s replaced all of [300,340) by a read lock", NA);
	TRY(lk(fd, F_SETLK, F_WRLCK, 300, 40));
	HELD('B', K_POSIX, F_RDLCK, 339, 1, "%s replaced all of [300,340) by a write lock", NA);
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	/* a failed upgrade leaves the read lock in place */
	TRY(lk(fd, F_SETLK, F_RDLCK, 400, 100));
	TRY(r_lock(bf, RL_SETLK, F_RDLCK, 450, 10, NULL));
	r = lk(fd, F_SETLK, F_WRLCK, 400, 100);
	CHECK(r < 0 && busy(errno), "%s upgraded [400,500) to a write lock (%s) while %s holds a read lock on [450,460)",
	      NA, r ? en(errno) : "granted", NB);
	HELD('B', K_POSIX, F_WRLCK, 400, 1, "%s's upgrade of its read lock on [400,500) failed: POSIX replaces a lock only on success", NA);
	HELD('B', K_POSIX, F_WRLCK, 499, 1, "%s's upgrade of its read lock on [400,500) failed: POSIX replaces a lock only on success", NA);
	FREE('B', K_POSIX, F_RDLCK, 400, 100, "%s and %s hold read locks there, which are shared", NA, NB);

	/* a waiting upgrade gets through when a partial unlock frees its range */
	seq = b_waits(bf, K_POSIX, F_WRLCK, 450, 10);
	B_BLOCKED(seq, "%s upgrades its read lock on [450,460) while %s holds a read lock on [400,500)", NB, NA);
	t0 = now_s();
	TRY(lk(fd, F_SETLK, F_UNLCK, 440, 30));
	B_WOKEN(seq, t0, K_POSIX, F_WRLCK, 450, 10, "the other reader unlocked [440,470), which covers the waiting upgrade");
	HELD('A', K_POSIX, F_RDLCK, 455, 1, "%s's upgrade of [450,460) to a write lock completed", NB);
	TRY(r_lock(bf, RL_SETLK, F_RDLCK, 450, 10, NULL));
	FREE('A', K_POSIX, F_RDLCK, 450, 10, "%s downgraded [450,460) to a read lock", NB);
	HELD('A', K_POSIX, F_WRLCK, 450, 1, "%s downgraded [450,460) to a read lock", NB);
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	/* a downgrade lets a waiting reader through */
	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 600, 10, NULL));
	A_WAITS(&w, K_POSIX, F_RDLCK, 600, 10, "%s holds a write lock on [600,610)", NB);
	t0 = now_s();
	TRY(r_lock(bf, RL_SETLK, F_RDLCK, 600, 10, NULL));
	A_WOKEN(&w, t0, K_POSIX, F_RDLCK, 600, 10, "the writer downgraded to a read lock");
	/* B's own read lock answers the probe too: without it, only the reader's is left */
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 600, 10, NULL));
	HELD('B', K_POSIX, F_WRLCK, 600, 10, "the reader on %s woken by the downgrade holds a read lock on [600,610)", NA);
	waiter_end(&w);
	DONE();
}

/* ------------------------------------------------------------ F_GETLK */

static int sc_getlk(void)
{
	struct flock g;
	int fd, fo, bro, bo, r;
	pid_t bp = 0;

	TRY(mkfile_c("f", 'g', 1000));
	fd = TRY(open("f", O_RDWR));
	bro = TRY(r_open("f", O_RDONLY, 0));
	if (g_local)
		bp = TRY(r_getpid());

	TRY(lk(fd, F_SETLK, F_RDLCK, 0, 10));
	TRY(r_lock(bro, RL_GETLK, F_RDLCK, 0, 10, &g));
	CHECK(g.l_type == F_UNLCK, "%s's F_GETLK for a read lock on [0,10) reports a %s lock %s; %s's read lock does not block it",
	      NB, tn(g.l_type), rg(g.l_start, g.l_len), NA);
	r = r_lock(bro, RL_GETLK, F_WRLCK, 5, 1, &g);
	if (r && errno == EBADF) {	/* [EBADF] lists only the set commands */
		SOFT("%s's F_GETLK for a write lock through a read-only descriptor failed with EBADF", NB);
		r_close(bro);
		bro = TRY(r_open("f", O_RDWR, 0));
		r = r_lock(bro, RL_GETLK, F_WRLCK, 5, 1, &g);
	}
	CHECK(!r, "%s's F_GETLK for a write lock at 5: %s", NB, en(errno));
	CHECK(g.l_type == F_RDLCK && g.l_start == 0 && g.l_len == 10,
	      "%s's F_GETLK for a write lock at 5, through a read-only descriptor: %s %s, want %s's read lock [0,10)",
	      NB, tn(g.l_type), rg(g.l_start, g.l_len), NA);
	if (g_local)
		LATE(g.l_pid == getpid(), "%s's F_GETLK: l_pid %d, want %d, the process that holds the lock",
		     NB, g.l_pid, getpid());
	/* nothing blocks: only l_type changes (to F_UNLCK), whence, start, len and pid stay */
	for (int c = RL_GETLK; c; c = c == RL_GETLK ? RL_OFD_GETLK : 0) {
		TRY(r_lockx(bro, c, F_WRLCK, SEEK_END, -950, 7, 0, &g));
		CHECK(g.l_type == F_UNLCK && g.l_whence == SEEK_END && g.l_start == -950 && g.l_len == 7 && g.l_pid == 0,
		      "%s's %s on the free range [50,57) given as SEEK_END -950: %s l_whence %d l_start %lld l_len %lld l_pid %d, want F_UNLCK and the rest unchanged",
		      NB, c == RL_GETLK ? "F_GETLK" : "F_OFD_GETLK", tn(g.l_type), g.l_whence, (long long)g.l_start,
		      (long long)g.l_len, g.l_pid);
	}
	TRY(lk(fd, F_SETLK, F_WRLCK, 100, 0));
	TRY(r_lock(bro, RL_GETLK, F_WRLCK, 200, 10, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 100 && g.l_len == 0,
	      "%s's F_GETLK on [200,210): %s %s (l_len %lld), want the write lock [100,inf) with l_len 0",
	      NB, tn(g.l_type), rg(g.l_start, g.l_len), (long long)g.l_len);
	TRY(r_lock(bro, RL_GETLK, F_WRLCK, 5, 200, &g));
	CHECK((g.l_type == F_RDLCK && g.l_start == 0 && g.l_len == 10) ||
	      (g.l_type == F_WRLCK && g.l_start == 100 && g.l_len == 0),
	      "%s's F_GETLK on [5,205), which overlaps %s's [0,10) and [100,inf): %s %s, want one of them",
	      NB, NA, tn(g.l_type), rg(g.l_start, g.l_len));
	FREE('A', K_POSIX, F_WRLCK, 10, 90, "%s's F_GETLK calls must not have set a lock", NB);
	TRY(lk_get(fd, F_WRLCK, 0, 0, &g));
	CHECK(g.l_type == F_UNLCK, "%s's F_GETLK reports its own %s lock %s", NA, tn(g.l_type),
	      rg(g.l_start, g.l_len));
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	/* an OFD-owned lock is reported with l_pid -1 */
	fo = TRY(open("f", O_RDWR));
	TRY(ofd(fo, F_OFD_SETLK, F_WRLCK, 300, 10));
	TRY(r_lock(bro, RL_GETLK, F_WRLCK, 305, 1, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 300 && g.l_len == 10,
	      "%s's F_GETLK at 305: %s %s, want %s's OFD write lock [300,310)",
	      NB, tn(g.l_type), rg(g.l_start, g.l_len), NA);
	LATE(g.l_pid == -1, "%s's F_GETLK reports l_pid %d for %s's OFD lock, want -1", NB, g.l_pid, NA);
	TRY(r_lock(bro, RL_OFD_GETLK, F_WRLCK, 305, 1, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 300 && g.l_len == 10,
	      "%s's F_OFD_GETLK at 305: %s %s, want %s's OFD write lock [300,310)",
	      NB, tn(g.l_type), rg(g.l_start, g.l_len), NA);
	LATE(g.l_pid == -1, "%s's F_OFD_GETLK reports l_pid %d for %s's OFD lock, want -1", NB, g.l_pid, NA);
	g = (struct flock){ .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 305, .l_len = 1 };
	TRY(fcntl(fo, F_OFD_GETLK, &g));
	CHECK(g.l_type == F_UNLCK, "F_OFD_GETLK through the open file description that holds the lock reports %s %s",
	      tn(g.l_type), rg(g.l_start, g.l_len));
	TRY(lk_get(fd, F_WRLCK, 305, 1, &g));
	CHECK(g.l_type == F_WRLCK,
	      "%s's F_GETLK through another descriptor at 305: %s, want its own OFD lock (an OFD lock blocks every process-owned lock, the caller's too)",
	      NA, tn(g.l_type));
	LATE(g.l_pid == -1, "%s's F_GETLK reports l_pid %d for its own OFD lock, want -1", NA, g.l_pid);

	/* F_OFD_GETLK reports the caller's own process-owned lock: it would block an OFD lock */
	TRY(lk(fd, F_SETLK, F_WRLCK, 600, 10));
	g = (struct flock){ .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 605, .l_len = 1 };
	TRY(fcntl(fo, F_OFD_GETLK, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 600 && g.l_len == 10,
	      "%s's F_OFD_GETLK at 605: %s %s, want its own process-owned write lock [600,610) (it blocks every OFD lock, the caller's too)",
	      NA, tn(g.l_type), rg(g.l_start, g.l_len));
	LATE(g.l_pid == getpid(), "%s's F_OFD_GETLK reports l_pid %d for its own process-owned lock, want %d", NA,
	     g.l_pid, getpid());
	TRY(lk(fd, F_SETLK, F_UNLCK, 600, 10));

	/* process B's OFD lock, and its process-owned lock seen through an OFD query */
	bo = TRY(r_open("f", O_RDWR, 0));
	TRY(r_lock(bo, RL_OFD_SETLK, F_WRLCK, 500, 10, NULL));
	TRY(lk_get(fd, F_WRLCK, 505, 1, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 500 && g.l_len == 10,
	      "%s's F_GETLK at 505: %s %s, want %s's OFD write lock [500,510)",
	      NA, tn(g.l_type), rg(g.l_start, g.l_len), NB);
	LATE(g.l_pid == -1, "%s's F_GETLK reports l_pid %d for %s's OFD lock, want -1", NA, g.l_pid, NB);
	TRY(r_lock(bo, RL_SETLK, F_RDLCK, 700, 10, NULL));
	g = (struct flock){ .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 705, .l_len = 1 };
	TRY(fcntl(fo, F_OFD_GETLK, &g));
	CHECK(g.l_type == F_RDLCK && g.l_start == 700 && g.l_len == 10,
	      "%s's F_OFD_GETLK at 705: %s %s, want %s's read lock [700,710)", NA, tn(g.l_type),
	      rg(g.l_start, g.l_len), NB);
	if (g_local)
		LATE(g.l_pid == bp, "%s's F_OFD_GETLK reports l_pid %d for %s's process-owned lock, want %d",
		     NA, g.l_pid, NB, bp);
	return R_PASS;
}

/* ------------------------------------------------------------ owners */

static int sc_owners(void)
{
	struct flock g;
	int fd, bf, bf2, b2f, b2, b3, r, old, st;
	pid_t bp, c;

	TRY(mkfile_c("f", 'o', 1000));
	fd = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));
	bp = TRY(r_getpid());
	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 0, 10, NULL));
	b2 = TRY(r_fork(true));
	old = r_on(b2);
	b2f = TRY(r_open("f", O_RDWR, 0));
	r = r_lock(b2f, RL_SETLK, F_WRLCK, 0, 10, NULL);
	CHECK(r < 0 && busy(errno), "a child of %s got [0,10), which %s holds (%s): two processes on one node are two lock owners",
	      NB, NB, r ? en(errno) : "granted");
	r = r_lock(bf, RL_SETLK, F_WRLCK, 0, 10, NULL);
	CHECK(r < 0 && busy(errno), "a child of %s got [0,10) through the descriptor it inherited (%s): process-owned locks are not inherited",
	      NB, r ? en(errno) : "granted");
	TRY(r_lock(b2f, RL_GETLK, F_WRLCK, 0, 10, &g));
	CHECK(g.l_type == F_WRLCK && g.l_start == 0 && g.l_len == 10 && g.l_pid == bp,
	      "F_GETLK in a child of %s: %s %s pid %d, want the write lock [0,10) of %s, pid %d",
	      NB, tn(g.l_type), rg(g.l_start, g.l_len), g.l_pid, NB, bp);

	/* read locks of two owners on one node */
	r_on(old);
	TRY(r_lock(bf, RL_SETLK, F_RDLCK, 20, 10, NULL));
	r_on(b2);
	TRY(r_lock(b2f, RL_SETLK, F_RDLCK, 20, 10, NULL));
	r_on(old);
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 20, 10, NULL));
	HELD('A', K_POSIX, F_WRLCK, 20, 1, "%s unlocked its read lock on [20,30); its child's read lock there stays", NB);
	r_on(b2);
	TRY(r_lock(b2f, RL_SETLK, F_UNLCK, 20, 10, NULL));
	r_on(old);
	FREE('A', K_POSIX, F_WRLCK, 20, 10, "both read locks on [20,30) were unlocked");

	/* close() releases the locks of the closing process only */
	r_on(b2);
	TRY(r_lock(b2f, RL_SETLK, F_WRLCK, 40, 10, NULL));
	r_on(old);
	bf2 = TRY(r_open("f", O_RDONLY, 0));
	TRY(r_close(bf2));
	GONE('A', K_POSIX, F_WRLCK, 0, 10, "%s closed another descriptor of the file, which releases all its locks on the file", NB);
	HELD('A', K_POSIX, F_WRLCK, 40, 1, "%s closed a descriptor: that does not release the lock its child holds on [40,50)", NB);
	TRY(r_kill(b2, SIGKILL));
	GONE('A', K_POSIX, F_WRLCK, 40, 10, "the child of %s that held [40,50) was killed", NB);

	/* a child closing its inherited copy, or exiting, releases nothing of its parent's */
	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 60, 10, NULL));
	b3 = TRY(r_fork(true));
	r_on(b3);
	TRY(r_close(bf));
	r_on(old);
	HELD('A', K_POSIX, F_WRLCK, 60, 1, "a child of %s closed its inherited copy of the locking descriptor: only the child's own locks go", NB);
	TRY(r_kill(b3, SIGKILL));
	HELD('A', K_POSIX, F_WRLCK, 60, 1, "a child of %s with a copy of the locking descriptor exited", NB);
	TRY(lk(fd, F_SETLK, F_WRLCK, 80, 10));
	fflush(NULL);
	c = fork();
	if (c == 0) {
		r = lk(fd, F_SETLK, F_WRLCK, 80, 10) ? errno : 0;
		close(fd);
		_exit(r == EAGAIN || r == EACCES ? 0 : 1);	/* refused as a conflict, not for any reason */
	}
	waitpid(c, &st, 0);
	CHECK(WIFEXITED(st) && !WEXITSTATUS(st),
	      "a child of %s got [80,90) through the descriptor it inherited: process-owned locks are not inherited", NA);
	HELD('B', K_POSIX, F_WRLCK, 80, 1, "a child of %s closed its inherited copy of the locking descriptor and exited", NA);
	return R_PASS;
}

/* ------------------------------------------------------------ waking up */

static int sc_wake(void)
{
	struct waiter w;
	double t0;
	long seq;
	int fd, fd2, fo, bf, bf2, bo, b2, old;

	TRY(mkfile_c("f", 'w', 1000));
	fd = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));
	bo = TRY(r_open("f", O_RDWR, 0));

	/* B waits, A releases */
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
	seq = b_waits(bf, K_POSIX, F_WRLCK, 0, 10);
	B_BLOCKED(seq, "%s holds a write lock on [0,10)", NA);
	t0 = now_s();
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 10));
	B_WOKEN(seq, t0, K_POSIX, F_WRLCK, 0, 10, "the holder unlocked");
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));

	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 100));
	seq = b_waits(bf, K_POSIX, F_WRLCK, 40, 10);
	B_BLOCKED(seq, "%s holds a write lock on [0,100)", NA);
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 10));
	B_STILL(seq, "%s unlocked [0,10) only, which does not free the waited-for [40,50)", NA);
	t0 = now_s();
	TRY(lk(fd, F_SETLK, F_UNLCK, 30, 30));
	B_WOKEN(seq, t0, K_POSIX, F_WRLCK, 40, 10, "the holder unlocked [30,60) of [0,100)");
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	TRY(lk(fd, F_SETLK, F_WRLCK, 100, 10));
	seq = b_waits(bf, K_POSIX, F_RDLCK, 100, 10);
	B_BLOCKED(seq, "%s holds a write lock on [100,110)", NA);
	t0 = now_s();
	TRY(lk(fd, F_SETLK, F_RDLCK, 100, 10));
	B_WOKEN(seq, t0, K_POSIX, F_RDLCK, 100, 10, "the holder downgraded its write lock to a read lock");
	/* A's own read lock answers the probe too: without it, only B's is left */
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));
	HELD('A', K_POSIX, F_WRLCK, 100, 10, "%s, woken by the downgrade, holds a read lock on [100,110)", NB);
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));

	TRY(lk(fd, F_SETLK, F_WRLCK, 200, 10));
	fd2 = TRY(open("f", O_RDONLY));
	seq = b_waits(bf, K_POSIX, F_WRLCK, 200, 10);
	B_BLOCKED(seq, "%s holds a write lock on [200,210)", NA);
	t0 = now_s();
	close(fd2);
	B_WOKEN(seq, t0, K_POSIX, F_WRLCK, 200, 10, "the holder closed another descriptor of the file");
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));

	A_HOLD(&w, K_POSIX, F_WRLCK, 300, 10);
	seq = b_waits(bf, K_POSIX, F_WRLCK, 300, 10);
	B_BLOCKED(seq, "a process on %s holds a write lock on [300,310)", NA);
	t0 = now_s();
	waiter_end(&w);
	B_WOKEN(seq, t0, K_POSIX, F_WRLCK, 300, 10, "the holding process was killed");
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));

	fo = TRY(open("f", O_RDWR));
	TRY(ofd(fo, F_OFD_SETLK, F_WRLCK, 400, 10));
	seq = b_waits(bo, K_OFD, F_WRLCK, 400, 10);
	B_BLOCKED(seq, "%s holds an OFD write lock on [400,410)", NA);
	t0 = now_s();
	close(fo);
	B_WOKEN(seq, t0, K_OFD, F_WRLCK, 400, 10, "the holder closed the only descriptor of its open file description");
	TRY(r_lock(bo, RL_OFD_SETLK, F_UNLCK, 0, 0, NULL));

	fo = TRY(open("f", O_RDWR));
	TRY(ofd(fo, F_OFD_SETLK, F_WRLCK, 500, 10));
	seq = b_waits(bf, K_POSIX, F_WRLCK, 500, 10);
	B_BLOCKED(seq, "%s holds an OFD write lock on [500,510)", NA);
	t0 = now_s();
	TRY(ofd(fo, F_OFD_SETLK, F_UNLCK, 500, 10));
	B_WOKEN(seq, t0, K_POSIX, F_WRLCK, 500, 10, "the OFD lock in the way of the process-owned one was unlocked");
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	close(fo);

	/* A waits, B releases */
	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 600, 10, NULL));
	A_WAITS(&w, K_POSIX, F_WRLCK, 600, 10, "%s holds a write lock on [600,610)", NB);
	t0 = now_s();
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 600, 10, NULL));
	A_WOKEN(&w, t0, K_POSIX, F_WRLCK, 600, 10, "the holder unlocked");
	waiter_end(&w);

	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 700, 10, NULL));
	bf2 = TRY(r_open("f", O_RDONLY, 0));
	A_WAITS(&w, K_POSIX, F_WRLCK, 700, 10, "%s holds a write lock on [700,710)", NB);
	t0 = now_s();
	TRY(r_close(bf2));
	A_WOKEN(&w, t0, K_POSIX, F_WRLCK, 700, 10, "the holder closed another descriptor of the file");
	waiter_end(&w);

	b2 = TRY(r_fork(false));
	old = r_on(b2);
	bf2 = TRY(r_open("f", O_RDWR, 0));
	TRY(r_lock(bf2, RL_SETLK, F_WRLCK, 800, 10, NULL));
	r_on(old);
	A_WAITS(&w, K_POSIX, F_WRLCK, 800, 10, "a process on %s holds a write lock on [800,810)", NB);
	t0 = now_s();
	TRY(r_kill(b2, SIGKILL));
	A_WOKEN(&w, t0, K_POSIX, F_WRLCK, 800, 10, "the holding process was killed");
	waiter_end(&w);

	TRY(r_lock(bo, RL_OFD_SETLK, F_WRLCK, 900, 10, NULL));
	A_WAITS(&w, K_OFD, F_WRLCK, 900, 10, "%s holds an OFD write lock on [900,910)", NB);
	t0 = now_s();
	TRY(r_close(bo));
	A_WOKEN(&w, t0, K_OFD, F_WRLCK, 900, 10, "the holder closed the only descriptor of its open file description");
	waiter_end(&w);
	DONE();
}

static int sc_readers(void)
{
	struct waiter h, w1, w2;
	double t0;
	long seq;
	int fd, bf, r;

	TRY(mkfile_c("f", 'R', 100));
	fd = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));
	TRY(lk(fd, F_SETLK, F_RDLCK, 0, 10));
	A_HOLD(&h, K_POSIX, F_RDLCK, 0, 10);
	seq = b_waits(bf, K_POSIX, F_WRLCK, 0, 10);
	B_BLOCKED(seq, "two processes on %s hold read locks on [0,10)", NA);
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 10));
	B_STILL(seq, "one of two readers on %s unlocked, the other still holds its read lock on [0,10)", NA);
	t0 = now_s();
	waiter_end(&h);
	B_WOKEN(seq, t0, K_POSIX, F_WRLCK, 0, 10, "the last reader was killed");
	A_WAITS(&w1, K_POSIX, F_RDLCK, 0, 10, "%s holds a write lock on [0,10)", NB);
	A_WAITS(&w2, K_POSIX, F_RDLCK, 0, 10, "%s holds a write lock on [0,10)", NB);
	t0 = now_s();
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 10, NULL));
	A_WOKEN(&w1, t0, K_POSIX, F_RDLCK, 0, 10, "the writer unlocked");
	A_WOKEN(&w2, t0, K_POSIX, F_RDLCK, 0, 10, "the writer unlocked (two waiting readers share the range)");
	r = r_lock(bf, RL_SETLK, F_WRLCK, 0, 10, NULL);
	CHECK(r < 0 && busy(errno), "%s got a write lock on [0,10) (%s) while two readers on %s hold it",
	      NB, r ? en(errno) : "granted", NA);
	waiter_end(&w1);
	waiter_end(&w2);
	GONE('B', K_POSIX, F_WRLCK, 0, 10, "both readers on %s were killed", NA);
	DONE();
}

/* ------------------------------------------------------------ signals and deadlocks */

static int sc_eintr(void)
{
	struct waiter w;
	double t0;
	long seq;
	int fd, bf, b2, b2f, old, r;

	TRY(mkfile_c("f", 'i', 1000));
	fd = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));

	for (int kind = K_POSIX; kind <= K_OFD; kind++) {
		TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
		t0 = now_s();
		seq = r_lockx_send(bf, kind == K_OFD ? RL_OFD_SETLKW : RL_SETLKW, F_WRLCK, SEEK_SET, 0, 10, 300, 0);
		while (!r_done(seq) && now_s() - t0 < 3)
			usleep(10000);
		if (!r_done(seq)) {
			TRY(lk(fd, F_SETLK, F_UNLCK, 0, 10));
			r = r_lock_wait(seq, NULL);
			FAIL("%s's %s F_SETLKW was not interrupted by a signal within 3 s: it returned (%s) only after %s unlocked",
			     NB, kname[kind], r ? en(errno) : "granted", NA);
		}
		r = r_lock_wait(seq, NULL);
		CHECK(r < 0 && errno == EINTR, "%s's %s F_SETLKW, interrupted by a signal while %s held the lock: %s, want EINTR",
		      NB, kname[kind], NA, r ? en(errno) : "granted");
		TRY(lk(fd, F_SETLK, F_UNLCK, 0, 10));
		usleep(100000);
		FREE('A', K_POSIX, F_WRLCK, 0, 10, "%s's %s F_SETLKW was interrupted: the lock operation shall not be done, not even later",
		     NB, kname[kind]);
	}

	/* the same for a waiter of process A (on remote: node A's FUSE_INTERRUPT) */
	for (int kind = K_POSIX; kind <= K_OFD; kind++) {
		struct wres res;
		bool done;

		TRY(r_lock(bf, RL_SETLK, F_WRLCK, 300, 10, NULL));
		s_waiter_intr_ms = 300;
		r = waiter_start(&w, kind, true, F_WRLCK, 300, 10, 0);
		s_waiter_intr_ms = 0;
		CHECK(!r, "fork: %s", en(errno));
		done = waiter_result(&w, 3000, &res);
		if (!done || res.ret >= 0 || res.err != EINTR) {
			waiter_end(&w);
			FAIL("a process on %s: its %s F_SETLKW, interrupted by a signal while %s held the lock: %s, want EINTR",
			     NA, kname[kind], NB, !done ? "not interrupted within 3 s" : res.ret ? en(res.err) : "granted");
		}
		TRY(r_lock(bf, RL_SETLK, F_UNLCK, 300, 10, NULL));
		usleep(100000);
		FREE('B', K_POSIX, F_WRLCK, 300, 10,
		     "a process on %s whose %s F_SETLKW was interrupted is still alive: the lock operation shall not be done, not even later",
		     NA, kname[kind]);
		waiter_end(&w);
	}

	/* a waiter killed while it waits leaves nothing behind */
	TRY(lk(fd, F_SETLK, F_WRLCK, 100, 10));
	b2 = TRY(r_fork(false));
	old = r_on(b2);
	b2f = TRY(r_open("f", O_RDWR, 0));
	seq = b_waits(b2f, K_POSIX, F_WRLCK, 100, 10);
	r_on(old);
	B_BLOCKED(seq, "%s holds a write lock on [100,110)", NA);
	TRY(r_kill(b2, SIGKILL));
	r_lock_wait(seq, NULL);
	TRY(lk(fd, F_SETLK, F_UNLCK, 100, 10));
	usleep(200000);
	FREE('A', K_POSIX, F_WRLCK, 100, 10, "a process on %s was killed while it waited for [100,110): no lock may turn up when the holder unlocks", NB);
	usleep(500000);
	FREE('A', K_POSIX, F_WRLCK, 100, 10, "a process on %s was killed while it waited for [100,110): no lock may turn up when the holder unlocks", NB);

	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 200, 10, NULL));
	A_WAITS(&w, K_POSIX, F_WRLCK, 200, 10, "%s holds a write lock on [200,210)", NB);
	waiter_end(&w);
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 200, 10, NULL));
	usleep(200000);
	FREE('B', K_POSIX, F_WRLCK, 200, 10, "a process on %s was killed while it waited for [200,210): no lock may turn up when the holder unlocks", NA);
	usleep(500000);
	FREE('B', K_POSIX, F_WRLCK, 200, 10, "a process on %s was killed while it waited for [200,210): no lock may turn up when the holder unlocks", NA);
	return R_PASS;
}

static int sc_restart(void)
{
	struct waiter w;
	double t0;
	long seq;
	int fd, bf, r;

	TRY(mkfile_c("f", 'x', 100));
	fd = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));
	for (int kind = K_POSIX; kind <= K_OFD; kind++) {
		TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
		seq = r_lockx_send(bf, kind == K_OFD ? RL_OFD_SETLKW : RL_SETLKW, F_WRLCK, SEEK_SET, 0, 10,
				   SAFE_MS, 200);
		if (!r_note_wait(seq, NOTE_ASLEEP, ASLEEP_MS))
			unproven(NB);
		usleep(800000);
		if (r_done(seq)) {
			r = r_lock_wait(seq, NULL);
			FAIL("%s's %s F_SETLKW returned (%s) when a signal whose handler has SA_RESTART came while %s held the lock: Linux restarts it",
			     NB, kname[kind], r ? en(errno) : "granted", NA);
		}
		t0 = now_s();
		TRY(lk(fd, F_SETLK, F_UNLCK, 0, 10));
		B_WOKEN(seq, t0, kind, F_WRLCK, 0, 10, "the holder unlocked; a SA_RESTART signal had come meanwhile");
		if (waiter_start(&w, kind, true, F_WRLCK, 0, 10, 200))
			FAIL("fork: %s", en(errno));
		waiter_until(&w, ASLEEP_MS, true);
		if (!w.asleep && !w.done)
			unproven(NA);
		usleep(800000);
		if (!waiter_blocked(&w))
			FAIL("a process on %s: %s F_SETLKW returned (%s) when a signal whose handler has SA_RESTART came while %s held the lock: Linux restarts it",
			     NA, kname[kind], w.res.ret ? en(w.res.err) : "granted", NB);
		t0 = now_s();
		TRY(r_lock(bf, kind == K_OFD ? RL_OFD_SETLK : RL_SETLK, F_UNLCK, 0, 0, NULL));
		A_WOKEN(&w, t0, kind, F_WRLCK, 0, 10, "the holder unlocked; a SA_RESTART signal had come meanwhile");
		waiter_end(&w);
		GONE('B', K_POSIX, F_WRLCK, 0, 10, "the process on %s that held [0,10) was killed", NA);
	}
	DONE();
}

static int sc_deadlock(void)
{
	struct { int r, e; } res;
	int bf, st, to[2], from[2];
	double t0;
	long seq;
	pid_t c;

	TRY(mkfile_c("f", 'd', 1000));
	bf = TRY(r_open("f", O_RDWR, 0));
	for (int up = 0; up < 2; up++) {
		const char *what = up ? "both hold a read lock on [200,210) and both upgrade it" :
			"each holds a write lock the other one waits for";
		off_t a = up ? 200 : 0, b = up ? 200 : 100;
		short ta = up ? F_RDLCK : F_WRLCK;
		struct pollfd p;
		char ch = 0;

		/* the deadlocked process on node A is a child, so this one can still act */
		TRY(pipe(to));
		TRY(pipe(from));
		fflush(NULL);
		c = fork();
		if (c == 0) {
			int fd = open("f", O_RDWR);

			(void)!write(from[1], fd >= 0 && !lk(fd, F_SETLK, ta, a, 10) ? "L" : "E", 1);
			if (read(to[0], &ch, 1) != 1)
				_exit(1);
			intr_arm(3000, 0);
			res.r = lk(fd, F_SETLKW, F_WRLCK, b, 10);
			res.e = errno;
			intr_disarm();
			(void)!write(from[1], &res, sizeof(res));
			if (read(to[0], &ch, 1) != 1)
				_exit(1);
			lk(fd, F_SETLK, F_UNLCK, 0, 0);
			for (;;)
				pause();
		}
		close(to[0]);
		close(from[1]);
		CHECK(read(from[0], &ch, 1) == 1 && ch == 'L', "a process on %s cannot lock %s", NA, rg(a, 10));
		TRY(r_lock(bf, RL_SETLK, ta, b, 10, NULL));
		seq = b_waits(bf, K_POSIX, F_WRLCK, a, 10);
		B_BLOCKED(seq, "a process on %s holds %s", NA, rg(a, 10));
		(void)!write(to[1], "G", 1);
		p = (struct pollfd){ .fd = from[0], .events = POLLIN };
		if (poll(&p, 1, 8000) <= 0) {
			kill(c, SIGKILL);
			waitpid(c, &st, 0);
			r_lock_wait(seq, NULL);
			FAIL("%s and %s %s: %s's F_SETLKW neither failed with EDEADLK nor ended when a signal came; the process had to be killed",
			     NA, NB, what, NA);
		}
		CHECK(read(from[0], &res, sizeof(res)) == sizeof(res), "no result from the process on %s", NA);
		if (!res.r) {
			kill(c, SIGKILL);
			FAIL("%s and %s %s: %s's F_SETLKW for %s was granted while %s holds a lock there",
			     NA, NB, what, NA, rg(b, 10), NB);
		}
		if (res.e == EINTR && r_done(seq)) {
			/* the lock manager broke the cycle at the older wait, B's, instead */
			long rb = r_lock_wait(seq, NULL);

			CHECK(rb, "%s and %s %s: %s's F_SETLKW for %s was granted while a process on %s holds a lock there",
			      NA, NB, what, NB, rg(a, 10), NA);
			CHECK(errno == EDEADLK, "%s and %s %s: %s's F_SETLKW failed with %s, want EDEADLK or waiting",
			      NA, NB, what, NB, en(errno));
			SOFT("%s and %s %s: %s's older wait failed with EDEADLK, not %s's F_SETLKW that closed the cycle (POSIX describes EDEADLK for the caller that would sleep)",
			     NA, NB, what, NB, NA);
			kill(c, SIGKILL);
			waitpid(c, &st, 0);
			close(to[1]);
			close(from[0]);
			TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
			continue;
		}
		if (res.e == EINTR)
			SOFT("%s and %s %s: the deadlock was not detected (EDEADLK is optional), %s slept until a signal",
			     NA, NB, what, NA);
		else if (res.e != EDEADLK)
			FAIL("%s and %s %s: %s's F_SETLKW failed with %s, want EDEADLK or waiting", NA, NB, what,
			     NA, en(res.e));
		t0 = now_s();
		(void)!write(to[1], "U", 1);
		B_WOKEN(seq, t0, K_POSIX, F_WRLCK, a, 10, "the other side of the deadlock unlocked");
		kill(c, SIGKILL);
		waitpid(c, &st, 0);
		close(to[1]);
		close(from[0]);
		TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	}
	DONE();
}

/* ------------------------------------------------------------ exec */

/*
 * A process on node A takes a write lock of kind on [s,+l) and execs a probe
 * that keeps running.  cloexec 1: the locking descriptor has FD_CLOEXEC;
 * 2: another descriptor of the file has it.  Returns once the exec is done.
 */
static int exec_holder(struct waiter *w, int kind, int cloexec, off_t s, off_t l)
{
	struct pollfd p;
	int pfd[2];
	char c = 0;

	if (pipe(pfd))
		return -1;
	fflush(NULL);
	w->pid = fork();
	if (w->pid < 0)
		return -1;
	if (w->pid == 0) {
		int fd, hi;

		if (pfd[1] != 3) {
			dup2(pfd[1], 3);
			close(pfd[1]);
		}
		close_range(4, ~0U, 0);
		fd = open(P, O_RDWR);
		hi = fcntl(fd, F_DUPFD, 10);
		close(fd);
		if (hi < 0 || do_lock(hi, kind, false, F_WRLCK, s, l))
			_exit(1);
		if (cloexec == 1)
			fcntl(hi, F_SETFD, FD_CLOEXEC);
		if (cloexec == 2 && open(P, O_RDONLY | O_CLOEXEC) < 0)
			_exit(1);
		execl(g_self, g_self, "--probe", "0", "60000", (char *)NULL);
		_exit(127);
	}
	close(pfd[1]);
	w->fd = pfd[0];
	p = (struct pollfd){ .fd = pfd[0], .events = POLLIN };
	if (poll(&p, 1, 5000) <= 0 || read(pfd[0], &c, 1) != 1 || c != 'R') {
		waiter_end(w);
		errno = EIO;
		return -1;
	}
	return 0;
}

static int sc_exec(void)
{
	struct waiter w;
	struct flock g;
	ssize_t n = readlink("/proc/self/exe", g_self, sizeof(g_self) - 1);
	int bf;

	if (n <= 0)
		SKIP("readlink /proc/self/exe: %s", en(errno));
	g_self[n] = 0;
	TRY(mkfile_c("f", 'e', 100));
	bf = TRY(r_open("f", O_RDWR, 0));
	if (exec_holder(&w, K_POSIX, 0, 0, 10))
		FAIL("a process on %s could not lock [0,10) and exec %s", NA, g_self);
	HELD('B', K_POSIX, F_WRLCK, 0, 10, "a process on %s locked [0,10) and exec'd: locks no close() removed stay unchanged across exec", NA);
	if (g_local) {
		TRY(r_lock(bf, RL_GETLK, F_WRLCK, 0, 10, &g));
		CHECK(g.l_pid == w.pid, "F_GETLK after the holder exec'd: l_pid %d, want %d (exec keeps the process ID)",
		      g.l_pid, w.pid);
	}
	waiter_end(&w);
	GONE('B', K_POSIX, F_WRLCK, 0, 10, "the exec'd process that held [0,10) was killed");
	if (exec_holder(&w, K_POSIX, 1, 0, 10))
		FAIL("a process on %s could not lock [0,10) and exec %s", NA, g_self);
	FREE('B', K_POSIX, F_WRLCK, 0, 10, "the locking descriptor had FD_CLOEXEC: exec closed it, and that close removes the process's locks on the file");
	waiter_end(&w);
	if (exec_holder(&w, K_POSIX, 2, 0, 10))
		FAIL("a process on %s could not lock [0,10) and exec %s", NA, g_self);
	FREE('B', K_POSIX, F_WRLCK, 0, 10, "exec closed another descriptor of the file (FD_CLOEXEC): that removes all the process's locks on the file, also those set through the descriptor that stays open");
	waiter_end(&w);
	if (exec_holder(&w, K_OFD, 0, 0, 10))
		FAIL("a process on %s could not take an OFD lock on [0,10) and exec %s", NA, g_self);
	HELD('B', K_OFD, F_WRLCK, 0, 10, "a process on %s set an OFD lock and exec'd, keeping the descriptor", NA);
	waiter_end(&w);
	GONE('B', K_OFD, F_WRLCK, 0, 10, "the exec'd process that had the only descriptor of the OFD lock was killed");
	if (exec_holder(&w, K_OFD, 1, 0, 10))
		FAIL("a process on %s could not take an OFD lock on [0,10) and exec %s", NA, g_self);
	GONE('B', K_OFD, F_WRLCK, 0, 10, "exec closed the only descriptor (FD_CLOEXEC) of the open file description that holds the OFD lock");
	waiter_end(&w);
	return R_PASS;
}

/* ------------------------------------------------------------ OFD locks */

static int sc_ofd_life(void)
{
	int fd1, fd2, fd3, bf, bo, bo2, b2, r, st, pfd[2];
	char ch;
	pid_t c;

	TRY(mkfile_c("f", 'O', 1000));
	fd1 = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));

	/* conflicts with other open file descriptions and with process-owned locks */
	TRY(ofd(fd1, F_OFD_SETLK, F_WRLCK, 0, 10));
	r = r_lock(bf, RL_OFD_SETLK, F_WRLCK, 0, 10, NULL);
	CHECK(r < 0 && errno == EAGAIN,
	      "%s's F_OFD_SETLK on [0,10), held by %s's OFD lock: %s, want EAGAIN (POSIX gives F_OFD_SETLK no other error for a conflict)",
	      NB, NA, r ? en(errno) : "granted");
	r = r_lock(bf, RL_SETLK, F_WRLCK, 0, 10, NULL);
	CHECK(r < 0 && busy(errno), "%s's process-owned lock on [0,10), held by %s's OFD lock: %s", NB, NA,
	      r ? en(errno) : "granted");
	TRY(r_lock(bf, RL_OFD_SETLK, F_RDLCK, 20, 10, NULL));
	TRY(ofd(fd1, F_OFD_SETLK, F_RDLCK, 20, 10));
	r = ofd(fd1, F_OFD_SETLK, F_WRLCK, 20, 10);
	CHECK(r < 0 && errno == EAGAIN, "%s's upgrade of its OFD read lock on [20,30): %s, but %s holds an OFD read lock there",
	      NA, r ? en(errno) : "granted", NB);
	TRY(r_lock(bf, RL_OFD_SETLK, F_UNLCK, 20, 10, NULL));
	HELD('B', K_OFD, F_WRLCK, 20, 1, "%s's OFD read lock on [20,30) must survive its failed upgrade", NA);
	fd2 = TRY(open("f", O_RDWR));
	TRY(lk(fd2, F_SETLK, F_WRLCK, 40, 10));
	r = ofd(fd1, F_OFD_SETLK, F_WRLCK, 40, 10);
	CHECK(r < 0 && errno == EAGAIN,
	      "%s's OFD lock on [40,50): %s, but %s itself holds a process-owned write lock there (an OFD lock conflicts with every process's locks, the caller's too)",
	      NA, r ? en(errno) : "granted", NA);
	TRY(lk(fd2, F_SETLK, F_UNLCK, 40, 10));
	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 60, 10, NULL));
	r = ofd(fd1, F_OFD_SETLK, F_WRLCK, 60, 10);
	CHECK(r < 0 && errno == EAGAIN, "%s's OFD lock on [60,70): %s, but %s holds a process-owned write lock there",
	      NA, r ? en(errno) : "granted", NB);
	TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));

	/* the lock belongs to the open file description: dup() and fork() share it */
	fd3 = TRY(dup(fd1));
	close(fd1);
	HELD('B', K_OFD, F_WRLCK, 0, 10, "%s closed one of two dup()ed descriptors: the open file description and its OFD lock stay", NA);
	TRY(pipe(pfd));
	fflush(NULL);
	c = fork();
	if (c == 0) {
		(void)!write(pfd[1], "F", 1);
		for (;;)
			pause();
	}
	close(pfd[1]);
	CHECK(read(pfd[0], &ch, 1) == 1, "the child of %s did not start", NA);
	close(fd3);
	HELD('B', K_OFD, F_WRLCK, 0, 10, "%s closed its last descriptor, but a child it forked still has the open file description: the OFD lock stays", NA);
	kill(c, SIGKILL);
	waitpid(c, &st, 0);
	GONE('B', K_OFD, F_WRLCK, 0, 10, "the child of %s with the last descriptor of the open file description was killed: its OFD lock must be gone", NA);

	/* the last close() removes the lock before it returns (xfstests generic/478) */
	RACE(true, K_OFD, 50);
	RACE(false, K_OFD, 50);

	/* the same with process B's descriptors */
	bo = TRY(r_open("f", O_RDWR, 0));
	TRY(r_lock(bo, RL_OFD_SETLK, F_WRLCK, 300, 10, NULL));
	bo2 = TRY(r_dup(bo));
	TRY(r_close(bo));
	HELD('A', K_OFD, F_WRLCK, 300, 1, "%s closed one of two dup()ed descriptors: its OFD lock stays", NB);
	b2 = TRY(r_fork(true));
	TRY(r_close(bo2));
	HELD('A', K_OFD, F_WRLCK, 300, 1, "%s closed its last descriptor, but its child still has the open file description: the OFD lock stays", NB);
	TRY(r_kill(b2, SIGKILL));
	GONE('A', K_OFD, F_WRLCK, 300, 10, "the child of %s with the last descriptor of the open file description was killed: its OFD lock must be gone", NB);
	return R_PASS;
}

/* ------------------------------------------------------------ close() */

static int sc_close_now(void)
{
	int fd, fg, d, bf, bg, misses = 0, st;
	pid_t c;

	TRY(mkfile_c("f", 'c', 1000));
	TRY(link("f", "g"));
	RACE(true, K_POSIX, 50);
	RACE(false, K_POSIX, 50);

	/* process exit */
	bf = TRY(r_open("f", O_RDWR, 0));
	for (int i = 0; i < 20; i++) {
		bool first = true;
		int pfd[2], r;
		double t0;
		char ch;

		TRY(pipe(pfd));
		fflush(NULL);
		c = fork();
		if (c == 0) {
			int f = open("f", O_RDWR);

			close(pfd[0]);
			if (f < 0 || lk(f, F_SETLK, F_WRLCK, 100, 10))
				_exit(1);
			(void)!write(pfd[1], "L", 1);
			pause();
			_exit(0);
		}
		close(pfd[1]);
		r = read(pfd[0], &ch, 1);
		close(pfd[0]);
		if (r != 1) {
			waitpid(c, &st, 0);
			FAIL("a process on %s cannot lock [100,110)", NA);
		}
		r = r_lock(bf, RL_SETLK, F_WRLCK, 100, 10, NULL);
		if (!r || !busy(errno)) {
			kill(c, SIGKILL);
			waitpid(c, &st, 0);
			FAIL("%s's write lock on [100,110): %s, but a process on %s holds it",
			     NB, r ? en(errno) : "granted", NA);
		}
		kill(c, SIGTERM);
		waitpid(c, &st, 0);
		for (t0 = now_s(); r_lock(bf, RL_SETLK, F_WRLCK, 100, 10, NULL); usleep(10000)) {
			CHECK(busy(errno), "%s: %s", NB, en(errno));
			CHECK(now_s() - t0 < 3, "%s still finds the lock of an exited process on %s 3 s later", NB, NA);
			misses += first;
			first = false;
		}
		TRY(r_lock(bf, RL_SETLK, F_UNLCK, 0, 0, NULL));
	}
	CHECK(!misses, "%s found the lock of a process on %s that had been reaped still held, %d times in 20", NB, NA, misses);

	/* any descriptor of the file: another name, a dup() */
	fd = TRY(open("f", O_RDWR));
	fg = TRY(open("g", O_RDONLY));
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
	HELD('B', K_POSIX, F_WRLCK, 0, 10, "%s holds a write lock on [0,10)", NA);
	close(fg);
	GONE('B', K_POSIX, F_WRLCK, 0, 10, "%s closed a descriptor of the same file opened by its other name (a hard link)", NA);
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
	d = TRY(dup(fd));
	HELD('B', K_POSIX, F_WRLCK, 0, 10, "%s holds a write lock on [0,10)", NA);
	close(d);
	GONE('B', K_POSIX, F_WRLCK, 0, 10, "%s closed a dup() of the locking descriptor", NA);
	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 200, 10, NULL));
	bg = TRY(r_open("g", O_RDONLY, 0));
	HELD('A', K_POSIX, F_WRLCK, 200, 10, "%s holds a write lock on [200,210)", NB);
	TRY(r_close(bg));
	GONE('A', K_POSIX, F_WRLCK, 200, 10, "%s closed a descriptor of the same file opened by its other name (a hard link)", NB);
	TRY(r_lock(bf, RL_SETLK, F_WRLCK, 200, 10, NULL));
	bg = TRY(r_dup(bf));
	HELD('A', K_POSIX, F_WRLCK, 200, 10, "%s holds a write lock on [200,210)", NB);
	TRY(r_close(bg));
	GONE('A', K_POSIX, F_WRLCK, 200, 10, "%s closed a dup() of the locking descriptor", NB);

	/* an implicit close, by dup2() onto a descriptor of the file, counts too (XSH 2.9.7) */
	{
		int pp[2];

		TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
		fg = TRY(open("g", O_RDONLY));
		TRY(pipe(pp));
		HELD('B', K_POSIX, F_WRLCK, 0, 10, "%s holds a write lock on [0,10)", NA);
		TRY(dup2(pp[0], fg));
		GONE('B', K_POSIX, F_WRLCK, 0, 10,
		     "%s's dup2() onto a descriptor of the file closed it, which removes the process's locks on the file", NA);
		close(pp[0]);
		close(pp[1]);
		close(fg);
	}
	return R_PASS;
}

/* ------------------------------------------------------------ names */

static int sc_names(void)
{
	int fd, bg, bh, r;

	TRY(mkfile_c("f", 'n', 100));
	TRY(link("f", "g"));
	fd = TRY(open("f", O_RDWR));
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
	bg = TRY(r_open("g", O_RDWR, 0));
	r = r_lock(bg, RL_SETLK, F_WRLCK, 0, 10, NULL);
	CHECK(r < 0 && busy(errno), "%s opened the file by its other name (a hard link) and got [0,10) (%s): locks belong to the file, not to a name",
	      NB, r ? en(errno) : "granted");
	TRY(r_rename("f", "h"));
	bh = TRY(r_open("h", O_RDWR, 0));
	r = r_lock(bh, RL_SETLK, F_WRLCK, 0, 10, NULL);
	CHECK(r < 0 && busy(errno), "%s renamed the file and opened it by its new name: it got [0,10) (%s), which %s holds",
	      NB, r ? en(errno) : "granted", NA);
	P = "h";
	HELD('A', K_POSIX, F_WRLCK, 0, 10, "a process on %s opened the file by the name %s gave it", NA, NB);
	TRY(r_unlink("g"));
	TRY(r_unlink("h"));
	r = r_lock(bh, RL_SETLK, F_WRLCK, 0, 10, NULL);
	CHECK(r < 0 && busy(errno), "%s removed both names of the file: through its open descriptor it got [0,10) (%s), which %s holds",
	      NB, r ? en(errno) : "granted", NA);
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 10));
	CHECK(r_lock(bh, RL_SETLK, F_WRLCK, 0, 10, NULL) == 0, "%s cannot lock the unlinked file after %s unlocked: %s",
	      NB, NA, en(errno));
	r = lk(fd, F_SETLK, F_WRLCK, 0, 10);
	CHECK(r < 0 && busy(errno), "%s locked the unlinked file (%s) over %s's lock", NA, r ? en(errno) : "granted", NB);
	return R_PASS;
}

/* ------------------------------------------------------------ many locks */

/* lock i of *n failed: ENOLCK (a system limit, which POSIX allows) shortens the run */
static int many_limit(int *n, int i, const char *who)
{
	if (errno != ENOLCK || !i) {
		setmsg("%s's lock %d of %d: %s", who, i, *n, en(errno));
		return -1;
	}
	SOFT("%s reached the system's lock limit after %d locks (ENOLCK)", who, i);
	*n = i;
	return 0;
}

static int sc_many(void)
{
	int n = 500;
	struct flock g;
	double t0, dt;
	int fd, fo, bf;

	TRY(mkfile_c("f", 'm', 100));
	fd = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));
	t0 = now_s();
	for (int i = 0; i < n; i++)
		if (lk(fd, F_SETLK, i & 1 ? F_RDLCK : F_WRLCK, i * 20, 10)) {
			if (many_limit(&n, i, NA))
				return R_FAIL;
			break;
		}
	dt = now_s() - t0;
	for (int k = 0; k < 40; k++) {
		int i = rnd() % n;
		short t = i & 1 ? F_RDLCK : F_WRLCK;

		TRY(r_lock(bf, RL_GETLK, F_WRLCK, i * 20, 20, &g));
		CHECK(g.l_type == t && g.l_start == i * 20 && g.l_len == 10,
		      "%s's F_GETLK on %s among %d locks of %s: %s %s, want the %s lock %s", NB, rg(i * 20, 20), n,
		      NA, tn(g.l_type), rg(g.l_start, g.l_len), tn(t), rg(i * 20, 10));
		CHECK(r_lock(bf, RL_SETLK, F_WRLCK, i * 20 + 10, 10, NULL) == 0,
		      "%s cannot lock the gap %s between %s's locks: %s", NB, rg(i * 20 + 10, 10), NA, en(errno));
		TRY(r_lock(bf, RL_SETLK, F_UNLCK, i * 20 + 10, 10, NULL));
	}
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));
	TRY(r_lock(bf, RL_GETLK, F_WRLCK, 0, 0, &g));
	CHECK(g.l_type == F_UNLCK, "%s unlocked the whole file in one call, but %s still finds a %s lock %s",
	      NA, NB, tn(g.l_type), rg(g.l_start, g.l_len));

	for (int i = 0; i < n; i++)
		if (r_lock(bf, RL_SETLK, F_RDLCK, i * 20 + 5, 10, NULL)) {
			if (many_limit(&n, i, NB))
				return R_FAIL;
			break;
		}
	for (int k = 0; k < 40; k++) {
		int i = rnd() % n;

		TRY(lk_get(fd, F_WRLCK, i * 20, 20, &g));
		CHECK(g.l_type == F_RDLCK && g.l_start == i * 20 + 5 && g.l_len == 10,
		      "%s's F_GETLK on %s among %d locks of %s: %s %s, want the read lock %s", NA,
		      rg(i * 20, 20), n, NB, tn(g.l_type), rg(g.l_start, g.l_len), rg(i * 20 + 5, 10));
	}
	TRY(r_close(bf));
	TRY(lk_get(fd, F_WRLCK, 0, 0, &g));
	CHECK(g.l_type == F_UNLCK, "%s closed its descriptor, which releases all its %d locks, but %s finds a %s lock %s",
	      NB, n, NA, tn(g.l_type), rg(g.l_start, g.l_len));

	fo = TRY(open("f", O_RDWR));
	for (int i = 0; i < n; i++)
		if (ofd(fo, F_OFD_SETLK, F_WRLCK, i * 20, 10)) {
			if (many_limit(&n, i, NA))
				return R_FAIL;
			break;
		}
	bf = TRY(r_open("f", O_RDWR, 0));
	for (int k = 0; k < 20; k++) {
		int i = rnd() % n;

		TRY(r_lock(bf, RL_GETLK, F_WRLCK, i * 20, 20, &g));
		CHECK(g.l_type == F_WRLCK && g.l_start == i * 20 && g.l_len == 10,
		      "%s's F_GETLK on %s among %d OFD locks of %s: %s %s, want the OFD write lock %s",
		      NB, rg(i * 20, 20), n, NA, tn(g.l_type), rg(g.l_start, g.l_len), rg(i * 20, 10));
		if (!k)
			LATE(g.l_pid == -1, "%s's F_GETLK reports l_pid %d for %s's OFD lock, want -1",
			     NB, g.l_pid, NA);
	}
	close(fo);
	TRY(r_lock(bf, RL_GETLK, F_WRLCK, 0, 0, &g));
	CHECK(g.l_type == F_UNLCK, "%s closed the only descriptor of the open file description with %d OFD locks, but %s still finds a %s lock %s",
	      NA, n, NB, tn(g.l_type), rg(g.l_start, g.l_len));
	if (dt > 10)
		SOFT("setting %d locks took %.1f s", n, dt);
	DONE();
}

/* ------------------------------------------------------------ random operations against a model */

#define MU 24	/* units 0..MU-1 are bytes 0..MU-1, unit MU is [MU,inf) */

struct model {
	unsigned char st[2][MU + 1];	/* owner A, B; per unit 0 free, 1 read, 2 write */
	bool ofd[2];			/* the owner's locks are OFD-owned */
	int fa, fb;
	pid_t pid[2];
	char hist[24][96];
	long nh;
	bool pid_noted;
	int eacces;			/* OFD conflicts reported with EACCES */
};

static short m_type(int v)
{
	return v == 1 ? F_RDLCK : v == 2 ? F_WRLCK : F_UNLCK;
}

static int m_fail(struct model *m)
{
	addmsg("seed %u (-s to repeat); the last operations:", g_seed);
	for (long i = m->nh > 24 ? m->nh - 24 : 0; i < m->nh; i++)
		addmsg("%ld %s", i, m->hist[i % 24]);
	return R_FAIL;
}

#define MCHECK(c, ...) do { if (!(c)) { setmsg(__VA_ARGS__); return m_fail(m); } } while (0)

/* every unit as seen from each side: F_GETLK / F_OFD_GETLK report the other owner's locks */
static int m_verify(struct model *m)
{
	for (int side = 0; side < 2; side++) {
		int o = !side;
		const char *who = side ? NB : NA;

		for (int u = 0; u <= MU + 1; u++) {
			int unit = u > MU ? MU : u, want = m->st[o][unit];
			off_t s = u > MU ? TAIL : u, e;
			struct flock g = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = s, .l_len = 1 };
			int r;

			if (side)
				r = r_lock(m->fb, m->ofd[1] ? RL_OFD_GETLK : RL_GETLK, F_WRLCK, s, 1, &g);
			else
				r = fcntl(m->fa, m->ofd[0] ? F_OFD_GETLK : F_GETLK, &g);
			MCHECK(!r, "%s's %s at %lld: %s", who, m->ofd[side] ? "F_OFD_GETLK" : "F_GETLK", (long long)s,
			       en(errno));
			if (!want) {
				MCHECK(g.l_type == F_UNLCK, "%s's F_GETLK at %lld reports a %s lock %s, but the other owner holds nothing there",
				       who, (long long)s, tn(g.l_type), rg(g.l_start, g.l_len));
				continue;
			}
			e = g.l_len ? g.l_start + g.l_len : OFFMAX;
			MCHECK(g.l_type == m_type(want) && g.l_start <= s && s < e,
			       "%s's F_GETLK at %lld reports %s %s, want a %s lock that covers it", who, (long long)s,
			       tn(g.l_type), rg(g.l_start, g.l_len), tn(m_type(want)));
			for (off_t v = g.l_start; v < MU && v < e; v++)
				MCHECK(m->st[o][v] == want, "%s's F_GETLK at %lld reports %s %s, but byte %lld is %s",
				       who, (long long)s, tn(g.l_type), rg(g.l_start, g.l_len), (long long)v,
				       m->st[o][v] ? tn(m_type(m->st[o][v])) : "not locked");
			if (e > MU)
				MCHECK(m->st[o][MU] == want, "%s's F_GETLK at %lld reports %s %s, but [%d,inf) is %s", who,
				       (long long)s, tn(g.l_type), rg(g.l_start, g.l_len), MU,
				       m->st[o][MU] ? tn(m_type(m->st[o][MU])) : "not locked");
			if (!m->pid_noted && g.l_pid != (m->ofd[o] ? -1 : m->pid[o]) && (m->ofd[o] || g_local)) {
				m->pid_noted = true;
				late("%s's %s at %lld reports l_pid %d for the other owner's %s lock, want %d", who,
				     m->ofd[side] ? "F_OFD_GETLK" : "F_GETLK", (long long)s, g.l_pid,
				     m->ofd[o] ? "OFD" : "process-owned", m->ofd[o] ? -1 : m->pid[o]);
			}
		}
	}
	return R_PASS;
}

static int sc_model(void)
{
	static const bool var[4][2] = { { 0, 0 }, { 1, 1 }, { 1, 0 }, { 0, 1 } };
	struct model mm = { 0 }, *m = &mm;
	long ops = g_fsx_ops < 200 ? 200 : g_fsx_ops;

	TRY(mkfile_c("f", 'z', MU));
	m->fa = TRY(open("f", O_RDWR));
	m->fb = TRY(r_open("f", O_RDWR, 0));
	m->pid[0] = getpid();
	m->pid[1] = TRY(r_getpid());
	for (int v = 0; v < 4; v++) {
		m->ofd[0] = var[v][0];
		m->ofd[1] = var[v][1];
		TRY(lk(m->fa, F_SETLK, F_UNLCK, 0, 0));
		TRY(ofd(m->fa, F_OFD_SETLK, F_UNLCK, 0, 0));
		TRY(r_lock(m->fb, RL_SETLK, F_UNLCK, 0, 0, NULL));
		TRY(r_lock(m->fb, RL_OFD_SETLK, F_UNLCK, 0, 0, NULL));
		memset(m->st, 0, sizeof(m->st));
		snprintf(m->hist[m->nh++ % 24], 96, "-- %s owns %s locks, %s owns %s locks --", NA,
			 m->ofd[0] ? "OFD" : "process", NB, m->ofd[1] ? "OFD" : "process");
		for (long i = 0; i < ops / 4; i++) {
			int who = rnd() & 1, pick = rnd() % 100, lo, hi, r, e;
			short t = pick < 35 ? F_RDLCK : pick < 70 ? F_WRLCK : F_UNLCK;
			off_t s = rnd() % MU, l = rnd() % 4 ? 1 + rnd() % (MU - s < 8 ? MU - s : 8) : 0;
			bool conflict = false;

			lo = s;
			hi = l ? s + l - 1 : MU;
			for (int u = lo; t != F_UNLCK && u <= hi; u++) {
				int x = m->st[!who][u];

				conflict |= x == 2 || (x == 1 && t == F_WRLCK);
			}
			if (who)
				r = r_lock(m->fb, m->ofd[1] ? RL_OFD_SETLK : RL_SETLK, t, s, l, NULL);
			else
				r = m->ofd[0] ? ofd(m->fa, F_OFD_SETLK, t, s, l) : lk(m->fa, F_SETLK, t, s, l);
			e = errno;
			snprintf(m->hist[m->nh++ % 24], 96, "%s %s %s -> %s", who ? NB : NA, tn(t), rg(s, l),
				 r ? en(e) : "ok");
			if (conflict)
				MCHECK(r < 0 && busy(e), "%s's %s lock on %s: %s, but the other owner's locks there conflict",
				       who ? NB : NA, tn(t), rg(s, l), r ? en(e) : "granted");
			else
				MCHECK(!r, "%s's %s lock on %s failed with %s, but nothing there conflicts", who ? NB : NA,
				       tn(t), rg(s, l), en(e));
			if (conflict && e == EACCES && m->ofd[who] && !m->eacces++)
				SOFT("F_OFD_SETLK reported a conflict with EACCES; POSIX gives only EAGAIN (lock.ofd_life fails it)");
			if (!r)
				for (int u = lo; u <= hi; u++)
					m->st[who][u] = t == F_RDLCK ? 1 : t == F_WRLCK ? 2 : 0;
			if (i % 8 == 7 && m_verify(m))
				return R_FAIL;
		}
		if (m_verify(m))
			return R_FAIL;
	}
	return R_PASS;
}

/* ------------------------------------------------------------ counters */

static bool either_running(void *p)
{
	long *s = p;

	return r_running(&s[0]) || r_running(&s[1]);
}

/*
 * two processes on each side increment a counter under kind locks (0 fcntl,
 * 1 flock, 2 OFD); this process goes on until both of B's are done
 */
static int count4(int kind)
{
	static const char *const kn[] = { "fcntl", "flock", "OFD" };
	const long N = 100;
	char b[17] = { 0 };
	long s1, s2, la, v, r, busy, bbusy = 0, ss[2];
	int64_t bv[16];
	int b2, old, st;
	pid_t c;

	TRY(mkfile("ctr", "0               ", 16));
	b2 = TRY(r_fork(false));
	old = r_on(b2);
	s2 = r_counter_loop_send("ctr", N, kind);
	r_on(old);
	s1 = r_counter_loop_send("ctr", N, kind);
	CHECK(s1 >= 0 && s2 >= 0, "send: %s", en(errno));
	fflush(NULL);
	c = fork();
	if (c == 0)
		_exit(counter_loop("ctr", N, kind) == N ? 0 : 1);
	ss[0] = s1;
	ss[1] = s2;
	la = counter_run("ctr", N, kind, either_running, ss, &busy);
	waitpid(c, &st, 0);
	CHECK(la >= N, "%s's %s loop: %s", NA, kn[kind], loop_err(la));
	CHECK(WIFEXITED(st) && !WEXITSTATUS(st), "the second process on %s failed its %s loop", NA, kn[kind]);
	r = r_wait(s1, bv);
	CHECK(r == N, "%s's %s loop: %s", NB, kn[kind], loop_err(r));
	bbusy += bv[0];
	r = r_wait(s2, bv);
	CHECK(r == N, "the second process on %s failed its %s loop: %s", NB, kn[kind], loop_err(r));
	bbusy += bv[0];
	TRY(r_kill(b2, SIGKILL));
	CHECK(readfile("ctr", b, 16) == 16, "read counter");
	v = strtol(b, NULL, 10);
	CHECK(v == la + 3 * N, "the counter is %ld after %ld %s-locked increments by one process on %s and %ld by each of the other three (one on %s, two on %s), want %ld: lost updates",
	      v, la, kn[kind], NA, N, NA, NB, la + 3 * N);
	if (!busy && !bbusy)
		SOFT("%s: the processes on %s never found the lock held, nor did this one on %s: the loops did not contend",
		     kn[kind], NB, NA);
	return R_PASS;
}

static int sc_counters(void)
{
	if (count4(0))
		return R_FAIL;
	return count4(2);
}

/* ------------------------------------------------------------ flock() */

static int sc_flock_rules(void)
{
	struct waiter w;
	double t0;
	long seq;
	int fd, f2, d, bf, bro, b2, old, r, st;
	pid_t c;

	TRY(mkfile_c("f", 'F', 100));
	fd = TRY(open("f", O_RDWR));
	bf = TRY(r_open("f", O_RDWR, 0));
	EXPECT_ERR(flock(fd, 0), EINVAL);
	EXPECT_ERR(flock(fd, LOCK_SH | LOCK_EX), EINVAL);

	/* a wait ends with LOCK_UN, the last close, the holder's exit */
	TRY(flock(fd, LOCK_EX));
	seq = b_waits(bf, K_FLOCK, F_WRLCK, 0, 0);
	B_BLOCKED(seq, "%s holds LOCK_EX", NA);
	t0 = now_s();
	TRY(flock(fd, LOCK_UN));
	B_WOKEN(seq, t0, K_FLOCK, F_WRLCK, 0, 0, "the holder did LOCK_UN");
	TRY(r_flock(bf, LOCK_UN));
	f2 = TRY(open("f", O_RDWR));
	TRY(flock(f2, LOCK_EX));
	d = TRY(dup(f2));
	seq = b_waits(bf, K_FLOCK, F_WRLCK, 0, 0);
	B_BLOCKED(seq, "%s holds LOCK_EX", NA);
	close(f2);
	B_STILL(seq, "%s closed one of two dup()ed descriptors of the locked open file description", NA);
	t0 = now_s();
	close(d);
	B_WOKEN(seq, t0, K_FLOCK, F_WRLCK, 0, 0, "the holder closed the last descriptor of the open file description");
	TRY(r_flock(bf, LOCK_UN));
	A_HOLD(&w, K_FLOCK, F_WRLCK, 0, 0);
	seq = b_waits(bf, K_FLOCK, F_WRLCK, 0, 0);
	B_BLOCKED(seq, "a process on %s holds LOCK_EX", NA);
	t0 = now_s();
	waiter_end(&w);
	B_WOKEN(seq, t0, K_FLOCK, F_WRLCK, 0, 0, "the holding process was killed");
	TRY(r_flock(bf, LOCK_UN));
	TRY(r_flock(bf, LOCK_EX));
	A_WAITS(&w, K_FLOCK, F_WRLCK, 0, 0, "%s holds LOCK_EX", NB);
	t0 = now_s();
	TRY(r_flock(bf, LOCK_UN));
	A_WOKEN(&w, t0, K_FLOCK, F_WRLCK, 0, 0, "the holder did LOCK_UN");
	waiter_end(&w);
	GONE('B', K_FLOCK, F_WRLCK, 0, 0, "the process on %s that held LOCK_EX was killed", NA);

	/* the lock belongs to the open file description: a child can release it */
	TRY(r_flock(bf, LOCK_EX));
	b2 = TRY(r_fork(true));
	old = r_on(b2);
	TRY(r_flock(bf, LOCK_UN));
	r_on(old);
	FREE('A', K_FLOCK, F_WRLCK, 0, 0, "a child of %s did LOCK_UN through its inherited descriptor: flock() locks belong to the open file description, so %s's LOCK_EX is gone", NB, NB);
	TRY(r_kill(b2, SIGKILL));
	TRY(flock(fd, LOCK_EX));
	fflush(NULL);
	c = fork();
	if (c == 0)
		_exit(flock(fd, LOCK_UN) ? 1 : 0);
	waitpid(c, &st, 0);
	FREE('B', K_FLOCK, F_WRLCK, 0, 0, "a child of %s did LOCK_UN through its inherited descriptor", NA);

	/* shared locks */
	TRY(flock(fd, LOCK_SH));
	CHECK(r_flock(bf, LOCK_SH | LOCK_NB) == 0, "%s cannot share %s's LOCK_SH: %s", NB, NA, en(errno));
	HELD('A', K_FLOCK, F_WRLCK, 0, 0, "%s and %s hold LOCK_SH", NA, NB);
	FREE('A', K_FLOCK, F_RDLCK, 0, 0, "%s and %s hold LOCK_SH, which a third may share", NA, NB);
	TRY(flock(fd, LOCK_UN));
	HELD('A', K_FLOCK, F_WRLCK, 0, 0, "%s still holds LOCK_SH", NB);
	TRY(r_flock(bf, LOCK_UN));

	/* independent of fcntl() and OFD locks */
	TRY(flock(fd, LOCK_EX));
	for (int k = 0; k < 2; k++) {
		r = r_lock(bf, k ? RL_OFD_SETLK : RL_SETLK, F_WRLCK, 0, 0, NULL);
		if (r && busy(errno))
			SOFT("%s cannot take an %s write lock while %s holds flock() LOCK_EX: the two kinds interact (as on NFS); on Linux they are independent",
			     NB, k ? "OFD" : "fcntl()", NA);
		else if (r)
			FAIL("%s's %s write lock: %s", NB, k ? "OFD" : "fcntl()", en(errno));
		else
			TRY(r_lock(bf, k ? RL_OFD_SETLK : RL_SETLK, F_UNLCK, 0, 0, NULL));
	}
	TRY(flock(fd, LOCK_UN));
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 0));
	r = r_flock(bf, LOCK_EX | LOCK_NB);
	if (r && errno == EWOULDBLOCK)
		SOFT("%s cannot take flock() LOCK_EX while %s holds an fcntl() write lock: the two kinds interact (as on NFS); on Linux they are independent",
		     NB, NA);
	else if (r)
		FAIL("%s's flock(LOCK_EX): %s", NB, en(errno));
	else
		TRY(r_flock(bf, LOCK_UN));
	TRY(lk(fd, F_SETLK, F_UNLCK, 0, 0));

	/* gone with the last descriptor, before close() returns */
	RACE(true, K_FLOCK, 50);
	RACE(false, K_FLOCK, 50);

	/* a signal ends the wait, without the lock */
	TRY(flock(fd, LOCK_EX));
	t0 = now_s();
	seq = r_flock_send(bf, LOCK_EX, 300);
	while (!r_done(seq) && now_s() - t0 < 3)
		usleep(10000);
	if (!r_done(seq)) {
		TRY(flock(fd, LOCK_UN));
		r = r_wait(seq, NULL);
		FAIL("%s's flock(LOCK_EX) was not interrupted by a signal within 3 s: it returned (%s) only after %s unlocked",
		     NB, r ? en(errno) : "granted", NA);
	}
	r = r_wait(seq, NULL);
	CHECK(r < 0 && errno == EINTR, "%s's flock(LOCK_EX), interrupted by a signal while %s held LOCK_EX: %s, want EINTR",
	      NB, NA, r ? en(errno) : "granted");
	TRY(flock(fd, LOCK_UN));
	usleep(100000);
	FREE('A', K_FLOCK, F_WRLCK, 0, 0, "%s's interrupted flock() must not take the lock later", NB);

	/* any open mode will do */
	bro = TRY(r_open("f", O_RDONLY, 0));
	CHECK(r_flock(bro, LOCK_EX | LOCK_NB) == 0,
	      "%s cannot take LOCK_EX through a read-only descriptor: %s (flock() does not depend on the open mode)",
	      NB, en(errno));
	TRY(r_flock(bro, LOCK_UN));
	if (count4(1))
		return R_FAIL;
	DONE();
}

BOTH(range)
BOTH(replace)
BOTH(getlk)
BOTH(owners)
BOTH(wake)
BOTH(readers)
BOTH(eintr)
BOTH(restart)
BOTH(deadlock)
BOTH(exec)
BOTH(ofd_life)
BOTH(close_now)
BOTH(names)
BOTH(many)
BOTH(model)
BOTH(counters)
BOTH(flock_rules)

/* ------------------------------------------------------------ single node only */

static int t_lock_errors(void)
{
	struct flock fl;
	int ro, wo, rw, c;

	NA = "this node";

	TRY(mkfile_c("f", 'E', 100));
	ro = TRY(open("f", O_RDONLY));
	wo = TRY(open("f", O_WRONLY));
	rw = TRY(open("f", O_RDWR));
	/* [EBADF] */
	EXPECT_ERR(lk(ro, F_SETLK, F_WRLCK, 0, 10), EBADF);
	EXPECT_ERR(lk(ro, F_SETLKW, F_WRLCK, 0, 10), EBADF);
	EXPECT_ERR(lk(wo, F_SETLK, F_RDLCK, 0, 10), EBADF);
	EXPECT_ERR(ofd(ro, F_OFD_SETLK, F_WRLCK, 0, 10), EBADF);
	EXPECT_ERR(ofd(ro, F_OFD_SETLKW, F_WRLCK, 0, 10), EBADF);
	EXPECT_ERR(ofd(wo, F_OFD_SETLK, F_RDLCK, 0, 10), EBADF);
	TRY(lk(ro, F_SETLK, F_RDLCK, 0, 10));
	TRY(lk(wo, F_SETLK, F_WRLCK, 20, 10));
	TRY(lk_get(ro, F_WRLCK, 0, 100, &fl));
	TRY(lk(rw, F_SETLK, F_UNLCK, 0, 0));
	c = TRY(open("f", O_RDWR));
	close(c);
	EXPECT_ERR(lk(c, F_SETLK, F_RDLCK, 0, 10), EBADF);
	EXPECT_ERR(lk_get(c, F_WRLCK, 0, 10, &fl), EBADF);
	/* [EINVAL] */
	fl = (struct flock){ .l_type = 42, .l_whence = SEEK_SET, .l_len = 10 };
	EXPECT_ERR(fcntl(rw, F_SETLK, &fl), EINVAL);
	fl = (struct flock){ .l_type = 42, .l_whence = SEEK_SET, .l_len = 10 };
	EXPECT_ERR(fcntl(rw, F_GETLK, &fl), EINVAL);
	fl = (struct flock){ .l_type = F_WRLCK, .l_whence = 42, .l_len = 10 };
	EXPECT_ERR(fcntl(rw, F_SETLK, &fl), EINVAL);
	fl = (struct flock){ .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 10 };
	EXPECT_ERR(fcntl(rw, 0x7fff, &fl), EINVAL);
	fl = (struct flock){ .l_type = 42, .l_whence = SEEK_SET, .l_len = 10 };
	EXPECT_ERR(fcntl(rw, F_OFD_SETLK, &fl), EINVAL);
	EXPECT_ERR(lk(rw, F_SETLK, F_WRLCK, -1, 10), EINVAL);
	EXPECT_ERR(lk_get(rw, F_WRLCK, -1, 10, &fl), EINVAL);
	EXPECT_ERR(ofd(rw, F_OFD_SETLK, F_WRLCK, -1, 10), EINVAL);
	EXPECT_ERR(lk(rw, F_SETLK, F_WRLCK, 10, -20), EINVAL);
	EXPECT_ERR(lkw(rw, F_SETLK, F_WRLCK, SEEK_END, -101, 10), EINVAL);
	TRY(lseek(rw, 5, SEEK_SET));
	EXPECT_ERR(lkw(rw, F_SETLK, F_WRLCK, SEEK_CUR, -6, 1), EINVAL);
	TRY(lk(rw, F_SETLK, F_WRLCK, 10, -10));
	TRY(lkw(rw, F_SETLK, F_WRLCK, SEEK_CUR, -5, 1));
	TRY(lk(rw, F_SETLK, F_UNLCK, 0, 0));
	/* [EOVERFLOW] */
	EXPECT_ERR(lk(rw, F_SETLK, F_WRLCK, OFFMAX, 2), EOVERFLOW);
	EXPECT_ERR(lk(rw, F_SETLK, F_WRLCK, 2, OFFMAX), EOVERFLOW);
	EXPECT_ERR(lkw(rw, F_SETLK, F_WRLCK, SEEK_END, OFFMAX, 1), EOVERFLOW);
	EXPECT_ERR(lk_get(rw, F_WRLCK, OFFMAX, 2, &fl), EOVERFLOW);
	EXPECT_ERR(ofd(rw, F_OFD_SETLK, F_WRLCK, OFFMAX, 2), EOVERFLOW);
	fl = (struct flock){ .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = OFFMAX, .l_len = 2 };
	EXPECT_ERR(fcntl(rw, F_OFD_GETLK, &fl), EOVERFLOW);
	TRY(lk(rw, F_SETLK, F_WRLCK, OFFMAX, 1));
	TRY(lk(rw, F_SETLK, F_WRLCK, 1, OFFMAX));
	TRY(lk(rw, F_SETLK, F_UNLCK, 0, 0));
	/* l_pid is ignored on input for F_SETLK and F_GETLK */
	fl = (struct flock){ .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 40, .l_len = 10, .l_pid = 12345 };
	TRY(fcntl(rw, F_SETLK, &fl));
	fl = (struct flock){ .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 40, .l_len = 10, .l_pid = 12345 };
	TRY(fcntl(rw, F_GETLK, &fl));
	CHECK(fl.l_type == F_UNLCK, "F_GETLK with l_pid 12345 on input reports the caller's own lock (type %d, pid %d)",
	      fl.l_type, fl.l_pid);
	c = fork();
	if (c == 0) {
		struct flock g;

		_exit(!lk_get(rw, F_WRLCK, 40, 10, &g) && g.l_type == F_WRLCK && g.l_pid == getppid() ? 0 : 1);
	}
	{
		int st;

		waitpid(c, &st, 0);
		CHECK(WIFEXITED(st) && !WEXITSTATUS(st),
		      "a lock set with l_pid 12345 on input is not reported to another process as the caller's");
	}
	TRY(lk(rw, F_SETLK, F_UNLCK, 0, 0));
	return R_PASS;
}

struct targ {
	int fd, cmd;
	short type;
	off_t s, l;
	int ret, err;
	volatile int done;
	volatile pid_t tid;
};

static void *thr_lock(void *p)
{
	struct targ *a = p;
	struct flock fl = { .l_type = a->type, .l_whence = SEEK_SET, .l_start = a->s, .l_len = a->l };

	a->tid = gettid();
	a->ret = fcntl(a->fd, a->cmd, &fl);
	a->err = errno;
	a->done = 1;
	return NULL;
}

/* run one lock call in another thread; false if it is still blocked ms later */
static bool thr_join(pthread_t t, int ms)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += ms / 1000;
	ts.tv_nsec += (ms % 1000) * 1000000L;
	if (ts.tv_nsec >= 1000000000L) {
		ts.tv_sec++;
		ts.tv_nsec -= 1000000000L;
	}
	return pthread_timedjoin_np(t, NULL, &ts) == 0;
}

static bool thr_call(struct targ *a, int ms)
{
	pthread_t t;

	if (pthread_create(&t, NULL, thr_lock, a))
		return false;
	return thr_join(t, ms);
}

static int t_lock_threads(void)
{
	struct targ a;
	pthread_t t;
	int fd, f1, f2;

	NA = "this node";

	TRY(mkfile_c("f", 'T', 100));
	fd = TRY(open("f", O_RDWR));
	f1 = TRY(open("f", O_RDWR));
	f2 = TRY(open("f", O_RDWR));
	TRY(lk(fd, F_SETLK, F_WRLCK, 0, 10));
	a = (struct targ){ .fd = f1, .cmd = F_SETLK, .type = F_WRLCK, .s = 0, .l = 10 };
	CHECK(thr_call(&a, 5000), "another thread's F_SETLK did not return");
	CHECK(!a.ret, "another thread of the process cannot take [0,10), which the process holds: %s (process-owned locks belong to the process, not to a thread)",
	      en(a.err));
	a = (struct targ){ .fd = f1, .cmd = F_SETLK, .type = F_UNLCK, .s = 0, .l = 10 };
	CHECK(thr_call(&a, 5000) && !a.ret, "another thread cannot unlock [0,10): %s", en(a.err));
	FREE('A', K_POSIX, F_WRLCK, 0, 10, "another thread of the process unlocked [0,10), through another descriptor");
	TRY(lk(fd, F_SETLK, F_WRLCK, 70, 10));
	a = (struct targ){ .fd = f2, .cmd = F_SETLKW, .type = F_WRLCK, .s = 70, .l = 10 };
	CHECK(thr_call(&a, 5000), "another thread's F_SETLKW on [70,80) waits for the process's own lock");
	CHECK(!a.ret, "another thread's F_SETLKW on [70,80): %s", en(a.err));

	/* OFD locks of two open file descriptions conflict between threads */
	TRY(ofd(f1, F_OFD_SETLK, F_WRLCK, 50, 10));
	a = (struct targ){ .fd = f2, .cmd = F_OFD_SETLK, .type = F_WRLCK, .s = 50, .l = 10 };
	CHECK(thr_call(&a, 5000), "another thread's F_OFD_SETLK did not return");
	CHECK(a.ret && (a.err == EAGAIN || a.err == EACCES),
	      "another thread's F_OFD_SETLK on [50,60) through its own open file description: %s, want EAGAIN",
	      a.ret ? en(a.err) : "granted");
	if (a.err == EACCES)
		SOFT("F_OFD_SETLK reported a conflict with EACCES; POSIX gives only EAGAIN (lock.ofd_life fails it)");
	a = (struct targ){ .fd = f2, .cmd = F_OFD_SETLKW, .type = F_WRLCK, .s = 50, .l = 10 };
	if (pthread_create(&t, NULL, thr_lock, &a))
		FAIL("pthread_create failed");
	for (double t0 = now_s(); !a.done && !(a.tid && wait_asleep(a.tid, 50)); )
		if (now_s() - t0 > ASLEEP_MS / 1000.0) {
			unproven("another thread");
			break;
		}
	usleep(WAIT_US);
	CHECK(!a.done, "another thread's F_OFD_SETLKW on [50,60) returned (%s) while this thread's OFD lock was held",
	      a.ret ? en(a.err) : "granted");
	TRY(ofd(f1, F_OFD_SETLK, F_UNLCK, 50, 10));
	CHECK(thr_join(t, 5000), "the thread waiting in F_OFD_SETLKW was not woken within 5 s after the other thread unlocked");
	CHECK(!a.ret, "the thread waiting in F_OFD_SETLKW: %s", en(a.err));
	return R_PASS;
}

static int send_fd(int s, int fd)
{
	char c = 'x', buf[CMSG_SPACE(sizeof(int))] = { 0 };
	struct iovec iov = { &c, 1 };
	struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof(buf) };
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);

	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &fd, sizeof(int));
	return sendmsg(s, &mh, 0) == 1 ? 0 : -1;
}

static int recv_fd(int s)
{
	char c, buf[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { &c, 1 };
	struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof(buf) };
	struct cmsghdr *cm;
	int fd;

	if (recvmsg(s, &mh, 0) != 1)
		return -1;
	cm = CMSG_FIRSTHDR(&mh);
	if (!cm || cm->cmsg_type != SCM_RIGHTS)
		return -1;
	memcpy(&fd, CMSG_DATA(cm), sizeof(int));
	return fd;
}

/*
 * Linux keeps an OFD or flock() lock while anything references the open
 * file description; POSIX removes OFD-owned locks when the last file
 * descriptor is closed.  1: still held, 0: gone (WARN), -1: probe failed.
 */
static int refs_held(int kind, const char *after)
{
	int r = a_try(kind, F_WRLCK, 0, 10);

	if (busy(r))
		return 1;
	if (r) {
		setmsg("probe for the %s lock: %s", kname[kind], en(r));
		return -1;
	}
	SOFT("the %s lock went when the last descriptor was closed although %s still referenced the open file description (POSIX removes OFD-owned locks at the last close of a descriptor; Linux keeps them)",
	     kname[kind], after);
	return 0;
}

static int t_lock_ofd_refs(void)
{
	int fd, sv[2], h;
	void *p;

	NA = "this node";

	TRY(mkfile_c("f", 'M', 4096));
	for (int kind = K_OFD; kind <= K_FLOCK; kind++) {
		fd = TRY(open("f", O_RDWR));
		TRY(do_lock(fd, kind, false, F_WRLCK, 0, 10));
		p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
		CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
		close(fd);
		if ((h = refs_held(kind, "a mapping")) < 0)
			return R_FAIL;
		munmap(p, 4096);
		if (h)
			SOON('A', kind, F_WRLCK, 0, 10, "the mapping, the last reference to the open file description, was removed: the %s lock must go",
			     kname[kind]);

		fd = TRY(open("f", O_RDWR));
		TRY(do_lock(fd, kind, false, F_WRLCK, 0, 10));
		TRY(socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
		TRY(send_fd(sv[0], fd));
		close(fd);
		if ((h = refs_held(kind, "a copy in flight in a unix socket (SCM_RIGHTS)")) < 0)
			return R_FAIL;
		fd = TRY(recv_fd(sv[1]));
		if (h)
			HELD('A', kind, F_WRLCK, 0, 10, "the descriptor in flight was received");
		close(fd);
		GONE('A', kind, F_WRLCK, 0, 10, "the received descriptor, the last one of the open file description, was closed");
		close(sv[0]);
		close(sv[1]);
	}
	DONE();
}

/* ------------------------------------------------------------ tables */

#define F(x) "functions/" x ".html"

#define W_RANGE    "XSH fcntl() l_whence, l_start, l_len"
#define Q_RANGE    "SEEK_CUR and SEEK_END ranges, negative l_len, locks beyond the end of the file and up to the largest offset, unaffected by size changes, also while F_SETLKW waits; an unlock to the largest offset ends a lock with l_len 0; F_GETLK answers with SEEK_SET; the other process resolves SEEK_END against the size just set."
#define W_REPLACE  "XSH fcntl() F_SETLK"
#define Q_REPLACE  "Unlocking part of a lock splits it, a new lock replaces the type byte by byte, a failed upgrade keeps the old lock, a waiting upgrade or reader proceeds after a partial unlock or a downgrade."
#define W_GETLK    "XSH fcntl() F_GETLK, F_OFD_GETLK"
#define Q_GETLK    "F_GETLK reports the blocking lock with its range and holder (F_UNLCK and the rest unchanged if none), never the caller's own, l_len 0 for a lock to the end, l_pid -1 for an OFD-owned lock; F_OFD_GETLK reports the caller's own process-owned lock."
#define W_OWNERS   "XSH fcntl() DESCRIPTION, XSH fork()"
#define Q_OWNERS   "Every process is a lock owner of its own, also two on one node; a child neither inherits its parent's locks nor releases them by closing its copy of a descriptor or by exiting."
#define W_WAKE     "XSH fcntl() F_SETLKW, F_OFD_SETLKW"
#define Q_WAKE     "A waiter wakes on unlock, on a partial unlock or downgrade that frees its range, on close() of any descriptor of the file, on the holder's exit and on the last close of an OFD; not on an unrelated unlock."
#define W_READERS  "XSH fcntl() F_SETLKW"
#define Q_READERS  "A writer waits for every reader; readers waiting for a writer all proceed together when it unlocks."
#define W_EINTR    "XSH fcntl() [EINTR]"
#define Q_EINTR    "A signal ends F_SETLKW and F_OFD_SETLKW with EINTR and the lock operation is not done; a waiter killed while it waits leaves no lock behind."
#define W_RESTART  "signal(7) SA_RESTART, fcntl_locking(2)"
#define Q_RESTART  "F_SETLKW and F_OFD_SETLKW interrupted by a handler with SA_RESTART are restarted and keep waiting."
#define W_DEADLOCK "XSH fcntl() [EDEADLK]"
#define Q_DEADLOCK "A deadlock of two processes (crossed write locks, or two readers upgrading) fails with EDEADLK; detection is optional (WARN when the wait has to be interrupted)."
#define W_EXEC     "XSH exec, XSH fcntl()"
#define Q_EXEC     "Locks survive exec unless exec closes a descriptor of the file (FD_CLOEXEC), which removes all the process's locks on it; an OFD lock goes when exec closes its last descriptor."
#define W_OFD      "XSH fcntl() F_OFD_SETLK (Issue 8)"
#define Q_OFD      "OFD locks conflict with other open file descriptions and with every process-owned lock (EAGAIN), are shared through dup() and fork(), and are removed when the last descriptor is closed, before close() returns."
#define W_CLOSE    "XSH close(), XSH fcntl(), XSH 2.9.7"
#define Q_CLOSE    "close() of any descriptor of the file (by another name, a dup(), or implicitly by dup2()) or the process's exit removes its locks before the call returns, as the other process sees at once."
#define W_NAMES    "XSH fcntl() DESCRIPTION"
#define Q_NAMES    "Locks belong to the file: they hold across hard links, rename() and the unlink() of every name."
#define W_MANY     "XSH fcntl()"
#define Q_MANY     "Hundreds of locks of one owner stay apart (ENOLCK at a system limit: WARN), F_GETLK reports each, and one unlock, a close() or the close of an OFD removes all of them."
#define W_MODEL    "XSH fcntl() F_SETLK, F_OFD_SETLK, F_GETLK"
#define Q_MODEL    "Random lock and unlock operations of two owners (process-owned and OFD-owned, -n) match a byte-range model, checked byte by byte with F_GETLK from both sides (-s repeats)."
#define W_COUNTER  "XSH fcntl() F_SETLKW, F_OFD_SETLKW"
#define Q_COUNTER  "Two processes on each side increment a counter in the file under fcntl and under OFD locks: no lost updates."
#define W_FLOCK    "flock(2)"
#define Q_FLOCK    "flock() waits end on LOCK_UN, the last close or the holder's exit; the lock belongs to the open file description (a child's LOCK_UN releases it), LOCK_SH is shared, fcntl locks are independent, signals interrupt, any open mode will do; no lost updates."

#define BOTH_ENTRIES(n, flags, W, ref, Q)				\
	{ "lock." #n, t_lock_##n, flags, W, ref, Q }
#define BOTH_RENTRIES(n, flags, W, ref, Q)				\
	{ "remote.lock_" #n, t_remote_lock_##n, T_REMOTE | (flags), W, ref, Q }

const struct test lock_tests[] = {
	{ "lock.posix_basic", t_lock_posix_basic, 0, "XSH fcntl() F_SETLK, F_GETLK", F("fcntl"),
	  "Conflicting record locks of other processes fail with EACCES/EAGAIN; F_GETLK reports the holder; own locks never conflict." },
	{ "lock.close_releases", t_lock_close_releases, 0, "XSH fcntl() DESCRIPTION", F("fcntl"),
	  "All of a process's locks on a file are removed when it closes any fd of that file or terminates." },
	{ "lock.split", t_lock_split, 0, "XSH fcntl() F_SETLK", F("fcntl"),
	  "Unlocking part of a range splits it; locks upgrade/downgrade; l_len 0 extends to the largest possible file offset." },
	{ "lock.setlkw", t_lock_setlkw, 0, "XSH fcntl() F_SETLKW [EINTR]", F("fcntl"),
	  "F_SETLKW waits until the conflicting lock is released, and fails with EINTR when a signal interrupts it." },
	{ "lock.ofd", t_lock_ofd, 0, "XSH fcntl() F_OFD_SETLK (Issue 8)", F("fcntl"),
	  "OFD locks are required on regular files and belong to the open file description: they conflict between fds of one process (EAGAIN) and F_OFD_GETLK reports l_pid -1." },
	{ "lock.flock", t_lock_flock, T_LINUX, "flock(2)", "man2/flock.2.html",
	  "flock locks belong to the open file description; dup()ed fds share them." },
	BOTH_ENTRIES(range, 0, W_RANGE, F("fcntl"), Q_RANGE),
	BOTH_ENTRIES(replace, 0, W_REPLACE, F("fcntl"), Q_REPLACE),
	BOTH_ENTRIES(getlk, 0, W_GETLK, F("fcntl"), Q_GETLK),
	BOTH_ENTRIES(owners, 0, W_OWNERS, F("fcntl"), Q_OWNERS),
	BOTH_ENTRIES(wake, 0, W_WAKE, F("fcntl"), Q_WAKE),
	BOTH_ENTRIES(readers, 0, W_READERS, F("fcntl"), Q_READERS),
	BOTH_ENTRIES(eintr, 0, W_EINTR, F("fcntl"), Q_EINTR),
	BOTH_ENTRIES(restart, T_LINUX, W_RESTART, "man7/signal.7.html", Q_RESTART),
	BOTH_ENTRIES(deadlock, 0, W_DEADLOCK, F("fcntl"), Q_DEADLOCK),
	BOTH_ENTRIES(exec, 0, W_EXEC, F("exec"), Q_EXEC),
	BOTH_ENTRIES(ofd_life, 0, W_OFD, F("fcntl"), Q_OFD),
	BOTH_ENTRIES(close_now, 0, W_CLOSE, F("close"), Q_CLOSE),
	BOTH_ENTRIES(names, 0, W_NAMES, F("fcntl"), Q_NAMES),
	BOTH_ENTRIES(many, 0, W_MANY, F("fcntl"), Q_MANY),
	BOTH_ENTRIES(model, 0, W_MODEL, F("fcntl"), Q_MODEL),
	BOTH_ENTRIES(counters, 0, W_COUNTER, F("fcntl"), Q_COUNTER),
	{ "lock.flock_rules", t_lock_flock_rules, T_LINUX, W_FLOCK, "man2/flock.2.html", Q_FLOCK },
	{ "lock.errors", t_lock_errors, 0, "XSH fcntl() ERRORS", F("fcntl"),
	  "EBADF for a lock type the access mode does not allow or a closed descriptor, EINVAL for a bad type, whence, command or a range before offset 0, EOVERFLOW past the largest offset, for F_GETLK and the F_OFD_ commands too; l_pid is ignored on input." },
	{ "lock.threads", t_lock_threads, 0, "XSH fcntl() DESCRIPTION", F("fcntl"),
	  "Process-owned locks belong to the process, so its threads share them; OFD locks of two open file descriptions conflict between threads, and F_OFD_SETLKW in one waits for the other." },
	{ "lock.ofd_refs", t_lock_ofd_refs, T_LINUX, "fcntl_locking(2) Open file description locks", "man2/fcntl_locking.2.html",
	  "On Linux an OFD or flock() lock lives as long as its open file description: a mapping or a descriptor in flight in a unix socket keeps it after close() (a lock gone at the last close() is what POSIX requires for OFD locks: WARN); the last reference removes it." },
};
const int n_lock_tests = ARRAY_SIZE(lock_tests);

const struct test remote_lock_tests[] = {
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
	BOTH_RENTRIES(range, 0, W_RANGE, F("fcntl"), Q_RANGE),
	BOTH_RENTRIES(replace, 0, W_REPLACE, F("fcntl"), Q_REPLACE),
	BOTH_RENTRIES(getlk, 0, W_GETLK, F("fcntl"), Q_GETLK),
	BOTH_RENTRIES(owners, 0, W_OWNERS, F("fcntl"), Q_OWNERS),
	BOTH_RENTRIES(wake, 0, W_WAKE, F("fcntl"), Q_WAKE),
	BOTH_RENTRIES(readers, 0, W_READERS, F("fcntl"), Q_READERS),
	BOTH_RENTRIES(eintr, 0, W_EINTR, F("fcntl"), Q_EINTR),
	BOTH_RENTRIES(restart, T_LINUX, W_RESTART, "man7/signal.7.html", Q_RESTART),
	BOTH_RENTRIES(deadlock, 0, W_DEADLOCK, F("fcntl"), Q_DEADLOCK),
	BOTH_RENTRIES(exec, 0, W_EXEC, F("exec"), Q_EXEC),
	BOTH_RENTRIES(ofd_life, 0, W_OFD, F("fcntl"), Q_OFD),
	BOTH_RENTRIES(close_now, 0, W_CLOSE, F("close"), Q_CLOSE),
	BOTH_RENTRIES(names, 0, W_NAMES, F("fcntl"), Q_NAMES),
	BOTH_RENTRIES(many, 0, W_MANY, F("fcntl"), Q_MANY),
	BOTH_RENTRIES(model, 0, W_MODEL, F("fcntl"), Q_MODEL),
	BOTH_RENTRIES(counters, 0, W_COUNTER, F("fcntl"), Q_COUNTER),
	{ "remote.flock_rules", t_remote_lock_flock_rules, T_REMOTE | T_LINUX, W_FLOCK, "man2/flock.2.html", Q_FLOCK },
};
const int n_remote_lock_tests = ARRAY_SIZE(remote_lock_tests);
