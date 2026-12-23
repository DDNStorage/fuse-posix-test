/* SPDX-License-Identifier: GPL-2.0 */
/*
 * fuse_posix: quick and dirty POSIX conformance checks for a mounted file
 * system, on one node and across two nodes (or two mounts) of the same fs.
 */
#ifndef FP_H
#define FP_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <pthread.h>

/* POSIX.1-2024, IEEE Std 1003.1-2024, The Open Group Base Specifications Issue 8 */
#define POSIX_URL "https://pubs.opengroup.org/onlinepubs/9799919799/"
#define MAN_URL   "https://man7.org/linux/man-pages/"

enum { R_PASS, R_FAIL, R_WARN, R_SKIP, R_NRES };

#define T_LINUX  0x01	/* Linux behaviour that POSIX does not require */
#define T_ROOT   0x02	/* needs euid 0 */
#define T_REMOTE 0x04	/* needs the peer (-p) */

struct test {
	const char *name;
	int (*fn)(void);
	unsigned flags;
	const char *where;	/* where in the standard */
	const char *ref;	/* page below POSIX_URL, or "man..." below MAN_URL */
	const char *req;	/* the requirement, paraphrased */
};

#define NOBODY  65534
#define NOBODY2 65533
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

extern char g_msg[4096];
extern int g_soft;
extern int g_tsdelay_ms, g_timeout, g_fsx_ops, g_verbose;
extern unsigned g_seed;
extern long g_ps;
extern bool g_noatime;
extern char g_rdir[512];
extern bool g_have_peer, g_peer_dead;

/* ------------------------------------------------------------ results */

void setmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void addmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
const char *en(int e);
const char *errlist(const int *l, int n);
int errin(int e, const int *l, int n);

#define FAIL(...) do { setmsg(__VA_ARGS__); return R_FAIL; } while (0)
#define SKIP(...) do { setmsg(__VA_ARGS__); return R_SKIP; } while (0)
#define SOFT(...) do { addmsg(__VA_ARGS__); g_soft = 1; } while (0)
#define DONE()    return g_soft ? R_WARN : R_PASS
#define CHECK(c, ...) do { if (!(c)) FAIL(__VA_ARGS__); } while (0)

/* run a call returning <0 on error; fail the test on error, yield the value */
#define TRY(x) ({							\
	long _r = (long)(x);						\
	if (_r < 0)							\
		FAIL("line %d: %s: %s", __LINE__, #x, en(errno));	\
	_r; })

/* the call must fail with one of the listed errno values */
#define EXPECT_ERR(x, ...) do {						\
	const int _ok[] = { __VA_ARGS__ };				\
	errno = 0;							\
	long _r = (long)(x);						\
	int _e = errno;							\
	if (_r != -1)							\
		FAIL("line %d: %s returned %ld, expected %s", __LINE__,	\
		     #x, _r, errlist(_ok, ARRAY_SIZE(_ok)));		\
	if (!errin(_e, _ok, ARRAY_SIZE(_ok)))				\
		FAIL("line %d: %s failed with %s, expected %s",		\
		     __LINE__, #x, en(_e),				\
		     errlist(_ok, ARRAY_SIZE(_ok)));			\
} while (0)

#define TSF "%lld.%09ld"
#define TSA(t) (long long)(t).tv_sec, (long)(t).tv_nsec
#define TS_NEWER(a, b, f, what) do {					\
	if (tscmp((b).f, (a).f) <= 0)					\
		FAIL("%s: " #f " not updated (" TSF " -> " TSF ")",	\
		     what, TSA((a).f), TSA((b).f));			\
} while (0)
/*
 * The same where a and b may come from different nodes' clocks: a time that
 * went backwards by less than the clocks' offset is no proof (WARN); one that
 * did not change at all still fails.
 */
#define TS_NEWER_X(a, b, f, what) do {					\
	int _c = tscmp((b).f, (a).f);					\
	if (_c < 0 && clocks_differ())					\
		SOFT("%s: " #f " went backwards (" TSF " -> " TSF "), but the nodes' clocks are %+.1f ms apart (+-%.1f)", \
		     what, TSA((a).f), TSA((b).f), g_clock_off * 1e3, g_clock_err * 1e3); \
	else if (_c <= 0)						\
		FAIL("%s: " #f " not updated (" TSF " -> " TSF ")",	\
		     what, TSA((a).f), TSA((b).f));			\
} while (0)
#define TS_SAME(a, b, f, what) do {					\
	if (tscmp((b).f, (a).f) != 0)					\
		FAIL("%s: " #f " changed (" TSF " -> " TSF ")",		\
		     what, TSA((a).f), TSA((b).f));			\
} while (0)

/* as root, permission bits never deny: become nobody for DAC checks */
#define NEED_UNPRIV() do {						\
	if (geteuid() == 0) {						\
		if (drop_to(NOBODY, NOBODY))				\
			FAIL("cannot drop to uid %d: %s", NOBODY,	\
			     en(errno));				\
		if (access(".", W_OK | X_OK))				\
			SKIP("uid %d cannot use the test dir (%s); "	\
			     "mount with allow_other", NOBODY,		\
			     en(errno));				\
	}								\
} while (0)

/* ------------------------------------------------------------ helpers */

int mkfile(const char *p, const void *buf, size_t len);
int mkfile_c(const char *p, int c, size_t len);
ssize_t readfile(const char *p, void *buf, size_t max);
ssize_t pread_full(int fd, void *buf, size_t len, off_t off);
long first_not(const void *b, int c, size_t len);
long memdiff(const void *a, const void *b, size_t len);
void pattern(void *b, size_t n, uint64_t seed);
void rnd_seed(uint64_t s);
uint64_t rnd(void);
void fill_rnd(void *b, size_t n);
void tsleep(void);
int tscmp(struct timespec a, struct timespec b);
double now_s(void);
int drop_to(uid_t u, gid_t g);
int count_entries(const char *dir, char *first, size_t fl);
int probe_access(volatile char *p, int write);
int safe_copy(void *dst, const void *src, size_t len);
int lk(int fd, int cmd, short type, off_t start, off_t len);
int lk_get(int fd, short type, off_t start, off_t len, struct flock *out);
int ofd(int fd, int cmd, short type, off_t start, off_t len);
/* every blocking lock call is interrupted by a signal after this: a lost wakeup never hangs */
#define SAFE_MS 15000
/* how long a blocking lock call may take to fall asleep before the barrier counts as unproven */
#define ASLEEP_MS 5000

/*
 * Whether a waiter is really waiting: thread tid of this process sleeps
 * inside fcntl() or flock() (from /proc/self/task/TID/syscall; where that
 * is missing, sleeping for 20 ms in a row).  wait_asleep(): 1 asleep, 0 not
 * within ms.  asleep_start() runs fn(arg) from a watcher thread once the
 * calling thread falls asleep in such a call; asleep_stop() ends the watcher
 * (fn has returned, or never runs).  The watcher blocks every signal, so
 * signals meant to interrupt the call still reach the caller.
 */
struct asleep_watch {
	pthread_t th;
	pid_t tid;
	bool started;
	volatile int stop;
	void (*fn)(void *);
	void *arg;
};
int wait_asleep(pid_t tid, int ms);
void asleep_start(struct asleep_watch *w, void (*fn)(void *), void *arg);
void asleep_stop(struct asleep_watch *w);
void intr_arm(int ms, int restart_ms);
void intr_disarm(void);
extern volatile sig_atomic_t g_intr_hits;
int in_child(int (*fn)(void *), void *arg);

/*
 * Loops run on both nodes at the same time; return count or -errno.  The
 * *_run forms go on past count while more(arg): node A passes r_running
 * and node B's request, so that node B's whole run overlaps node A's.
 */
typedef bool (*more_fn)(void *arg);
long append_loop(int fd, long n, int reclen, int id);
long append_run(int fd, long n, int reclen, int id, more_fn more, void *arg);
long block_loop(int fd, long nblocks, long bs, int parity, long iters, int tag);
long block_run(int fd, long nblocks, long bs, int parity, long iters, int tag, more_fn more, void *arg);
long write_loop(int fd, off_t off, size_t len, long count, int byte);
long write_run(int fd, off_t off, size_t len, long count, int byte, more_fn more, void *arg);
long counter_loop(const char *path, long count, int kind);
long counter_run(const char *path, long count, int kind, more_fn more, void *arg, long *busy);
long open_loop(const char *path, long ms, long expect_len,
	       long *enoent, long *other, long *bad);
long rename_loop(const char *prefix, const char *target, long ms);
long read_torn_loop(int fd, off_t off, size_t len, long ms, long *torn);
/* race_loop kinds: statx(AT_STATX_FORCE_SYNC) on path, pwrite() of len bytes at off,
   the same at off and off + page size; until the file stop exists or ms passed */
enum { RL_STATX, RL_PWRITE, RL_PWRITE2 };
long race_loop(int kind, int fd, const char *path, const char *stop, off_t off, size_t len, int byte, long ms);
/*
 * extend_run: record k (ext_record()) at (2k + parity) * reclen, so the two
 * nodes write past each other's end of file; *behind counts the records the
 * file already reached past.  record_run: a counter in the record [off, off +
 * reclen) under a lock of just that record (kind 0 POSIX, 1 OFD); *bad is the
 * first round that found another value than its own last one, -1 none;
 * *seen counts the rounds after which the record at other had changed.
 */
void ext_record(char *b, int reclen, int tag, long k);
long extend_run(int fd, int reclen, int parity, long count, int tag, more_fn more, void *arg, long *behind);
long record_run(const char *path, off_t off, off_t other, int reclen, long count, int kind, int tag, more_fn more,
		void *arg, long *bad, long *seen);
void rec_fill(char *b, int reclen, int tag, long v);
int record_check(const char *rec, int reclen, int tag, long v);
int verify_append(const char *path, int nw, long n, int reclen);
int verify_appends(const char *path, int nw, const long *n, int reclen, long *runs);

/* fsx works on [g_fsx_base, g_fsx_base + g_fsx_size) of its file; below is a hole */
extern long long g_fsx_size, g_fsx_base;
int fsx_run(bool two_nodes);

/* io.c: whole-range read/write through one kernel I/O path */
enum { IOM_SYS, IOM_VEC2, IOM_AIO, IOM_SPLICE, IOM_SENDFILE, IOM_NR };
extern const char *const iom_name[IOM_NR];
ssize_t io_rw(int m, int fd, void *buf, size_t len, off_t off, bool wr);

/* t_io.c helpers shared with t_mmap.c */
void *amalloc(size_t n);
int map_check(const char *what, const unsigned char *map, const unsigned char *model,
	      size_t len);
int read_cmp(int fd, const unsigned char *model, size_t size, size_t cap, const char *what);
int r_read_cmp(int rf, const unsigned char *model, size_t size, size_t cap, const char *what);

/* t_mmap.c helpers shared with t_race.c: what POSIX promises a mapping */
int map_check_inval(const char *what, unsigned char *map, size_t mlen, const unsigned char *model, size_t len,
		    int lfd, int rfd);
int map_check_fresh(const char *what, int fd, const unsigned char *model, size_t len);

/* ------------------------------------------------------------ peer */

int peer_connect(const char *spec, const char *rbin);
/* node B: its kernel's boot id and the device of the directory it serves, from peer_hello() */
struct peer_id {
	uint64_t boot[2];
	uint64_t dev;
	uid_t euid;
};
extern struct peer_id g_peer_id;
/* node B's CLOCK_REALTIME minus node A's, and its uncertainty, in seconds (peer_clock()) */
extern double g_clock_off, g_clock_err;
int peer_clock(void);
bool clocks_differ(void);
int peer_hello(char *info, size_t len);
/* notes node B sends about a request before its reply, see r_note_wait() */
enum { NOTE_ASLEEP = 1, NOTE_RUNNING };
int r_note_wait(long seq, int what, int ms);
/* a more_fn: request *(long *)seq has no reply yet */
bool r_running(void *seq);
void boot_id(uint64_t id[2]);
int peer_reset(void);
int peer_reconnect(void);
void serve(int in, int out, const char *root) __attribute__((noreturn));
int listen_serve(const char *spec, const char *root);

/* r_*: the same call executed by the peer on g_rdir/<path>; -1 + errno */
int r_open(const char *p, int flags, mode_t mode);
long r_open_send(const char *p, int flags, mode_t mode);
long r_wait(long seq, int64_t v[16]);
int r_close(int fd);
ssize_t r_pread(int fd, void *b, size_t n, off_t off);
ssize_t r_pread_full(int fd, void *b, size_t n, off_t off);
ssize_t r_pwrite(int fd, const void *b, size_t n, off_t off);
ssize_t r_write(int fd, const void *b, size_t n);
int r_ftruncate(int fd, off_t len);
int r_truncate(const char *p, off_t len);
int r_fsync(int fd);
int r_stat(const char *p, struct stat *st);
int r_lstat(const char *p, struct stat *st);
int r_fstat(int fd, struct stat *st);
int r_unlink(const char *p);
int r_rmdir(const char *p);
int r_mkdir(const char *p, mode_t mode);
long r_mkdir_send(const char *p, mode_t mode);
int r_rename(const char *a, const char *b);
int r_link(const char *a, const char *b);
int r_symlink(const char *target, const char *lp);
ssize_t r_readlink(const char *p, char *buf, size_t sz);
int r_chmod(const char *p, mode_t mode);
int r_chown(const char *p, uid_t u, gid_t g);
int r_utimens(const char *p, const struct timespec ts[2]);
struct rdent { uint64_t ino; unsigned char type; char name[256]; };
int r_readdir(const char *p, struct rdent **out);
enum { RL_SETLK = 1, RL_SETLKW, RL_GETLK, RL_OFD_SETLK, RL_OFD_SETLKW, RL_OFD_GETLK };
int r_lock(int fd, int cmd, short type, off_t start, off_t len, struct flock *out);
long r_lock_send(int fd, int cmd, short type, off_t start, off_t len);
int r_lockx(int fd, int cmd, short type, int whence, off_t start, off_t len, int intr_ms,
	    struct flock *out);
long r_lockx_send(int fd, int cmd, short type, int whence, off_t start, off_t len, int intr_ms,
		  int restart_ms);
long r_lock_wait(long seq, struct flock *out);
int r_flock(int fd, int op);
long r_flock_send(int fd, int op, int intr_ms);
int r_dup(int fd);
int r_getpid(void);
int r_fork(bool inherit);
int r_on(int sub);
int r_kill(int sub, int sig);
bool r_done(long seq);
int lpeer_start(void);
int r_mmap(int fd, size_t len, int rw, off_t off);
ssize_t r_mread(int id, size_t off, void *b, size_t n);
ssize_t r_mwrite(int id, size_t off, const void *b, size_t n);
int r_msync(int id, int flags);
int r_munmap(int id);
int r_setxattr(const char *p, const char *name, const void *v, size_t n, int flags);
ssize_t r_getxattr(const char *p, const char *name, void *v, size_t n);
int r_removexattr(const char *p, const char *name);
int r_mkfile(const char *p, const void *b, size_t n);
long r_append_loop_send(int fd, long n, int reclen, int id);
long r_block_loop_send(int fd, long nb, long bs, int parity, long iters, int tag);
long r_write_loop_send(int fd, off_t off, size_t len, long count, int byte);
long r_counter_loop_send(const char *p, long count, int kind);
long r_open_loop_send(const char *p, long ms, long expect_len);
long r_rename_loop_send(const char *prefix, const char *target, long ms);
long r_read_torn_send(int fd, off_t off, size_t len, long ms);
long r_race_loop_send(int kind, int fd, const char *p, const char *stop, off_t off, size_t len, int byte,
		      long ms);
ssize_t r_iorw(int m, int fd, void *b, size_t n, off_t off, bool wr);
ssize_t r_copy_file_range(int fi, off_t *oi, int fo, off_t *oo, size_t len, unsigned flags);
int r_fallocate(int fd, int mode, off_t off, off_t len);
int r_statx(const char *p, int fd, int flags, unsigned mask, struct statx *sx);
long r_exec_send(const char *p, int code, int ms);
int r_exec(const char *p, int code, int ms);
int r_mlock(int id, int lock);
int r_mmap_private(int fd, size_t len, off_t off);
off_t r_lseek(int fd, off_t off, int whence);
int r_access(const char *p, int mode);
/* a sub-process of node B (r_on()) takes on uid and gid u, g and no supplementary groups */
int r_setid(uid_t u, gid_t g);
/* a directory stream held open on node B: r_opendir() returns its id */
int r_opendir(const char *p);
int r_readdir_next(int id, int max, struct rdent **out);	/* up to max entries, 0 at the end */
int r_rewinddir(int id);
int r_closedir(int id);
int r_dir_creat(int id, const char *name);	/* openat(dirfd(), name, O_CREAT | O_EXCL) */
int r_dir_fstat(int id, struct stat *st);
long r_extend_loop_send(int fd, int reclen, int parity, long count, int tag);
long r_record_loop_send(const char *p, off_t off, off_t other, int reclen, long count, int kind, int tag);

#endif
