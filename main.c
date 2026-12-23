// SPDX-License-Identifier: GPL-2.0
/*
 * fuse_posix - quick and dirty POSIX.1-2024 conformance checks for a mounted
 * file system, on one node and across two nodes of the same file system.
 *
 *   make
 *   ./fuse_posix /mnt/fs/dir                       single node
 *   ./fuse_posix -p node2:/mnt/fs/dir /mnt/fs/dir  plus two-node checks over ssh
 *   ./fuse_posix -p /mnt/fs2/dir /mnt/fs/dir       second mount on this host
 *   ./fuse_posix -l                                list tests and references
 */
#include "fp.h"
#include <getopt.h>

extern const struct test local_tests[], remote_tests[], mmap_tests[], remote_mmap_tests[];
extern const struct test io_tests[], remote_io_tests[], race_tests[], remote_race_tests[];
extern const int n_local_tests, n_remote_tests, n_mmap_tests, n_remote_mmap_tests;
extern const int n_io_tests, n_remote_io_tests, n_race_tests, n_remote_race_tests;
extern const struct test lock_tests[], remote_lock_tests[];
extern const int n_lock_tests, n_remote_lock_tests;

/* run order: two-node tests first */
static const struct { const struct test *t; const int *n; } g_sets[] = {
	{ remote_tests, &n_remote_tests }, { remote_lock_tests, &n_remote_lock_tests },
	{ remote_mmap_tests, &n_remote_mmap_tests }, { remote_io_tests, &n_remote_io_tests },
	{ remote_race_tests, &n_remote_race_tests }, { local_tests, &n_local_tests },
	{ lock_tests, &n_lock_tests }, { mmap_tests, &n_mmap_tests }, { race_tests, &n_race_tests },
	{ io_tests, &n_io_tests },
};

char g_msg[4096];
int g_soft;
int g_tsdelay_ms = -1, g_timeout = 120, g_fsx_ops = 2000, g_verbose;
unsigned g_seed;
long g_ps;
bool g_noatime;
char g_rdir[512];
bool g_have_peer, g_peer_dead;

static char g_base[PATH_MAX], g_relbase[64];
static int g_keep, g_posix_only, g_color, g_same_mount;
static const char *g_filter, *g_exclude;

static const char *res_name[] = { "PASS", "FAIL", "WARN", "SKIP" };

struct result {
	int r;
	double secs;
	char msg[sizeof(g_msg)];
};

static bool match(const char *name, const char *list)
{
	char buf[1024], *tok, *save;

	snprintf(buf, sizeof(buf), "%s", list);
	for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save))
		if (strstr(name, tok))
			return true;
	return false;
}

static uint64_t hash(const char *s)
{
	uint64_t h = 1469598103934665603ull;

	while (*s)
		h = (h ^ (unsigned char)*s++) * 1099511628211ull;
	return h;
}

static void rm_rf(const char *p)
{
	struct stat st;

	if (lstat(p, &st))
		return;
	if (!S_ISDIR(st.st_mode)) {
		unlink(p);
		return;
	}
	chmod(p, 0700);
	for (int pass = 0; pass < 3 && rmdir(p); pass++) {
		DIR *d = opendir(p);
		struct dirent *de;
		char sub[PATH_MAX];

		if (!d)
			return;
		while ((de = readdir(d))) {
			if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
				continue;
			snprintf(sub, sizeof(sub), "%s/%s", p, de->d_name);
			rm_rf(sub);
		}
		closedir(d);
	}
}

static const char *url_base(const struct test *t)
{
	return !strncmp(t->ref, "man", 3) ? MAN_URL : POSIX_URL;
}

/*
 * Node B did not answer: start a new one, up to 3 times a run, and check
 * that it sees the run's directory.  0 it is back.
 */
static int peer_restart(char *msg, size_t ml)
{
	static int restarts;
	struct stat st;
	int save = g_timeout;

	if (restarts == 3) {
		snprintf(msg, ml, "node B was restarted 3 times already");
		return -1;
	}
	restarts++;
	snprintf(g_rdir, sizeof(g_rdir), "%s", g_relbase);
	if (peer_reconnect()) {
		snprintf(msg, ml, "a new node B did not start");
		return -1;
	}
	g_timeout = 30;
	if (r_stat(".marker", &st)) {
		snprintf(msg, ml, "a new node B cannot see %s/.marker: %s", g_relbase, en(errno));
		g_timeout = save;
		g_peer_dead = true;
		return -1;
	}
	g_timeout = save;
	snprintf(msg, ml, "a new node B was started (%d of 3)", restarts);
	return 0;
}

static int run_one(const struct test *t, struct result *res)
{
	char dir[PATH_MAX], buf[sizeof(int) + sizeof(g_msg)];
	int pfd[2], st, r = R_FAIL;
	double t0;
	ssize_t n;
	pid_t pid;

	res->msg[0] = 0;
	snprintf(dir, sizeof(dir), "%s/%s", g_base, t->name);
	if (mkdir(dir, 0777) && errno != EEXIST) {
		snprintf(res->msg, sizeof(res->msg), "cannot create %s: %s", dir, en(errno));
		return R_FAIL;
	}
	chmod(dir, 0777);
	if ((t->flags & T_REMOTE) && g_have_peer && !g_peer_dead) {
		struct stat sst;

		snprintf(g_rdir, sizeof(g_rdir), "%s", g_relbase);
		if (r_stat(t->name, &sst) && errno != ENOENT) {
			g_peer_dead = true;
			snprintf(res->msg, sizeof(res->msg),
				 "node B's mount no longer works (%s); remaining remote tests skipped", en(errno));
			res->secs = 0;
			if (!g_keep)
				rm_rf(dir);
			return R_FAIL;
		}
	}
	if (pipe(pfd)) {
		snprintf(res->msg, sizeof(res->msg), "pipe: %s", en(errno));
		return R_FAIL;
	}
	t0 = now_s();
	fflush(NULL);
	pid = fork();
	if (pid == 0) {
		setpgid(0, 0);
		close(pfd[0]);
		g_msg[0] = 0;
		g_soft = 0;
		snprintf(g_rdir, sizeof(g_rdir), "%s/%s", g_relbase, t->name);
		if (chdir(dir)) {
			setmsg("chdir %s: %s", dir, en(errno));
			r = R_FAIL;
		} else if ((t->flags & T_ROOT) && geteuid()) {
			setmsg("needs root");
			r = R_SKIP;
		} else if ((t->flags & T_REMOTE) && (!g_have_peer || g_peer_dead)) {
			setmsg(g_peer_dead ? "peer lost" : "needs a second node or mount (-p)");
			r = R_SKIP;
		} else {
			struct stat sst;

			umask(022);
			alarm(g_timeout);
			rnd_seed(g_seed ^ hash(t->name));
			if ((t->flags & T_REMOTE) && r_stat(".", &sst)) {
				setmsg("node B cannot see the test directory %s: %s", g_rdir, en(errno));
				r = R_FAIL;
			} else {
				r = t->fn();
				if (r == R_PASS && g_soft)
					r = R_WARN;
			}
		}
		memcpy(buf, &r, sizeof(r));
		memcpy(buf + sizeof(r), g_msg, strlen(g_msg));
		if (write(pfd[1], buf, sizeof(r) + strlen(g_msg)) < 0)
			_exit(1);
		_exit(0);
	}
	close(pfd[1]);
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	kill(-pid, SIGKILL);
	res->secs = now_s() - t0;
	fcntl(pfd[0], F_SETFL, O_NONBLOCK);
	n = read(pfd[0], buf, sizeof(buf) - 1);
	close(pfd[0]);
	if (n >= (ssize_t)sizeof(int)) {
		memcpy(&r, buf, sizeof(r));
		buf[n] = 0;
		snprintf(res->msg, sizeof(res->msg), "%s", buf + sizeof(int));
	} else if (WIFSIGNALED(st)) {
		snprintf(res->msg, sizeof(res->msg), "test process killed by %s%s", strsignal(WTERMSIG(st)),
			 WTERMSIG(st) == SIGALRM ? " (timeout, see -T)" : "");
		r = R_FAIL;
	} else {
		snprintf(res->msg, sizeof(res->msg), "test process exited without a result (status 0x%x)", st);
		r = R_FAIL;
	}
	if ((t->flags & T_REMOTE) && g_have_peer && !g_peer_dead && peer_reset()) {
		char m[256];
		int k = peer_restart(m, sizeof(m));
		size_t l = strlen(res->msg);

		snprintf(res->msg + l, sizeof(res->msg) - l, " [node B did not answer after the test: %s%s]", m,
			 k ? ", remaining remote tests skipped" : "");
	}
	if (!g_keep)
		rm_rf(dir);
	return r;
}

static void print_result(const struct test *t, int r, const struct result *res)
{
	static const char *col[] = { "\033[32m", "\033[1;31m", "\033[33m", "\033[36m" };

	printf("%s%s%s  %-30s %s%s (%.2fs)\n", g_color ? col[r] : "", res_name[r], g_color ? "\033[0m" : "",
	       t->name, t->where, (t->flags & T_LINUX) ? " [Linux]" : "", res->secs);
	if (res->msg[0] && (r != R_PASS || g_verbose))
		printf("      -> %s\n", res->msg);
	if (r == R_FAIL || r == R_WARN || g_verbose) {
		printf("      requires: %s\n", t->req);
		printf("      see: %s%s\n", url_base(t), t->ref);
	}
	fflush(stdout);
}

static void list_tests(void)
{
	for (unsigned s = 0; s < ARRAY_SIZE(g_sets); s++)
		for (int i = 0; i < *g_sets[s].n; i++) {
			const struct test *t = &g_sets[s].t[i];

			printf("%-30s %s%s%s\n    %s\n    %s%s\n", t->name, t->where,
			       (t->flags & T_LINUX) ? " [Linux]" : "", (t->flags & T_ROOT) ? " [root]" : "",
			       t->req, url_base(t), t->ref);
		}
}

static const char *fs_name(long magic)
{
	switch ((unsigned long)magic) {
	case FP_FUSE_MAGIC: return "fuse";
	case 0x01021994: return "tmpfs";
	case 0xEF53: return "ext2/3/4";
	case 0x58465342: return "xfs";
	case 0x9123683E: return "btrfs";
	case 0x6969: return "nfs";
	}
	return "?";
}

/* mount point, fs type, source and options of the mount holding path */
static void mount_info(const char *path, char *out, size_t ol)
{
	FILE *f = fopen("/proc/self/mountinfo", "r");
	char line[4096];
	size_t best = 0;

	snprintf(out, ol, "?");
	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		char mp[PATH_MAX], mo[1024], ft[256], src[PATH_MAX], so[1024], *sep, *o;
		size_t l;

		sep = strstr(line, " - ");
		if (!sep || sscanf(line, "%*s %*s %*s %*s %4095s %1023s", mp, mo) != 2 ||
		    sscanf(sep + 3, "%255s %4095s %1023s", ft, src, so) != 3)
			continue;
		for (char *r = mp, *w = mp; ; r++, w++) {	/* unescape \040 etc */
			if (r[0] == '\\' && r[1] && r[2] && r[3]) {
				*w = (char)strtol((char[]){ r[1], r[2], r[3], 0 }, NULL, 8);
				r += 3;
			} else {
				*w = *r;
			}
			if (!*r)
				break;
		}
		l = strlen(mp);
		if (strncmp(path, mp, l) || (l > 1 && path[l] && path[l] != '/') || l < best)
			continue;
		best = l;
		snprintf(out, ol, "%s type %s from %s, %s,%s", mp, ft, src, mo, so);
		o = strstr(mo, "noatime");
		g_noatime = o != NULL;
	}
	fclose(f);
}

/* 123, 64K, 4M, 4G (powers of 1024) */
static long long size_arg(const char *s)
{
	char *e;
	long long v = strtoll(s, &e, 0);

	switch (*e) {
	case 'k': case 'K': v <<= 10; e++; break;
	case 'm': case 'M': v <<= 20; e++; break;
	case 'g': case 'G': v <<= 30; e++; break;
	}
	return *e || v < 0 ? -1 : v;
}

static void usage(void)
{
	printf(
"usage: fuse_posix [options] DIR\n"
"       fuse_posix --serve DIR                (peer side over stdin/stdout, run by ssh)\n"
"       fuse_posix --listen [ADDR:]PORT DIR   (peer side over TCP)\n"
"\n"
"Checks POSIX.1-2024 behaviour of the file system holding DIR.  Tests named\n"
"remote.* need a second node: DIR as seen by another client of the same file\n"
"system (another machine, or a second mount on this one, which has its own\n"
"page cache and its own FUSE connection).\n"
"\n"
"  -p PEER   the peer's path to the same directory DIR:\n"
"              /path          a second mount on this host\n"
"              host:/path     another node, the peer runs over ssh\n"
"              tcp:host:port  another node running 'fuse_posix --listen'\n"
"  -S PATH   fuse_posix binary on the ssh peer (default: this binary's path)\n"
"  --same-mount  allow a peer on this kernel and mount, which only checks\n"
"            fuse_posix itself (refused otherwise)\n"
"  -f LIST   run only tests whose name contains one of the comma separated words\n"
"  -x LIST   skip tests whose name contains one of the words\n"
"  -P        POSIX only: skip tests tagged [Linux]\n"
"  -l        list the tests with their POSIX references\n"
"  -t MS     timestamp settle delay (default: probed, 30 or 1100 ms)\n"
"  -T SEC    per-test timeout (default 120)\n"
"  -n OPS    fsx operations (default 2000)\n"
"  --fsx-size N  fsx file window, 4K to 1G (default 1M; K, M, G suffixes);\n"
"            single operations reach up to N/16, at most 4M\n"
"  --fsx-base N  start of the window in the file, rounded down to a page\n"
"            (--fsx-base 4095M --fsx-size 2M crosses 4 GiB)\n"
"  -s SEED   random seed (printed at start)\n"
"  -k        keep the test directories\n"
"  -v        print requirement and reference for every test\n"
"\n"
"Root enables the ownership tests; DAC tests then run as uid %d, which needs\n"
"allow_other on a FUSE mount.  Exit status: 0 no FAIL, 1 a FAIL, 2 setup error.\n",
	       NOBODY);
}

/*
 * Node B must be another client: its own kernel, or at least its own mount
 * (superblock, page cache, FUSE connection).  The same kernel and device
 * means the same mount (-p DIR DIR, ssh to localhost, a bind mount), where
 * every remote test passes without testing anything between clients.
 */
static int peer_same_mount(const char *real)
{
	uint64_t bid[2];
	struct stat st;

	boot_id(bid);
	if (!bid[0] || bid[0] != g_peer_id.boot[0] || bid[1] != g_peer_id.boot[1] || stat(real, &st))
		return 0;
	if (st.st_dev != g_peer_id.dev) {
		printf("           same kernel as node A, another mount (device %u:%u, node A %u:%u)\n",
		       major(g_peer_id.dev), minor(g_peer_id.dev), major(st.st_dev), minor(st.st_dev));
		return 0;
	}
	if (g_same_mount) {
		printf("           same kernel and mount as node A (--same-mount): the remote tests share one\n"
		       "           page cache and check fuse_posix itself, not the file system between clients\n");
		return 0;
	}
	fflush(stdout);
	fprintf(stderr, "fuse_posix: node B runs on this kernel and serves the same mount (device %u:%u): the remote tests would share one page cache and test nothing between clients.  Name a second mount or another node with -p, or add --same-mount to check fuse_posix itself\n",
		major(st.st_dev), minor(st.st_dev));
	rm_rf(g_base);
	return 1;
}

int main(int argc, char **argv)
{
	static const struct option lo[] = {
		{ "serve", required_argument, NULL, 1 },
		{ "listen", required_argument, NULL, 2 },
		{ "same-mount", no_argument, NULL, 3 },
		{ "fsx-size", required_argument, NULL, 4 },
		{ "fsx-base", required_argument, NULL, 5 },
		{ "help", no_argument, NULL, 'h' },
		{ 0 }
	};
	const char *peer = NULL, *rbin = NULL;
	int counts[R_NRES] = { 0 }, c, total = 0;
	char real[PATH_MAX], info[2048], self[PATH_MAX];
	struct stat st;
	struct statfs sf;
	double t0;
	char *failed = calloc(1, 65536), *warned = calloc(1, 65536);

	/* exec tests run a copy of this binary as a probe */
	if (argc >= 3 && !strcmp(argv[1], "--probe")) {
		signal(SIGPIPE, SIG_IGN);
		if (fcntl(3, F_GETFD) >= 0)
			(void)!write(3, "R", 1);
		if (argc > 3)
			usleep(atoi(argv[3]) * 1000);
		return atoi(argv[2]);
	}
	g_ps = sysconf(_SC_PAGESIZE);
	g_seed = (unsigned)time(NULL) ^ ((unsigned)getpid() << 16);
	while ((c = getopt_long(argc, argv, "p:S:f:x:Plt:T:n:s:kvh", lo, NULL)) != -1) {
		switch (c) {
		case 1:
			serve(0, 1, optarg);
		case 2:
			if (optind >= argc) {
				usage();
				return 2;
			}
			return listen_serve(optarg, argv[optind]);
		case 3: g_same_mount = 1; break;
		case 4:
		case 5: {
			long long v = size_arg(optarg);

			if (v < 0 || (c == 4 && (v < 4096 || v > (1LL << 30)))) {
				fprintf(stderr, "fuse_posix: --%s %s: want a size%s\n", c == 4 ? "fsx-size" : "fsx-base",
					optarg, c == 4 ? " from 4K to 1G" : "");
				return 2;
			}
			*(c == 4 ? &g_fsx_size : &g_fsx_base) = v;
			break;
		}
		case 'p': peer = optarg; break;
		case 'S': rbin = optarg; break;
		case 'f': g_filter = optarg; break;
		case 'x': g_exclude = optarg; break;
		case 'P': g_posix_only = 1; break;
		case 'l': list_tests(); return 0;
		case 't': g_tsdelay_ms = atoi(optarg); break;
		case 'T': g_timeout = atoi(optarg); break;
		case 'n': g_fsx_ops = atoi(optarg); break;
		case 's': g_seed = strtoul(optarg, NULL, 0); break;
		case 'k': g_keep = 1; break;
		case 'v': g_verbose = 1; break;
		case 'h': usage(); return 0;
		default: usage(); return 2;
		}
	}
	if (optind != argc - 1) {
		usage();
		return 2;
	}
	g_fsx_base &= ~(long long)(g_ps - 1);
	if (!realpath(argv[optind], real) || stat(real, &st) || !S_ISDIR(st.st_mode)) {
		fprintf(stderr, "fuse_posix: %s: not a directory\n", argv[optind]);
		return 2;
	}
	signal(SIGPIPE, SIG_IGN);
	g_color = isatty(1);
	snprintf(g_relbase, sizeof(g_relbase), "fuse_posix.%d", getpid());
	snprintf(g_base, sizeof(g_base), "%s/%s", real, g_relbase);
	if (mkdir(g_base, 0777) || chmod(g_base, 0777)) {
		fprintf(stderr, "fuse_posix: mkdir %s: %s\n", g_base, strerror(errno));
		return 2;
	}
	statfs(real, &sf);
	mount_info(real, info, sizeof(info));
	printf("fuse_posix: POSIX.1-2024 (IEEE Std 1003.1-2024, Issue 8) checks, references below\n"
	       "  %s\n", POSIX_URL);
	printf("  node A : %s (%s, magic 0x%lx)\n           mount %s\n", real, fs_name(sf.f_type),
	       (unsigned long)sf.f_type, info);

	if (g_tsdelay_ms < 0) {
		char probe[PATH_MAX + 16];

		snprintf(probe, sizeof(probe), "%s/.probe", g_base);
		g_tsdelay_ms = 30;
		if (!mkfile(probe, "x", 1) && !stat(probe, &st) && st.st_mtim.tv_nsec == 0 &&
		    st.st_ctim.tv_nsec == 0)
			g_tsdelay_ms = 1100;
		unlink(probe);
	}

	if (peer) {
		char tok[PATH_MAX + 16], b[64] = "";
		int fd;

		if (!rbin) {
			ssize_t l = readlink("/proc/self/exe", self, sizeof(self) - 1);

			self[l > 0 ? l : 0] = 0;
			rbin = self;
		}
		if (peer_connect(peer, rbin) || peer_hello(info, sizeof(info))) {
			fprintf(stderr, "fuse_posix: cannot start the peer %s\n", peer);
			rm_rf(g_base);
			return 2;
		}
		printf("  node B : %s (%s)\n", peer, info);
		snprintf(tok, sizeof(tok), "%s/.marker", g_base);
		snprintf(b, sizeof(b), "%u", g_seed);
		mkfile(tok, b, strlen(b));
		snprintf(g_rdir, sizeof(g_rdir), "%s", g_relbase);
		fd = r_open(".marker", O_RDONLY, 0);
		memset(tok, 0, sizeof(tok));
		if (fd < 0 || r_pread(fd, tok, 63, 0) != (ssize_t)strlen(b) || strcmp(tok, b)) {
			fprintf(stderr, "fuse_posix: node B does not see %s/.marker written here (%s): -p must name the same directory\n",
				g_relbase, fd < 0 ? strerror(errno) : "wrong content");
			rm_rf(g_base);
			return 2;
		}
		r_close(fd);
		if (peer_same_mount(real))
			return 2;
		if (!peer_clock())
			printf("  clocks : node B %+.1f ms from node A (+-%.1f ms)%s\n", g_clock_off * 1e3, g_clock_err * 1e3,
			       clocks_differ() ? ", more than the timestamp delay: cross-node time order is a WARN" : "");
	}
	printf("  euid %u%s, page size %ld, timestamp delay %d ms, fsx ops %d on [%lld,+%lld), seed %u (-s to repeat)\n\n",
	       geteuid(), geteuid() ? " (root-only tests skipped)" : "", g_ps, g_tsdelay_ms, g_fsx_ops, g_fsx_base,
	       g_fsx_size, g_seed);
	fflush(stdout);

	t0 = now_s();
	for (unsigned s = 0; s < ARRAY_SIZE(g_sets); s++) {
		const struct test *set = g_sets[s].t;
		int n = *g_sets[s].n;

		for (int i = 0; i < n; i++) {
			const struct test *t = &set[i];
			struct result res;
			int r;

			if ((g_filter && !match(t->name, g_filter)) || (g_exclude && match(t->name, g_exclude)))
				continue;
			if (g_posix_only && (t->flags & T_LINUX))
				continue;
			r = run_one(t, &res);
			counts[r]++;
			total++;
			print_result(t, r, &res);
			if (r == R_FAIL && strlen(failed) < 65000)
				strcat(strcat(failed, " "), t->name);
			if (r == R_WARN && strlen(warned) < 65000)
				strcat(strcat(warned, " "), t->name);
		}
	}
	printf("\n== %d tests: %d PASS, %d FAIL, %d WARN, %d SKIP in %.1f s\n", total, counts[R_PASS],
	       counts[R_FAIL], counts[R_WARN], counts[R_SKIP], now_s() - t0);
	if (failed[0])
		printf("FAIL:%s\n", failed);
	if (warned[0])
		printf("WARN:%s\n", warned);
	if (!g_have_peer)
		printf("NOTE: the remote.* (two-node) tests were skipped; pass -p (see -h)\n");
	if (!g_keep) {
		char m[PATH_MAX + 16];

		snprintf(m, sizeof(m), "%s/.marker", g_base);
		unlink(m);
		rmdir(g_base);
	}
	return counts[R_FAIL] ? 1 : 0;
}
