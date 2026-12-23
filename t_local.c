// SPDX-License-Identifier: GPL-2.0
/* Single-node checks: everything goes through the one mount under test. */
#include "fp.h"

/* ------------------------------------------------------------ open */

static int t_open_enoent(void)
{
	EXPECT_ERR(open("nonexistent", O_RDONLY), ENOENT);
	EXPECT_ERR(open("nonexistent/f", O_RDONLY), ENOENT);
	EXPECT_ERR(open("nonexistent/f", O_CREAT | O_WRONLY, 0644), ENOENT);
	EXPECT_ERR(open("", O_RDONLY), ENOENT);
	EXPECT_ERR(unlink("nonexistent"), ENOENT);
	EXPECT_ERR(access("nonexistent", F_OK), ENOENT);
	return R_PASS;
}

static int t_open_excl(void)
{
	struct stat st;

	close(TRY(open("f", O_CREAT | O_EXCL | O_WRONLY, 0644)));
	EXPECT_ERR(open("f", O_CREAT | O_EXCL | O_WRONLY, 0644), EEXIST);
	TRY(mkdir("d", 0755));
	EXPECT_ERR(open("d", O_CREAT | O_EXCL | O_RDONLY, 0644), EEXIST, EISDIR);	/* both apply: XSH 2.3 */
	TRY(symlink("dangling", "l"));
	EXPECT_ERR(open("l", O_CREAT | O_EXCL | O_WRONLY, 0644), EEXIST);
	CHECK(lstat("dangling", &st) < 0, "O_CREAT|O_EXCL on a dangling symlink created its target");
	return R_PASS;
}

static int t_open_creat_existing(void)
{
	char b[16] = { 0 };
	struct stat st;
	int fd;

	TRY(mkfile("f", "hello", 5));
	TRY(chmod("f", 0600));
	fd = TRY(open("f", O_CREAT | O_RDWR, 0777));
	TRY(fstat(fd, &st));
	CHECK(st.st_size == 5, "O_CREAT without O_TRUNC changed the size to %lld", (long long)st.st_size);
	CHECK((st.st_mode & 07777) == 0600, "O_CREAT on an existing file changed the mode to %o",
	      st.st_mode & 07777);
	CHECK(read(fd, b, sizeof(b)) == 5 && !memcmp(b, "hello", 5), "content changed");
	return R_PASS;
}

static int t_open_creat_rdonly_mode(void)
{
	int fd;

	NEED_UNPRIV();
	fd = TRY(open("ro", O_CREAT | O_EXCL | O_RDWR, 0444));
	CHECK(write(fd, "data", 4) == 4,
	      "write through the fd of the creating open failed: %s (server opened the new 0444 file again?)",
	      en(errno));
	TRY(close(fd));
	EXPECT_ERR(open("ro", O_RDWR), EACCES);
	return R_PASS;
}

static int t_open_trunc(void)
{
	struct stat a, b;
	char c;
	int fd;

	TRY(mkfile_c("f", 'x', 10000));
	TRY(chmod("f", 0640));
	TRY(stat("f", &a));
	tsleep();
	fd = TRY(open("f", O_WRONLY | O_TRUNC));
	TRY(fstat(fd, &b));
	CHECK(b.st_size == 0, "size %lld after O_TRUNC", (long long)b.st_size);
	CHECK((b.st_mode & 07777) == 0640 && b.st_uid == a.st_uid && b.st_gid == a.st_gid,
	      "open(O_TRUNC) changed mode or owner: %o %u:%u, was %o %u:%u", b.st_mode & 07777, b.st_uid, b.st_gid,
	      a.st_mode & 07777, a.st_uid, a.st_gid);
	TS_NEWER(a, b, st_mtim, "open(O_TRUNC)");
	TS_NEWER(a, b, st_ctim, "open(O_TRUNC)");
	close(fd);
	fd = TRY(open("f", O_RDONLY));
	CHECK(read(fd, &c, 1) == 0, "data left after O_TRUNC");
	return R_PASS;
}

static int t_open_trunc_empty(void)
{
	struct stat a, b;

	TRY(mkfile("f", "", 0));
	TRY(stat("f", &a));
	tsleep();
	close(TRY(open("f", O_WRONLY | O_TRUNC)));
	TRY(stat("f", &b));
	TS_NEWER(a, b, st_mtim, "open(O_TRUNC) of an empty file");
	TS_NEWER(a, b, st_ctim, "open(O_TRUNC) of an empty file");
	return R_PASS;
}

static int t_create_umask(void)
{
	static const struct { mode_t um, mode, want; } c[] = {
		{ 022, 0666, 0644 }, { 077, 0666, 0600 }, { 0, 0777, 0777 }, { 027, 0751, 0750 },
	};
	struct stat st;
	char n[32];

	for (unsigned i = 0; i < ARRAY_SIZE(c); i++) {
		umask(c[i].um);
		snprintf(n, sizeof(n), "f%u", i);
		close(TRY(open(n, O_CREAT | O_EXCL | O_WRONLY, c[i].mode)));
		TRY(stat(n, &st));
		CHECK(S_ISREG(st.st_mode) && (st.st_mode & 07777) == c[i].want,
		      "umask %03o, open mode %03o: file mode %o, want %o",
		      c[i].um, c[i].mode, st.st_mode & 07777, c[i].want);
		snprintf(n, sizeof(n), "d%u", i);
		TRY(mkdir(n, c[i].mode));
		TRY(stat(n, &st));
		CHECK(S_ISDIR(st.st_mode) && (st.st_mode & 0777) == c[i].want,
		      "umask %03o, mkdir mode %03o: dir mode %o, want %o",
		      c[i].um, c[i].mode, st.st_mode & 0777, c[i].want);
	}
	umask(022);
	return R_PASS;
}

static int t_create_owner(void)
{
	struct stat st, d;
	const char *names[] = { "f", "dir", "lnk", "fifo" };

	close(TRY(open("f", O_CREAT | O_EXCL | O_WRONLY, 0644)));
	TRY(mkdir("dir", 0755));
	TRY(symlink("f", "lnk"));
	TRY(mkfifo("fifo", 0644));
	TRY(stat(".", &d));
	for (unsigned i = 0; i < ARRAY_SIZE(names); i++) {
		TRY(lstat(names[i], &st));
		CHECK(st.st_uid == geteuid(), "%s: owner uid %u, creator euid %u", names[i],
		      st.st_uid, geteuid());
		CHECK(st.st_gid == getegid() || st.st_gid == d.st_gid,
		      "%s: group %u, neither egid %u nor parent's %u", names[i], st.st_gid,
		      getegid(), d.st_gid);
	}
	if (geteuid() == 0) {
		if (drop_to(NOBODY, NOBODY) || access(".", W_OK)) {
			SOFT("could not repeat as uid %d (allow_other?)", NOBODY);
			DONE();
		}
		close(TRY(open("g", O_CREAT | O_EXCL | O_WRONLY, 0644)));
		TRY(stat("g", &st));
		CHECK(st.st_uid == NOBODY && (st.st_gid == NOBODY || st.st_gid == d.st_gid),
		      "file created by uid %d is owned by %u:%u (server does not use the caller's credentials)",
		      NOBODY, st.st_uid, st.st_gid);
	}
	DONE();
}

static int t_open_enotdir(void)
{
	struct stat st;

	TRY(mkfile("f", "x", 1));
	EXPECT_ERR(open("f/x", O_RDONLY), ENOTDIR);
	EXPECT_ERR(open("f/x", O_CREAT | O_WRONLY, 0644), ENOTDIR);
	EXPECT_ERR(open("f/", O_RDONLY), ENOTDIR);
	EXPECT_ERR(stat("f/", &st), ENOTDIR);
	EXPECT_ERR(mkdir("f/d", 0755), ENOTDIR);
	TRY(symlink("f", "l"));
	EXPECT_ERR(open("l/", O_RDONLY), ENOTDIR);
	return R_PASS;
}

static int t_open_dir_write(void)
{
	char b[16];
	int fd;

	TRY(mkdir("d", 0755));
	EXPECT_ERR(open("d", O_WRONLY), EISDIR);
	EXPECT_ERR(open("d", O_RDWR), EISDIR);
	fd = TRY(open("d", O_RDONLY));
	errno = 0;
	if (read(fd, b, sizeof(b)) >= 0)
		SOFT("read() of a directory succeeded (allowed where the implementation lets directories be read)");
	else
		CHECK(errno == EISDIR, "read() of a directory failed with %s, want EISDIR", en(errno));
	EXPECT_ERR(write(fd, b, 1), EBADF);
	DONE();
}

static int t_open_flags(void)
{
	TRY(mkfile("f", "x", 1));
	TRY(mkdir("d", 0755));
	TRY(symlink("f", "lf"));
	TRY(symlink("d", "ld"));
	EXPECT_ERR(open("f", O_RDONLY | O_DIRECTORY), ENOTDIR);
	close(TRY(open("d", O_RDONLY | O_DIRECTORY)));
	close(TRY(open("ld", O_RDONLY | O_DIRECTORY)));
	EXPECT_ERR(open("lf", O_RDONLY | O_NOFOLLOW), ELOOP);
	EXPECT_ERR(open("ld", O_RDONLY | O_NOFOLLOW | O_DIRECTORY), ELOOP, ENOTDIR);
	close(TRY(open("f", O_RDONLY | O_NOFOLLOW)));
	return R_PASS;
}

static int t_open_nametoolong(void)
{
	struct stat st;
	long nm;
	char *n;
	int fd;

	/* _POSIX_NO_TRUNC is mandatory in POSIX.1-2024: a longer component is always an error */
	errno = 0;
	nm = pathconf(".", _PC_NAME_MAX);
	if (nm == -1 && !errno)
		SKIP("pathconf(_PC_NAME_MAX): no limit");
	CHECK(nm > 0, "pathconf(_PC_NAME_MAX): %s", en(errno));
	if (nm > 4000)
		SKIP("NAME_MAX is %ld: too long to test", nm);
	n = malloc(nm + 2);
	memset(n, 'n', nm + 1);
	n[nm + 1] = 0;
	EXPECT_ERR(open(n, O_CREAT | O_WRONLY, 0644), ENAMETOOLONG);
	EXPECT_ERR(stat(n, &st), ENAMETOOLONG, ENOENT);	/* it does not exist either: XSH 2.3 */
	EXPECT_ERR(mkdir(n, 0755), ENAMETOOLONG);
	n[nm] = 0;
	fd = open(n, O_CREAT | O_WRONLY, 0644);
	CHECK(fd >= 0, "a name of exactly NAME_MAX (%ld) bytes was rejected: %s", nm, en(errno));
	close(fd);
	DONE();
}

/*
 * O_CREAT and a trailing slash (Issue 8): ENOENT or ENOTDIR, ENOENT not if
 * the name without the slash exists; nothing is created.  Linux's VFS gives
 * EISDIR for every such path, on every file system.
 */
static int t_open_creat_slash(void)
{
	static const char *const p[] = { "new/", "f/", "d/" };
	struct stat st;

	TRY(mkfile("f", "x", 1));
	TRY(mkdir("d", 0755));
	for (unsigned i = 0; i < ARRAY_SIZE(p); i++) {
		int fd;

		errno = 0;
		fd = open(p[i], O_CREAT | O_WRONLY, 0644);
		CHECK(fd < 0, "open(\"%s\", O_CREAT) succeeded", p[i]);
		if (errno == EISDIR) {
			SOFT("open(\"%s\", O_CREAT) fails with EISDIR (Linux VFS; POSIX: %s)", p[i],
			     i ? "ENOTDIR" : "ENOENT or ENOTDIR");
			continue;
		}
		CHECK(errno == ENOTDIR || (i == 0 && errno == ENOENT), "open(\"%s\", O_CREAT) failed with %s, want %s",
		      p[i], en(errno), i ? "ENOTDIR (the name without the slash exists)" : "ENOENT or ENOTDIR");
	}
	CHECK(lstat("new", &st) < 0, "a failed open(\"new/\", O_CREAT) created \"new\"");
	DONE();
}

/*
 * Issue 8: a name that is not a portable filename may be refused with
 * EILSEQ; any other error is wrong, and a refused name must not exist.
 */
static int t_open_eilseq(void)
{
	static const char *const nm[] = { "a\nb", "\xff\xfe", "caf\xc3\xa9" };
	struct stat st;

	for (unsigned i = 0; i < ARRAY_SIZE(nm); i++) {
		char d[16];
		int fd;

		errno = 0;
		fd = open(nm[i], O_CREAT | O_EXCL | O_WRONLY, 0644);
		if (fd >= 0) {
			close(fd);
			CHECK(!lstat(nm[i], &st), "created name %u cannot be found again: %s", i, en(errno));
		} else {
			CHECK(errno == EILSEQ, "open(O_CREAT) of name %u (not a portable filename) failed with %s, want EILSEQ or success",
			      i, en(errno));
			CHECK(lstat(nm[i], &st) < 0, "open(O_CREAT) of name %u failed but created it", i);
		}
		snprintf(d, sizeof(d), "%s.d", nm[i]);
		errno = 0;
		if (mkdir(d, 0755))
			CHECK(errno == EILSEQ, "mkdir of name %u failed with %s, want EILSEQ or success", i, en(errno));
	}
	return R_PASS;
}

static int t_perm_eacces(void)
{
	struct stat st;
	int c;

	NEED_UNPRIV();
	TRY(mkfile("f", "x", 1));
	TRY(chmod("f", 0));
	EXPECT_ERR(open("f", O_RDONLY), EACCES);
	EXPECT_ERR(open("f", O_WRONLY), EACCES);
	EXPECT_ERR(truncate("f", 0), EACCES);
	TRY(chmod("f", 0444));
	EXPECT_ERR(open("f", O_WRONLY), EACCES);
	close(TRY(open("f", O_RDONLY)));
	TRY(chmod("f", 0222));
	EXPECT_ERR(open("f", O_RDONLY), EACCES);
	c = open("f", O_WRONLY);
	CHECK(c >= 0, "O_WRONLY open of a mode 0222 file: %s (a server that opens O_RDWR for the writeback cache fails this)",
	      en(errno));
	close(c);
	TRY(mkdir("d", 0755));
	TRY(mkfile("d/g", "x", 1));
	TRY(chmod("d", 0555));
	EXPECT_ERR(open("d/new", O_CREAT | O_WRONLY, 0644), EACCES);
	EXPECT_ERR(unlink("d/g"), EACCES);
	EXPECT_ERR(mkdir("d/sub", 0755), EACCES);
	EXPECT_ERR(rename("d/g", "moved"), EACCES);
	TRY(chmod("d", 0644));
	EXPECT_ERR(stat("d/g", &st), EACCES);
	EXPECT_ERR(open("d/g", O_RDONLY), EACCES);
	TRY(chmod("d", 0311));
	EXPECT_ERR(open("d", O_RDONLY | O_DIRECTORY), EACCES);
	close(TRY(open("d/g", O_RDONLY)));
	TRY(chmod("d", 0755));
	return R_PASS;
}

/* ------------------------------------------------------------ read/write */

static int t_rw_basic(void)
{
	size_t n = (1 << 20) + 4097;
	unsigned char *w = malloc(n), *r = malloc(n + 16), *w2 = malloc(3000);
	ssize_t k;
	long d;
	int fd;

	pattern(w, n, 1);
	fd = TRY(open("f", O_CREAT | O_WRONLY | O_TRUNC, 0644));
	k = write(fd, w, n);
	CHECK(k == (ssize_t)n, "write returned %zd of %zu (%s)", k, n, k < 0 ? en(errno) : "short");
	CHECK(close(fd) == 0, "close after write failed: %s", en(errno));
	fd = TRY(open("f", O_RDWR));
	k = pread_full(fd, r, n + 16, 0);
	CHECK(k == (ssize_t)n, "read back %zd bytes, wrote %zu", k, n);
	d = memdiff(w, r, n);
	CHECK(d < 0, "data differs at offset %ld (0x%02x, want 0x%02x)", d, r[d], w[d]);
	pattern(w2, 3000, 2);
	CHECK(pwrite(fd, w2, 3000, 4095) == 3000, "unaligned pwrite failed");
	memcpy(w + 4095, w2, 3000);
	CHECK(pread_full(fd, r, n, 0) == (ssize_t)n, "short read");
	d = memdiff(w, r, n);
	CHECK(d < 0, "after an unaligned overwrite data differs at offset %ld", d);
	return R_PASS;
}

static int t_rw_eof(void)
{
	char b[4096];
	int fd;

	TRY(mkfile_c("f", 'e', 1000));
	fd = TRY(open("f", O_RDONLY));
	CHECK(pread(fd, b, 4096, 900) == 100, "pread of 4096 at 900 of a 1000 byte file did not return 100");
	CHECK(pread(fd, b, 10, 1000) == 0, "pread at EOF did not return 0");
	CHECK(pread(fd, b, 10, 5000) == 0, "pread past EOF did not return 0");
	CHECK(lseek(fd, 0, SEEK_END) == 1000, "SEEK_END is not 1000");
	CHECK(read(fd, b, 10) == 0, "read at EOF did not return 0");
	CHECK(read(fd, b, 0) == 0, "read of 0 bytes did not return 0");
	EXPECT_ERR(pread(fd, b, 1, -1), EINVAL);
	CHECK(lseek(fd, 0, SEEK_CUR) == 1000, "a failed pread() moved the file offset");
	return R_PASS;
}

static int t_rw_offsets(void)
{
	char b[64];
	struct stat st;
	int fd, fd2, fd3;

	fd = TRY(open("f", O_CREAT | O_RDWR | O_TRUNC, 0644));
	CHECK(write(fd, "0123456789", 10) == 10, "write");
	CHECK(lseek(fd, 0, SEEK_CUR) == 10, "file offset is not 10 after writing 10 bytes");
	CHECK(pwrite(fd, "PW", 2, 100) == 2, "pwrite");
	CHECK(lseek(fd, 0, SEEK_CUR) == 10, "pwrite moved the file offset");
	CHECK(pread(fd, b, 4, 0) == 4 && !memcmp(b, "0123", 4), "pread");
	CHECK(lseek(fd, 0, SEEK_CUR) == 10, "pread moved the file offset");
	CHECK(read(fd, b, 5) == 5 && first_not(b, 0, 5) < 0, "hole between 10 and 100 does not read as zero");
	CHECK(lseek(fd, 0, SEEK_CUR) == 15, "read did not advance the offset");
	fd2 = TRY(dup(fd));
	TRY(lseek(fd, 7, SEEK_SET));
	CHECK(lseek(fd2, 0, SEEK_CUR) == 7, "dup()ed descriptors do not share the file offset");
	fd3 = TRY(open("f", O_RDONLY));
	CHECK(lseek(fd3, 0, SEEK_CUR) == 0, "a separate open shares the file offset");
	EXPECT_ERR(lseek(fd, -1, SEEK_SET), EINVAL);
	EXPECT_ERR(lseek(fd, -1000, SEEK_END), EINVAL);
	EXPECT_ERR(lseek(fd, 0, 12345), EINVAL);
	CHECK(lseek(fd, 0, SEEK_CUR) == 7, "a failed lseek() moved the file offset to %lld",
	      (long long)lseek(fd, 0, SEEK_CUR));
	CHECK(lseek(fd, 1 << 20, SEEK_SET) == 1 << 20, "lseek past EOF");
	TRY(fstat(fd, &st));
	CHECK(st.st_size == 102, "lseek past EOF changed the size to %lld", (long long)st.st_size);
	CHECK(lseek(fd, -2, SEEK_END) == 100, "SEEK_END relative offset");
	return R_PASS;
}

static int t_rw_ebadf(void)
{
	struct stat st;
	char b[4];
	int ro, wo;

	TRY(mkfile("f", "abc", 3));
	ro = TRY(open("f", O_RDONLY));
	wo = TRY(open("f", O_WRONLY));
	EXPECT_ERR(write(ro, "x", 1), EBADF);
	EXPECT_ERR(pwrite(ro, "x", 1, 0), EBADF);
	EXPECT_ERR(read(wo, b, 1), EBADF);
	EXPECT_ERR(pread(wo, b, 1, 0), EBADF);
	EXPECT_ERR(ftruncate(ro, 0), EBADF, EINVAL);
	close(ro);
	EXPECT_ERR(read(ro, b, 1), EBADF);
	EXPECT_ERR(fstat(ro, &st), EBADF);
	return R_PASS;
}

static int t_rw_zero_len_write(void)
{
	struct stat a, b;
	int fd;

	TRY(mkfile_c("f", 'z', 100));
	TRY(stat("f", &a));
	tsleep();
	fd = TRY(open("f", O_WRONLY));
	CHECK(write(fd, "x", 0) == 0, "write of 0 bytes did not return 0");
	CHECK(pwrite(fd, "x", 0, 500) == 0, "pwrite of 0 bytes did not return 0");
	TRY(close(fd));
	TRY(stat("f", &b));
	CHECK(b.st_size == 100, "zero-length write changed the size to %lld", (long long)b.st_size);
	TS_SAME(a, b, st_mtim, "zero-length write");
	TS_SAME(a, b, st_ctim, "zero-length write");
	return R_PASS;
}

static int t_rw_hole(void)
{
	size_t n = 1000010;
	char *b = malloc(n + 16);
	struct stat st;
	long d;
	int fd;

	fd = TRY(open("f", O_CREAT | O_RDWR | O_TRUNC, 0644));
	CHECK(write(fd, "AAAAAAAAAA", 10) == 10, "write");
	TRY(lseek(fd, 1000000, SEEK_SET));
	CHECK(write(fd, "BBBBBBBBBB", 10) == 10, "write after lseek past EOF");
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)n, "size %lld, want %zu", (long long)st.st_size, n);
	CHECK(pread_full(fd, b, n + 16, 0) == (ssize_t)n, "short read");
	d = first_not(b + 10, 0, 1000000 - 10);
	CHECK(d < 0, "gap does not read as zero at offset %ld", d + 10);
	close(fd);
	fd = TRY(open("g", O_CREAT | O_RDWR | O_TRUNC, 0644));
	CHECK(write(fd, b, 100) == 100, "write");
	CHECK(pwrite(fd, "D", 1, 3000) == 1, "pwrite past EOF");
	CHECK(pread_full(fd, b, 3001, 0) == 3001, "short read");
	d = first_not(b + 100, 0, 2900);
	CHECK(d < 0, "gap inside the EOF page does not read as zero at offset %ld", d + 100);
	return R_PASS;
}

static int t_rw_large_offset(void)
{
	off_t off = (5LL << 30) + 7;
	char b[8], z[8];
	struct stat st;
	ssize_t k;
	int fd;

	fd = TRY(open("f", O_CREAT | O_RDWR | O_TRUNC, 0644));
	k = pwrite(fd, "END", 3, off);
	if (k < 0 && errno == EFBIG)
		SKIP("5 GiB offset rejected: EFBIG");
	CHECK(k >= 0 || errno != EINVAL,
	      "pwrite at 5 GiB failed with EINVAL; EINVAL is for a negative offset, EFBIG for one beyond the maximum file size");
	CHECK(k == 3, "pwrite at 5 GiB: %s", k < 0 ? en(errno) : "short");
	TRY(fstat(fd, &st));
	CHECK(st.st_size == off + 3, "size %lld, want %lld", (long long)st.st_size, (long long)off + 3);
	CHECK(pread(fd, b, 3, off) == 3 && !memcmp(b, "END", 3), "data at 5 GiB lost");
	CHECK(pread(fd, z, 8, (1LL << 32) - 4) == 8 && first_not(z, 0, 8) < 0, "hole at 4 GiB not zero");
	CHECK(pwrite(fd, "ABCDEFGH", 8, (1LL << 32) - 4) == 8, "pwrite across 4 GiB");
	CHECK(pread(fd, b, 8, (1LL << 32) - 4) == 8 && !memcmp(b, "ABCDEFGH", 8),
	      "data across the 4 GiB boundary corrupted (32 bit offset truncation?)");
	CHECK(lseek(fd, 0, SEEK_END) == off + 3, "SEEK_END");
	ftruncate(fd, 0);
	return R_PASS;
}

static int t_rw_append(void)
{
	char b[32] = { 0 };
	ssize_t k;
	int fa, fw;

	TRY(mkfile("f", "0123456789", 10));
	fa = TRY(open("f", O_WRONLY | O_APPEND));
	fw = TRY(open("f", O_WRONLY));
	TRY(lseek(fa, 0, SEEK_SET));
	CHECK(write(fa, "abc", 3) == 3, "write");
	CHECK(lseek(fa, 0, SEEK_CUR) == 13, "offset after the O_APPEND write is %lld, want 13",
	      (long long)lseek(fa, 0, SEEK_CUR));
	CHECK(pwrite(fw, "W", 1, 20) == 1, "pwrite");
	CHECK(write(fa, "Z", 1) == 1, "write");
	k = readfile("f", b, sizeof(b));
	CHECK(k == 22, "size %zd after appends, want 22", k);
	CHECK(!memcmp(b, "0123456789abc", 13) && b[20] == 'W' && b[21] == 'Z' &&
	      first_not(b + 13, 0, 7) < 0, "O_APPEND data not written at the end of file");
	return R_PASS;
}

static int t_rw_append_pwrite(void)
{
	char b[16];
	ssize_t k;
	int fd;

	TRY(mkfile("f", "0123456789", 10));
	fd = TRY(open("f", O_RDWR | O_APPEND));
	CHECK(pwrite(fd, "X", 1, 0) == 1, "pwrite: %s", en(errno));
	k = readfile("f", b, sizeof(b));
	if (k == 10 && b[0] == 'X')
		return R_PASS;
	if (k == 11 && b[10] == 'X') {
		SOFT("pwrite on an O_APPEND fd appended (documented Linux deviation, pwrite(2) BUGS)");
		DONE();
	}
	FAIL("pwrite on an O_APPEND fd wrote neither at offset 0 nor at EOF (size %zd)", k);
}

static int t_rw_cross_fd(void)
{
	char b[16384], w[100];
	struct stat st;
	int f1, f2, s;
	pid_t p;

	TRY(mkfile_c("f", 'a', 8192));
	f1 = TRY(open("f", O_RDWR));
	f2 = TRY(open("f", O_RDONLY));
	CHECK(pread_full(f2, b, 8192, 0) == 8192, "read");
	memset(w, 'b', 100);
	CHECK(pwrite(f1, w, 100, 4000) == 100, "pwrite");
	CHECK(pread_full(f2, b, 8192, 0) == 8192, "read");
	CHECK(first_not(b + 4000, 'b', 100) < 0 && b[3999] == 'a' && b[4100] == 'a',
	      "write through one descriptor not seen by a read through another");
	fflush(NULL);
	p = fork();
	if (p == 0) {
		int f = open("f", O_RDWR);
		char c[100];

		memset(c, 'c', 100);
		_exit(f >= 0 && pwrite(f, c, 100, 6000) == 100 && pwrite(f, "d", 1, 10000) == 1 ? 0 : 1);
	}
	waitpid(p, &s, 0);
	CHECK(WIFEXITED(s) && !WEXITSTATUS(s), "child write failed");
	CHECK(pread_full(f2, b, 10001, 0) == 10001, "read did not see the size set by another process");
	CHECK(first_not(b + 6000, 'c', 100) < 0, "write by another process not seen");
	CHECK(b[10000] == 'd' && first_not(b + 8192, 0, 10000 - 8192) < 0, "extension by another process wrong");
	TRY(fstat(f2, &st));
	CHECK(st.st_size == 10001, "fstat size %lld, want 10001", (long long)st.st_size);
	return R_PASS;
}

#define AW 4
#define AN 400
#define AL 128

static int t_rw_append_atomic(void)
{
	pid_t pids[AW];
	int s;

	close(TRY(open("f", O_CREAT | O_WRONLY | O_TRUNC, 0644)));
	fflush(NULL);
	for (int w = 0; w < AW; w++) {
		pids[w] = fork();
		if (pids[w] == 0) {
			int fd = open("f", O_WRONLY | O_APPEND);

			_exit(fd >= 0 && append_loop(fd, AN, AL, w) == AN ? 0 : 1);
		}
	}
	for (int w = 0; w < AW; w++) {
		waitpid(pids[w], &s, 0);
		CHECK(WIFEXITED(s) && !WEXITSTATUS(s), "appending writer %d failed", w);
	}
	return verify_append("f", AW, AN, AL);
}

static int t_rw_atomic_overlap(void)
{
	size_t n = 1 << 20;
	char *a = malloc(n), *b = malloc(n), *r = malloc(n);
	long reads = 0, torn = 0;
	int fd, s;
	pid_t p;

	memset(a, 'A', n);
	memset(b, 'B', n);
	TRY(mkfile("f", a, n));
	fflush(NULL);
	p = fork();
	if (p == 0) {
		int f = open("f", O_WRONLY);
		double end = now_s() + 1.0;

		for (long i = 0; now_s() < end; i++)
			if (pwrite(f, (i & 1) ? b : a, n, 0) != (ssize_t)n)
				_exit(1);
		_exit(0);
	}
	fd = TRY(open("f", O_RDONLY));
	while (waitpid(p, &s, WNOHANG) == 0) {
		ssize_t k = pread(fd, r, n, 0);	/* one call: a mix across two calls is allowed */

		CHECK(k > 0, "read: %s", k ? en(errno) : "EOF");
		reads++;
		if (k == (ssize_t)n && first_not(r, r[0], n) >= 0)
			torn++;
	}
	CHECK(WIFEXITED(s) && !WEXITSTATUS(s), "writer failed");
	if (torn)
		SOFT("%ld of %ld reads saw parts of two different 1 MiB writes: XSH 2.9.7 requires read() and write() to be atomic with respect to each other (ext4 and tmpfs tear too)",
		     torn, reads);
	DONE();
}

static int t_rw_vectored(void)
{
	char big[5000], r1[2], r2[5000], r3[10];
	struct iovec iov[3] = { { "abc", 3 }, { big, 5000 }, { "end", 3 } };
	struct iovec rv[3] = { { r1, 2 }, { r2, 5000 }, { r3, 10 } };
	int fd;

	memset(big, 'x', sizeof(big));
	fd = TRY(open("f", O_CREAT | O_RDWR | O_TRUNC, 0644));
	CHECK(writev(fd, iov, 3) == 5006, "writev did not write 5006 bytes");
	TRY(lseek(fd, 0, SEEK_SET));
	CHECK(readv(fd, rv, 3) == 5006, "readv did not read 5006 bytes");
	CHECK(!memcmp(r1, "ab", 2) && r2[0] == 'c' && first_not(r2 + 1, 'x', 4999) < 0 &&
	      !memcmp(r3, "xend", 4), "readv data does not match the writev data");
	{
		struct iovec z[2] = { { big, 0 }, { big, 0 } };
		struct stat st;

		CHECK(writev(fd, z, 2) == 0, "writev with all iov_len 0 did not return 0: %s", en(errno));
		TRY(fstat(fd, &st));
		CHECK(st.st_size == 5006, "writev with all iov_len 0 changed the size to %lld", (long long)st.st_size);
	}
	return R_PASS;
}

static int t_rw_unlink_open(void)
{
	char b[16], first[256];
	struct stat st;
	int fd, n;

	TRY(mkdir("d", 0755));
	fd = TRY(open("d/f", O_CREAT | O_RDWR, 0644));
	CHECK(write(fd, "hello", 5) == 5, "write");
	TRY(unlink("d/f"));
	EXPECT_ERR(stat("d/f", &st), ENOENT);
	TRY(fstat(fd, &st));
	if (st.st_nlink != 0)
		SOFT("fstat after unlink reports st_nlink %lu, want 0", (unsigned long)st.st_nlink);
	CHECK(pread(fd, b, 16, 0) == 5 && !memcmp(b, "hello", 5), "unlinked open file no longer readable: %s", en(errno));
	CHECK(pwrite(fd, "world", 5, 5) == 5, "unlinked open file not writable: %s", en(errno));
	CHECK(pread(fd, b, 16, 0) == 10 && !memcmp(b, "helloworld", 10), "unlinked file content wrong");
	TRY(ftruncate(fd, 3));
	TRY(fstat(fd, &st));
	CHECK(st.st_size == 3, "ftruncate of the unlinked file: size %lld", (long long)st.st_size);
	n = count_entries("d", first, sizeof(first));
	if (n > 0)
		SOFT("directory still lists '%s' after the unlink", first);
	CHECK(rmdir("d") == 0, "rmdir of the directory whose only file was unlinked (still open) failed: %s",
	      en(errno));
	CHECK(pread(fd, b, 3, 0) == 3, "unlinked file unreadable after its directory was removed");
	close(fd);
	/* Issue 8: a memory mapping is a reference that keeps the file too */
	{
		char *p;

		TRY(mkfile_c("m", 'm', g_ps));
		fd = TRY(open("m", O_RDWR));
		p = mmap(NULL, g_ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
		TRY(close(fd));
		TRY(unlink("m"));
		CHECK(first_not(p, 'm', g_ps) < 0, "mapping of a closed and unlinked file lost its data");
		memcpy(p + 10, "kept", 4);
		CHECK(!memcmp(p + 10, "kept", 4) && p[0] == 'm' && p[g_ps - 1] == 'm',
		      "store through the mapping of a closed and unlinked file lost");
		munmap(p, g_ps);
	}
	DONE();
}

static int t_rw_rename_over_open(void)
{
	struct stat st;
	char x[8];
	int fd;

	TRY(mkfile("a", "AAAA", 4));
	TRY(mkfile("b", "BBBB", 4));
	fd = TRY(open("b", O_RDONLY));
	TRY(rename("a", "b"));
	CHECK(pread(fd, x, 8, 0) == 4 && !memcmp(x, "BBBB", 4),
	      "open fd of the replaced file does not read its old content any more");
	CHECK(readfile("b", x, 8) == 4 && !memcmp(x, "AAAA", 4), "new name does not show the renamed file");
	TRY(fstat(fd, &st));
	if (st.st_nlink)
		SOFT("replaced file still has st_nlink %lu", (unsigned long)st.st_nlink);
	DONE();
}

static int t_rw_fsync(void)
{
	int fd, ro, dfd, s;
	long sio;

	fd = TRY(open("f", O_CREAT | O_RDWR | O_TRUNC, 0644));
	CHECK(write(fd, "sync", 4) == 4, "write");
	TRY(fsync(fd));
	/* fdatasync() and O_DSYNC are [SIO]: EINVAL where the file does not support synchronized I/O */
	sio = fpathconf(fd, _PC_SYNC_IO);
	if (fdatasync(fd)) {
		CHECK(errno == EINVAL && sio == -1, "fdatasync: %s (_PC_SYNC_IO %ld)", en(errno), sio);
		SOFT("fdatasync: EINVAL, synchronized I/O not supported for this file");
	}
	ro = TRY(open("f", O_RDONLY));
	if (fsync(ro))
		SOFT("fsync on an O_RDONLY descriptor failed: %s", en(errno));
	dfd = TRY(open(".", O_RDONLY | O_DIRECTORY));
	if (fsync(dfd)) {
		CHECK(errno == EINVAL, "fsync on a directory failed: %s", en(errno));
		SOFT("fsync on a directory: EINVAL (applications use it to make directory entries durable)");
	}
	s = TRY(open("s", O_CREAT | O_WRONLY | O_SYNC, 0644));	/* O_SYNC is required even without SIO */
	CHECK(write(s, "x", 1) == 1, "O_SYNC write: %s", en(errno));
	CHECK(close(s) == 0, "close: %s", en(errno));
	s = open("ds", O_CREAT | O_WRONLY | O_DSYNC, 0644);
	if (s < 0) {
		CHECK(errno == EINVAL && sio == -1, "open(O_DSYNC): %s (_PC_SYNC_IO %ld)", en(errno), sio);
		SOFT("open(O_DSYNC): EINVAL, synchronized I/O not supported for this file");
	} else {
		CHECK(write(s, "x", 1) == 1, "O_DSYNC write: %s", en(errno));
		CHECK(close(s) == 0, "close: %s", en(errno));
	}
	CHECK(close(fd) == 0, "close after fsync: %s", en(errno));
	DONE();
}

static int t_rw_dio_coherence(void)
{
	size_t al = g_ps > 4096 ? g_ps : 4096, n = 4 * al;
	char *b = malloc(n), *p;
	void *dbuf;
	ssize_t k;
	int bf, df;

	if (posix_memalign(&dbuf, al, n))
		FAIL("posix_memalign");
	TRY(mkfile_c("f", 'a', n));
	bf = TRY(open("f", O_RDWR));
	df = open("f", O_RDWR | O_DIRECT);
	if (df < 0)
		SKIP("O_DIRECT open: %s", en(errno));
	CHECK(pread_full(bf, b, n, 0) == (ssize_t)n, "read");
	memset(b, 'b', al);
	CHECK(pwrite(bf, b, al, al) == (ssize_t)al, "buffered pwrite");
	k = pread(df, dbuf, n, 0);
	if (k < 0 && errno == EINVAL)
		SKIP("O_DIRECT read rejected: EINVAL");
	CHECK(k == (ssize_t)n, "O_DIRECT read: %s", k < 0 ? en(errno) : "short");
	CHECK(first_not((char *)dbuf + al, 'b', al) < 0,
	      "O_DIRECT read does not see a preceding buffered write");
	memset(dbuf, 'c', al);
	CHECK(pwrite(df, dbuf, al, 2 * al) == (ssize_t)al, "O_DIRECT write: %s", en(errno));
	CHECK(pread_full(bf, b, n, 0) == (ssize_t)n, "read");
	CHECK(first_not(b + 2 * al, 'c', al) < 0, "buffered read returns stale data after an O_DIRECT write");
	p = mmap(NULL, n, PROT_READ, MAP_SHARED, bf, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(p[0] == 'a', "mapping");
	memset(dbuf, 'd', al);
	CHECK(pwrite(df, dbuf, al, 3 * al) == (ssize_t)al, "O_DIRECT write: %s", en(errno));
	CHECK(first_not(p + 3 * al, 'd', al) < 0, "mapping shows stale data after an O_DIRECT write");
	return R_PASS;
}

static int t_rw_fsx(void)
{
	return fsx_run(false);
}

/* ------------------------------------------------------------ truncate */

static int t_trunc_extend_zero(void)
{
	char b[10000];
	struct stat st;
	int fd;

	TRY(mkfile_c("f", 'X', 100));
	fd = TRY(open("f", O_RDWR));
	TRY(lseek(fd, 50, SEEK_SET));
	TRY(ftruncate(fd, 10000));
	CHECK(lseek(fd, 0, SEEK_CUR) == 50, "ftruncate moved the file offset to %lld", (long long)lseek(fd, 0, SEEK_CUR));
	TRY(fstat(fd, &st));
	CHECK(st.st_size == 10000, "size %lld after ftruncate up", (long long)st.st_size);
	CHECK(pread_full(fd, b, 10000, 0) == 10000, "short read");
	CHECK(first_not(b, 'X', 100) < 0, "data before the old EOF changed");
	CHECK(first_not(b + 100, 0, 9900) < 0, "extended area not zero at offset %ld", 100 + first_not(b + 100, 0, 9900));
	return R_PASS;
}

static int t_trunc_shrink_extend_zero(void)
{
	size_t n = 2 * g_ps + 100;
	char *b = malloc(n), *p;
	struct stat st;
	long d;
	int fd;

	TRY(mkfile_c("f", 'X', n));
	fd = TRY(open("f", O_RDWR));
	CHECK(pread_full(fd, b, n, 0) == (ssize_t)n, "read");
	TRY(ftruncate(fd, 100));
	TRY(fstat(fd, &st));
	CHECK(st.st_size == 100, "size %lld after ftruncate down", (long long)st.st_size);
	CHECK(pread_full(fd, b, n, 0) == 100, "read after truncate down returned data past the new EOF");
	TRY(ftruncate(fd, n));
	CHECK(pread_full(fd, b, n, 0) == (ssize_t)n, "short read");
	d = first_not(b + 100, 0, n - 100);
	CHECK(d < 0, "stale data at offset %ld after truncate down + up", d + 100);
	close(fd);
	TRY(mkfile_c("g", 'Y', n));
	fd = TRY(open("g", O_RDWR));
	p = mmap(NULL, n, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(first_not(p, 'Y', n) < 0, "mapping");
	TRY(ftruncate(fd, 100));
	TRY(ftruncate(fd, n));
	CHECK(pread_full(fd, b, n, 0) == (ssize_t)n, "short read");
	d = first_not(b + g_ps, 0, n - g_ps);	/* whole pages were discarded: zeros */
	CHECK(d < 0, "stale data at offset %ld after truncate down + up of a mapped file", d + g_ps);
	d = first_not(p + 100, 0, n - 100);
	if (d >= 0)
		SOFT("mapping kept across the size change shows stale data at offset %ld (unspecified, XSH mmap())", d + 100);
	DONE();
}

static int t_trunc_shrink_write_beyond(void)
{
	size_t n = g_ps + 600;
	char *b = malloc(n + g_ps);
	long d;
	int fd;

	TRY(mkfile_c("f", 'X', g_ps));
	fd = TRY(open("f", O_RDWR));
	CHECK(pread_full(fd, b, g_ps, 0) == g_ps, "read");
	TRY(ftruncate(fd, 1000));
	CHECK(pwrite(fd, "Y", 1, 3000) == 1, "pwrite");
	CHECK(pread_full(fd, b, 3001, 0) == 3001, "short read");
	CHECK(first_not(b, 'X', 1000) < 0, "data before the cut changed");
	d = first_not(b + 1000, 0, 2000);
	CHECK(d < 0, "stale data at offset %ld after truncate to 1000 and write at 3000", d + 1000);
	TRY(ftruncate(fd, 1000));
	CHECK(pwrite(fd, "Z", 1, n) == 1, "pwrite");
	CHECK(pread_full(fd, b, n + 1, 0) == (ssize_t)n + 1, "short read");
	d = first_not(b + 1000, 0, n - 1000);
	CHECK(d < 0, "stale data at offset %ld after truncate and write one page further", d + 1000);
	return R_PASS;
}

static int t_trunc_path(void)
{
	char b[7000];
	struct stat st;

	int fd;

	TRY(mkfile_c("f", 'p', 5000));
	fd = TRY(open("f", O_RDONLY));
	TRY(lseek(fd, 4000, SEEK_SET));
	TRY(truncate("f", 123));
	CHECK(lseek(fd, 0, SEEK_CUR) == 4000, "truncate() moved the offset of an open descriptor to %lld",
	      (long long)lseek(fd, 0, SEEK_CUR));
	close(fd);
	TRY(stat("f", &st));
	CHECK(st.st_size == 123, "size %lld after truncate(123)", (long long)st.st_size);
	TRY(truncate("f", 7000));
	TRY(stat("f", &st));
	CHECK(st.st_size == 7000, "size %lld after truncate(7000)", (long long)st.st_size);
	CHECK(readfile("f", b, sizeof(b)) == 7000, "short read");
	CHECK(first_not(b, 'p', 123) < 0 && first_not(b + 123, 0, 7000 - 123) < 0, "content wrong");
	return R_PASS;
}

static int t_trunc_errors(void)
{
	struct stat st;
	int fd, ro;

	TRY(mkdir("d", 0755));
	TRY(mkfile("f", "x", 1));
	TRY(mkfifo("p", 0644));
	EXPECT_ERR(truncate("d", 0), EISDIR);
	EXPECT_ERR(truncate("nonexistent", 0), ENOENT);
	EXPECT_ERR(truncate("f", -1), EINVAL);
	EXPECT_ERR(truncate("p", 0), EINVAL);
	fd = TRY(open("f", O_RDWR));
	EXPECT_ERR(ftruncate(fd, -1), EINVAL);
	ro = TRY(open("f", O_RDONLY));
	EXPECT_ERR(ftruncate(ro, 0), EBADF, EINVAL);
	TRY(fstat(fd, &st));
	CHECK(st.st_size == 1, "a failed truncate changed the size to %lld", (long long)st.st_size);
	return R_PASS;
}

static int t_trunc_times(void)
{
	struct stat a, b, c;
	int fd;

	TRY(mkfile_c("f", 't', 1000));
	fd = TRY(open("f", O_RDWR));
	TRY(fstat(fd, &a));
	tsleep();
	TRY(ftruncate(fd, 500));
	TRY(fstat(fd, &b));
	TS_NEWER(a, b, st_mtim, "ftruncate");
	TS_NEWER(a, b, st_ctim, "ftruncate");
	tsleep();
	TRY(truncate("f", 2000));
	TRY(stat("f", &c));
	TS_NEWER(b, c, st_mtim, "truncate");
	TS_NEWER(b, c, st_ctim, "truncate");
	/* the update does not depend on a size change */
	tsleep();
	TRY(ftruncate(fd, 2000));
	TRY(fstat(fd, &a));
	TS_NEWER(c, a, st_mtim, "ftruncate to the same size");
	TS_NEWER(c, a, st_ctim, "ftruncate to the same size");
	tsleep();
	TRY(truncate("f", 2000));
	TRY(stat("f", &b));
	if (!tscmp(a.st_mtim, b.st_mtim) || !tscmp(a.st_ctim, b.st_ctim))
		SOFT("truncate() to the same size left st_mtime/st_ctime (documented Linux deviation, truncate(2): only if the size changed)");
	DONE();
}

/* ------------------------------------------------------------ mmap */

static int t_mmap_coherence(void)
{
	char *p, b[8];
	int fd;

	TRY(mkfile_c("f", 'a', 2 * g_ps));
	fd = TRY(open("f", O_RDWR));
	p = mmap(NULL, 2 * g_ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(p[100] == 'a', "mapping content");
	CHECK(pwrite(fd, "WRITE", 5, 100) == 5, "pwrite");
	if (memcmp(p + 100, "WRITE", 5)) {
		/* XBD 4.11: in storage after fsync; MS_INVALIDATE then refreshes the mapping */
		TRY(fsync(fd));
		msync(p, 2 * g_ps, MS_ASYNC | MS_INVALIDATE);
		CHECK(!memcmp(p + 100, "WRITE", 5),
		      "write() not visible through a MAP_SHARED mapping, even after fsync and msync(MS_INVALIDATE)");
		SOFT("write() visible through the mapping only after fsync and msync(MS_INVALIDATE) (POSIX allows this)");
	}
	memcpy(p + g_ps + 10, "STORE", 5);
	CHECK(pread(fd, b, 5, g_ps + 10) == 5, "pread");
	if (memcmp(b, "STORE", 5)) {
		TRY(msync(p, 2 * g_ps, MS_SYNC));
		CHECK(pread(fd, b, 5, g_ps + 10) == 5 && !memcmp(b, "STORE", 5),
		      "store through MAP_SHARED not visible to read() even after msync(MS_SYNC)");
		SOFT("store through the mapping visible to read() only after msync (POSIX allows this)");
	}
	munmap(p, 2 * g_ps);
	close(fd);
	fd = TRY(open("f", O_RDONLY));
	CHECK(pread(fd, b, 5, g_ps + 10) == 5 && !memcmp(b, "STORE", 5), "mapped store lost after munmap+close");
	DONE();
}

static int eof_zero_case(const char *name, bool do_msync, bool extend_by_write)
{
	size_t sz = g_ps / 2 + 3;
	char *b = malloc(g_ps), *p;
	struct stat st;
	long d;
	int fd;

	TRY(mkfile_c(name, 'x', sz));
	fd = TRY(open(name, O_RDWR));
	p = mmap(NULL, g_ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	d = first_not(p + sz, 0, g_ps - sz);
	CHECK(d < 0, "partial page beyond EOF not zero-filled at offset %ld", sz + d);
	p[sz + 10] = 'Q';
	if (do_msync)
		TRY(msync(p, g_ps, MS_SYNC));
	TRY(fstat(fd, &st));
	CHECK(st.st_size == (off_t)sz, "a store beyond EOF through a mapping%s changed the size to %lld, want %zu",
	      do_msync ? " (then msync)" : "", (long long)st.st_size, sz);
	munmap(p, g_ps);
	if (extend_by_write)
		CHECK(pwrite(fd, "E", 1, g_ps - 1) == 1, "pwrite");
	else
		TRY(ftruncate(fd, g_ps));
	CHECK(pread_full(fd, b, g_ps, 0) == g_ps, "short read");
	d = first_not(b + sz, 0, g_ps - sz - (extend_by_write ? 1 : 0));
	CHECK(d < 0, "byte stored beyond EOF through a mapping%s shows up at offset %ld after the file was extended by %s",
	      do_msync ? " (then msync)" : "", sz + d, extend_by_write ? "pwrite" : "ftruncate");
	close(fd);
	return R_PASS;
}

static int t_mmap_eof_zero(void)
{
	int r;

	if ((r = eof_zero_case("a", true, false)) != R_PASS)
		return r;
	return eof_zero_case("b", true, true);
}

static int t_mmap_eof_zero_nosync(void)
{
	int r;

	if ((r = eof_zero_case("a", false, false)) != R_PASS)
		return r;
	return eof_zero_case("b", false, true);
}

static int t_mmap_sigbus(void)
{
	char *p;
	int fd, s;

	TRY(mkfile_c("f", 's', 100));
	fd = TRY(open("f", O_RDWR));
	p = mmap(NULL, 3 * g_ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	s = probe_access(p, 0);
	CHECK(s == 0, "access inside the file raised %s", strsignal(s));
	s = probe_access(p + 2 * g_ps, 0);
	CHECK(s == SIGBUS, "reading a whole page beyond EOF: %s", s ? strsignal(s) : "no signal");
	munmap(p, 3 * g_ps);
	close(fd);
	TRY(mkfile_c("g", 'g', 3 * g_ps));
	fd = TRY(open("g", O_RDWR));
	p = mmap(NULL, 3 * g_ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	CHECK(p[2 * g_ps] == 'g', "mapping content");
	TRY(ftruncate(fd, 100));
	s = probe_access(p + 2 * g_ps, 0);
	CHECK(s == SIGBUS, "after truncate, reading a page beyond EOF: %s", s ? strsignal(s) : "no signal");
	if (first_not(p + 100, 0, g_ps - 100) >= 0) {
		/* the removed part of a mapped file is unspecified; a new mapping is zero-filled */
		char *q = mmap(NULL, g_ps, PROT_READ, MAP_SHARED, fd, 0);

		CHECK(q != MAP_FAILED, "mmap: %s", en(errno));
		CHECK(first_not(q + 100, 0, g_ps - 100) < 0, "partial page beyond EOF not zero-filled in a new mapping");
		munmap(q, g_ps);
		SOFT("the old mapping's partial page beyond the new EOF still shows the removed bytes (unspecified)");
	}
	munmap(p, 3 * g_ps);
	close(fd);
	DONE();
}

static int t_mmap_private(void)
{
	char *p, c;
	int fd;

	TRY(mkfile_c("f", 'a', g_ps));
	fd = TRY(open("f", O_RDWR));
	p = mmap(NULL, g_ps, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	p[0] = 'Z';
	CHECK(pread(fd, &c, 1, 0) == 1 && c == 'a', "MAP_PRIVATE store visible through read()");
	TRY(msync(p, g_ps, MS_SYNC));
	munmap(p, g_ps);
	close(fd);
	CHECK(readfile("f", &c, 1) == 1 && c == 'a', "MAP_PRIVATE store reached the file");
	return R_PASS;
}

static int t_mmap_times(void)
{
	struct timespec ts[2] = { { time(NULL) - 3 * 86400, 0 }, { 0, UTIME_OMIT } };
	struct stat a, b, c;
	char *p, ch;
	int fd;

	if (!g_noatime) {
		/* atime 3 days old, so relatime updates it too */
		TRY(mkfile_c("r", 'r', g_ps));
		TRY(utimensat(AT_FDCWD, "r", ts, 0));
		TRY(stat("r", &a));
		fd = TRY(open("r", O_RDONLY));
		p = mmap(NULL, g_ps, PROT_READ, MAP_SHARED, fd, 0);
		CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
		close(fd);
		ch = *(volatile char *)p;
		CHECK(ch == 'r', "mapping content");
		munmap(p, g_ps);
		TRY(stat("r", &b));
		CHECK(tscmp(b.st_atim, a.st_atim) > 0, "a read reference through a mapping did not mark st_atime");
	}
	TRY(mkfile_c("f", 'm', 2 * g_ps));
	fd = TRY(open("f", O_RDWR));
	p = mmap(NULL, 2 * g_ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(p != MAP_FAILED, "mmap: %s", en(errno));
	TRY(fstat(fd, &a));
	tsleep();
	p[0] = 'Z';
	TRY(msync(p, g_ps, MS_SYNC));
	TRY(fstat(fd, &b));
	TS_NEWER(a, b, st_mtim, "store + msync(MS_SYNC)");
	TS_NEWER(a, b, st_ctim, "store + msync(MS_SYNC)");
	tsleep();
	p[g_ps] = 'A';
	TRY(msync(p + g_ps, g_ps, MS_ASYNC));
	TRY(fstat(fd, &c));
	TS_NEWER(b, c, st_mtim, "store + msync(MS_ASYNC)");
	TS_NEWER(b, c, st_ctim, "store + msync(MS_ASYNC)");
	b = c;
	tsleep();
	p[1] = 'Y';
	TRY(msync(p, g_ps, MS_SYNC));
	TRY(fstat(fd, &c));
	TS_NEWER(b, c, st_mtim, "second store after writeback + msync");
	TS_NEWER(b, c, st_ctim, "second store after writeback + msync");
	munmap(p, 2 * g_ps);
	return R_PASS;
}

/* ------------------------------------------------------------ stat */

static int t_stat_basic(void)
{
	struct stat st, s2, d;
	char b[1234];
	int fd;

	memset(b, 'b', sizeof(b));
	fd = TRY(open("f", O_CREAT | O_RDWR | O_TRUNC, 0644));
	CHECK(write(fd, b, sizeof(b)) == (ssize_t)sizeof(b), "write");
	TRY(fstat(fd, &st));
	CHECK(st.st_size == 1234 && S_ISREG(st.st_mode) && st.st_nlink == 1,
	      "fstat: size %lld mode %o nlink %lu", (long long)st.st_size, st.st_mode, (unsigned long)st.st_nlink);
	if (st.st_blksize <= 0)	/* XSI, and not among the members that shall be meaningful */
		SOFT("st_blksize is %ld", (long)st.st_blksize);
	TRY(stat("f", &s2));
	CHECK(s2.st_size == 1234 && s2.st_ino == st.st_ino && s2.st_dev == st.st_dev,
	      "stat by path disagrees with fstat (size %lld ino %llu)", (long long)s2.st_size,
	      (unsigned long long)s2.st_ino);
	TRY(stat(".", &d));
	CHECK(S_ISDIR(d.st_mode) && d.st_dev == st.st_dev, "directory st_dev differs from its file's");
	TRY(symlink("a/longer/target", "l"));
	TRY(lstat("l", &s2));
	CHECK(S_ISLNK(s2.st_mode) && s2.st_size == 15 && s2.st_nlink == 1,
	      "symlink: lstat mode %o size %lld nlink %lu, want S_IFLNK, 15 and 1", s2.st_mode, (long long)s2.st_size,
	      (unsigned long)s2.st_nlink);
	TRY(symlink("f", "l2"));
	TRY(stat("l2", &s2));
	CHECK(s2.st_ino == st.st_ino, "stat through a symlink did not follow it");
	TRY(fsync(fd));
	TRY(fstat(fd, &st));
	if (st.st_blocks == 0)
		SOFT("st_blocks is 0 for a 1234 byte file after fsync (du will show 0)");
	DONE();
}

static int t_stat_readdir_ino(void)
{
	char bad[1024] = "";
	struct dirent *de;
	struct stat st;
	size_t l = 0;
	DIR *d;

	TRY(mkfile("f1", "x", 1));
	TRY(mkfile("f2", "x", 1));
	TRY(link("f1", "h"));
	TRY(mkdir("sub", 0755));
	TRY(symlink("f1", "l"));
	TRY(mkfifo("p", 0644));
	d = opendir(".");
	CHECK(d, "opendir: %s", en(errno));
	while ((de = readdir(d))) {
		TRY(lstat(de->d_name, &st));
		if (de->d_ino != st.st_ino && l < sizeof(bad) - 64)
			l += snprintf(bad + l, sizeof(bad) - l, " %s(d_ino %llu st_ino %llu)", de->d_name,
				      (unsigned long long)de->d_ino, (unsigned long long)st.st_ino);
	}
	closedir(d);
	CHECK(!l, "readdir d_ino differs from st_ino:%s", bad);
	return R_PASS;
}

static int t_stat_readdir_dtype(void)
{
	struct dirent *de;
	struct stat st;
	int known = 0;
	DIR *d;

	TRY(mkfile("f", "x", 1));
	TRY(mkdir("sub", 0755));
	TRY(symlink("f", "l"));
	TRY(mkfifo("p", 0644));
	d = opendir(".");
	CHECK(d, "opendir: %s", en(errno));
	while ((de = readdir(d))) {
		if (de->d_type == DT_UNKNOWN)
			continue;
		known++;
		TRY(lstat(de->d_name, &st));
		CHECK(de->d_type == IFTODT(st.st_mode), "%s: d_type %d, file type says %d", de->d_name,
		      de->d_type, IFTODT(st.st_mode));
	}
	closedir(d);
	if (!known)
		SOFT("readdir returns DT_UNKNOWN for every entry");
	DONE();
}

static int t_stat_nlink(void)
{
	struct stat st;
	int fd;

	TRY(mkfile("f", "x", 1));
	fd = TRY(open("f", O_RDONLY));
	TRY(stat("f", &st));
	CHECK(st.st_nlink == 1, "new file nlink %lu", (unsigned long)st.st_nlink);
	TRY(link("f", "g"));
	TRY(link("f", "h"));
	TRY(fstat(fd, &st));
	CHECK(st.st_nlink == 3, "fstat nlink %lu after two links, want 3", (unsigned long)st.st_nlink);
	TRY(stat("g", &st));
	CHECK(st.st_nlink == 3, "stat nlink %lu via the new name, want 3", (unsigned long)st.st_nlink);
	TRY(unlink("g"));
	TRY(fstat(fd, &st));
	CHECK(st.st_nlink == 2, "fstat nlink %lu after unlink, want 2", (unsigned long)st.st_nlink);
	TRY(rename("h", "f"));
	TRY(stat("f", &st));
	CHECK(st.st_nlink == 2, "rename between two links changed nlink to %lu", (unsigned long)st.st_nlink);
	TRY(unlink("f"));
	TRY(unlink("h"));
	TRY(fstat(fd, &st));
	CHECK(st.st_nlink == 0, "fstat nlink %lu of an open file after its last name was removed, want 0 (renamed to a hidden name?)",
	      (unsigned long)st.st_nlink);
	return R_PASS;
}

static int t_stat_dir_nlink(void)
{
	struct stat st;

	TRY(mkdir("d", 0755));
	TRY(stat("d", &st));
	if (st.st_nlink == 1)
		SKIP("directories report st_nlink 1 (subdirectories not counted)");
	CHECK(st.st_nlink == 2, "empty directory nlink %lu", (unsigned long)st.st_nlink);
	TRY(mkdir("d/a", 0755));
	TRY(mkdir("d/b", 0755));
	TRY(stat("d", &st));
	if (st.st_nlink != 4)
		SOFT("nlink %lu with two subdirectories, want 4", (unsigned long)st.st_nlink);
	TRY(rmdir("d/a"));
	TRY(mkdir("e", 0755));
	TRY(rename("d/b", "e/b"));
	TRY(stat("d", &st));
	if (st.st_nlink != 2)
		SOFT("nlink %lu after moving the subdirectories out, want 2", (unsigned long)st.st_nlink);
	TRY(stat("e", &st));
	if (st.st_nlink != 3)
		SOFT("target directory nlink %lu after a subdirectory moved in, want 3", (unsigned long)st.st_nlink);
	DONE();
}

static int t_stat_statvfs(void)
{
	struct statvfs v, fv;
	long nm;
	int fd;

	TRY(statvfs(".", &v));
	fd = TRY(open(".", O_RDONLY | O_DIRECTORY));
	TRY(fstatvfs(fd, &fv));
	/* whether every member is meaningful on every file system is unspecified */
	if (!v.f_bsize && !v.f_frsize)
		SOFT("f_bsize and f_frsize are 0");
	if (v.f_namemax < 14)
		SOFT("f_namemax %lu < _POSIX_NAME_MAX", v.f_namemax);
	if (fv.f_fsid != v.f_fsid || fv.f_namemax != v.f_namemax || fv.f_frsize != v.f_frsize)
		SOFT("fstatvfs and statvfs of the same directory disagree (fsid %lx/%lx, namemax %lu/%lu)",
		     fv.f_fsid, v.f_fsid, fv.f_namemax, v.f_namemax);
	if (v.f_bfree > v.f_blocks || v.f_bavail > v.f_blocks)
		SOFT("f_bfree %llu / f_bavail %llu exceed f_blocks %llu", (unsigned long long)v.f_bfree,
		     (unsigned long long)v.f_bavail, (unsigned long long)v.f_blocks);
	if (v.f_files && v.f_ffree > v.f_files)
		SOFT("f_ffree %llu exceeds f_files %llu", (unsigned long long)v.f_ffree,
		     (unsigned long long)v.f_files);
	nm = pathconf(".", _PC_NAME_MAX);
	if (nm != (long)v.f_namemax)
		SOFT("pathconf(_PC_NAME_MAX) %ld != f_namemax %lu", nm, v.f_namemax);
	DONE();
}

/* ------------------------------------------------------------ times */

static int t_time_create(void)
{
	struct stat pa, pb, f;

	TRY(stat(".", &pa));
	tsleep();
	close(TRY(open("f", O_CREAT | O_EXCL | O_WRONLY, 0644)));
	TRY(stat(".", &pb));
	TS_NEWER(pa, pb, st_mtim, "parent after creat");
	TS_NEWER(pa, pb, st_ctim, "parent after creat");
	TRY(stat("f", &f));
	CHECK(tscmp(f.st_atim, pa.st_mtim) > 0 && tscmp(f.st_mtim, pa.st_mtim) > 0 && tscmp(f.st_ctim, pa.st_mtim) > 0,
	      "new file's times (atime " TSF ", mtime " TSF ", ctime " TSF ") are not after the parent's mtime " TSF " from before the create",
	      TSA(f.st_atim), TSA(f.st_mtim), TSA(f.st_ctim), TSA(pa.st_mtim));
	if (llabs((long long)f.st_mtim.tv_sec - (long long)pb.st_mtim.tv_sec) > 1)
		SOFT("new file mtime and its parent's mtime are %lld s apart",
		     (long long)f.st_mtim.tv_sec - (long long)pb.st_mtim.tv_sec);
	DONE();
}

static int t_time_write(void)
{
	struct stat a, b, c;
	int fd;

	TRY(mkfile_c("f", 'w', 100));
	fd = TRY(open("f", O_RDWR));
	TRY(fstat(fd, &a));
	tsleep();
	CHECK(write(fd, "0123456789", 10) == 10, "write");
	TRY(fstat(fd, &b));
	TS_NEWER(a, b, st_mtim, "write");
	TS_NEWER(a, b, st_ctim, "write");
	tsleep();
	TRY(close(fd));
	TRY(stat("f", &c));
	if (tscmp(b.st_mtim, c.st_mtim) || tscmp(b.st_ctim, c.st_ctim))
		SOFT("mtime/ctime changed at close() without another write (" TSF " -> " TSF ")",
		     TSA(b.st_mtim), TSA(c.st_mtim));
	DONE();
}

static int t_time_read_atime(void)
{
	struct timespec ts[2] = { { time(NULL) - 3 * 86400, 0 }, { 0, UTIME_OMIT } };
	struct stat a, b;
	char c;
	int fd;

	if (g_noatime)
		SKIP("mounted noatime");
	TRY(mkfile("f", "abc", 3));
	TRY(utimensat(AT_FDCWD, "f", ts, 0));
	TRY(stat("f", &a));
	fd = TRY(open("f", O_RDONLY));
	CHECK(read(fd, &c, 1) == 1, "read");
	close(fd);
	TRY(stat("f", &b));
	CHECK(tscmp(b.st_atim, a.st_atim) > 0, "read() did not update st_atime (3 days old, so relatime would update it)");
	return R_PASS;
}

static int t_time_chmod_chown(void)
{
	struct stat a, b;

	TRY(mkfile("f", "x", 1));
	TRY(stat("f", &a));
	tsleep();
	TRY(chmod("f", 0600));
	TRY(stat("f", &b));
	TS_NEWER(a, b, st_ctim, "chmod");
	if (tscmp(a.st_mtim, b.st_mtim))
		SOFT("chmod changed st_mtime (XBD File Times Update: allowed only if documented)");
	a = b;
	tsleep();
	TRY(chown("f", geteuid(), getegid()));
	TRY(stat("f", &b));
	TS_NEWER(a, b, st_ctim, "chown to the same owner");
	if (tscmp(a.st_mtim, b.st_mtim))
		SOFT("chown changed st_mtime (XBD File Times Update: allowed only if documented)");
	DONE();
}

static int t_time_link_unlink(void)
{
	struct stat a, b, pa, pb;

	TRY(mkfile("f", "x", 1));
	TRY(stat("f", &a));
	TRY(stat(".", &pa));
	tsleep();
	TRY(link("f", "g"));
	TRY(stat("f", &b));
	TRY(stat(".", &pb));
	TS_NEWER(a, b, st_ctim, "link (file)");
	TS_NEWER(pa, pb, st_mtim, "link (directory)");
	TS_NEWER(pa, pb, st_ctim, "link (directory)");
	a = b;
	pa = pb;
	tsleep();
	TRY(unlink("g"));
	TRY(stat("f", &b));
	TRY(stat(".", &pb));
	TS_NEWER(a, b, st_ctim, "unlink of a second link (file)");
	TS_NEWER(pa, pb, st_mtim, "unlink (directory)");
	TS_NEWER(pa, pb, st_ctim, "unlink (directory)");
	return R_PASS;
}

static int t_time_rename(void)
{
	struct stat a1, b1, a2, b2;

	TRY(mkdir("a", 0755));
	TRY(mkdir("b", 0755));
	TRY(mkfile("a/f", "x", 1));
	TRY(stat("a", &a1));
	TRY(stat("b", &b1));
	tsleep();
	TRY(rename("a/f", "b/f"));
	TRY(stat("a", &a2));
	TRY(stat("b", &b2));
	TS_NEWER(a1, a2, st_mtim, "rename (source directory)");
	TS_NEWER(a1, a2, st_ctim, "rename (source directory)");
	TS_NEWER(b1, b2, st_mtim, "rename (target directory)");
	TS_NEWER(b1, b2, st_ctim, "rename (target directory)");
	b1 = b2;
	tsleep();
	TRY(rename("b/f", "b/g"));
	TRY(stat("b", &b2));
	TS_NEWER(b1, b2, st_mtim, "rename within one directory");
	TS_NEWER(b1, b2, st_ctim, "rename within one directory");
	return R_PASS;
}

static int t_time_mkdir_rmdir_symlink(void)
{
	struct stat a, b, n;

#define NEW_TIMES(what) CHECK(tscmp(n.st_atim, a.st_mtim) > 0 && tscmp(n.st_mtim, a.st_mtim) > 0 &&		\
			      tscmp(n.st_ctim, a.st_mtim) > 0,							\
			      "%s: the new object's times (" TSF ", " TSF ", " TSF ") are not after the parent's mtime " TSF " from before", \
			      what, TSA(n.st_atim), TSA(n.st_mtim), TSA(n.st_ctim), TSA(a.st_mtim))
	TRY(stat(".", &a));
	tsleep();
	TRY(mkdir("d", 0755));
	TRY(stat(".", &b));
	TS_NEWER(a, b, st_mtim, "mkdir");
	TS_NEWER(a, b, st_ctim, "mkdir");
	TRY(stat("d", &n));
	NEW_TIMES("mkdir");
	a = b;
	tsleep();
	TRY(rmdir("d"));
	TRY(stat(".", &b));
	TS_NEWER(a, b, st_mtim, "rmdir");
	TS_NEWER(a, b, st_ctim, "rmdir");
	a = b;
	tsleep();
	TRY(symlink("x", "l"));
	TRY(stat(".", &b));
	TS_NEWER(a, b, st_mtim, "symlink");
	TS_NEWER(a, b, st_ctim, "symlink");
	TRY(lstat("l", &n));
	NEW_TIMES("symlink");
	a = b;
	tsleep();
	TRY(mkfifo("p", 0644));
	TRY(stat(".", &b));
	TS_NEWER(a, b, st_mtim, "mkfifo");
	TS_NEWER(a, b, st_ctim, "mkfifo");
	TRY(stat("p", &n));
	NEW_TIMES("mkfifo");
#undef NEW_TIMES
	return R_PASS;
}

static int t_time_utimens(void)
{
	struct timespec ts[2] = { { 1000000000, 123456789 }, { 1100000000, 987654321 } };
	struct timespec t2[2] = { { 0, UTIME_OMIT }, { 1200000000, 0 } };
	struct timespec t3[2] = { { 0, UTIME_NOW }, { 0, UTIME_OMIT } };
	struct timespec tl[2] = { { 1300000000, 0 }, { 1300000000, 0 } };
	struct stat a, b;
	time_t now;
	int fd;

	TRY(mkfile("f", "x", 1));
	TRY(stat("f", &a));
	tsleep();
	TRY(utimensat(AT_FDCWD, "f", ts, 0));
	TRY(stat("f", &b));
	CHECK(b.st_atim.tv_sec == ts[0].tv_sec && b.st_atim.tv_nsec <= ts[0].tv_nsec,
	      "atime set to 1000000000.123456789, reads " TSF, TSA(b.st_atim));
	CHECK(b.st_mtim.tv_sec == ts[1].tv_sec && b.st_mtim.tv_nsec <= ts[1].tv_nsec,
	      "mtime set to 1100000000.987654321, reads " TSF, TSA(b.st_mtim));
	if (b.st_mtim.tv_nsec != ts[1].tv_nsec)
		SOFT("nanoseconds truncated to %ld", b.st_mtim.tv_nsec);
	TS_NEWER(a, b, st_ctim, "utimensat");
	TRY(utimensat(AT_FDCWD, "f", t2, 0));
	TRY(stat("f", &b));
	CHECK(b.st_atim.tv_sec == 1000000000, "UTIME_OMIT changed atime");
	CHECK(b.st_mtim.tv_sec == 1200000000, "mtime not set together with UTIME_OMIT atime");
	TRY(utimensat(AT_FDCWD, "f", t3, 0));
	TRY(stat("f", &b));
	now = time(NULL);
	if (llabs((long long)b.st_atim.tv_sec - now) > 60)
		SOFT("UTIME_NOW atime is %lld s away from the local clock",
		     (long long)b.st_atim.tv_sec - now);
	CHECK(b.st_mtim.tv_sec == 1200000000, "UTIME_OMIT mtime changed by a UTIME_NOW atime");
	{
		struct timespec bad1[2] = { { 1, 1000000000 }, { 1, 0 } }, bad2[2] = { { 1, 0 }, { 1, -1 } };
		struct stat c;

		EXPECT_ERR(utimensat(AT_FDCWD, "f", bad1, 0), EINVAL);
		EXPECT_ERR(utimensat(AT_FDCWD, "f", bad2, 0), EINVAL);
		TRY(stat("f", &c));
		CHECK(!tscmp(c.st_atim, b.st_atim) && !tscmp(c.st_mtim, b.st_mtim),
		      "a utimensat() that failed with EINVAL changed the times");
	}
	TRY(utimensat(AT_FDCWD, "f", NULL, 0));
	TRY(stat("f", &b));
	CHECK(b.st_mtim.tv_sec > 1200000000, "utimensat(NULL) did not set mtime to now");
	fd = TRY(open("f", O_RDWR));
	TRY(futimens(fd, ts));
	TRY(fstat(fd, &b));
	CHECK(b.st_mtim.tv_sec == ts[1].tv_sec, "futimens did not set mtime");
	TRY(symlink("f", "l"));
	if (utimensat(AT_FDCWD, "l", tl, AT_SYMLINK_NOFOLLOW) == 0) {
		TRY(lstat("l", &b));
		CHECK(b.st_mtim.tv_sec == 1300000000, "AT_SYMLINK_NOFOLLOW: symlink mtime not set");
		TRY(stat("f", &b));
		CHECK(b.st_mtim.tv_sec == ts[1].tv_sec, "AT_SYMLINK_NOFOLLOW changed the target");
	} else {
		SOFT("utimensat(AT_SYMLINK_NOFOLLOW) on a symlink: %s", en(errno));
	}
	DONE();
}

static int t_time_y2038(void)
{
	struct timespec ts[2] = { { 4102444800LL, 0 }, { 4102444801LL, 500 } };
	struct timespec old[2] = { { -86400, 0 }, { -86400, 0 } };
	struct stat st;

	TRY(mkfile("f", "x", 1));
	if (utimensat(AT_FDCWD, "f", ts, 0)) {
		CHECK(errno == EINVAL, "utimensat to 2100: %s", en(errno));
		SOFT("the file system cannot store a timestamp in 2100 (EINVAL)");
	} else {
		TRY(stat("f", &st));
		CHECK(st.st_atim.tv_sec == ts[0].tv_sec && st.st_mtim.tv_sec == ts[1].tv_sec,
		      "timestamps in 2100 read back as %lld / %lld (32 bit truncation or clamping: an unsupported tv_sec must fail with EINVAL)",
		      (long long)st.st_atim.tv_sec, (long long)st.st_mtim.tv_sec);
	}
	if (utimensat(AT_FDCWD, "f", old, 0) == 0) {
		TRY(stat("f", &st));
		if (st.st_mtim.tv_sec != -86400)	/* XBD 4.19: before 1970 the relation to UTC is undefined */
			SOFT("a 1969 timestamp reads back as %lld", (long long)st.st_mtim.tv_sec);
	} else {
		CHECK(errno == EINVAL, "utimensat to 1969: %s", en(errno));
		SOFT("the file system cannot store a timestamp before 1970 (EINVAL)");
	}
	DONE();
}

/* ------------------------------------------------------------ directories */

static int t_dir_mkdir(void)
{
	struct stat st;

	TRY(mkdir("d", 0777));
	TRY(stat("d", &st));
	CHECK(S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0755, "mkdir 0777 under umask 022: mode %o",
	      st.st_mode);
	EXPECT_ERR(mkdir("d", 0755), EEXIST);
	TRY(mkfile("f", "x", 1));
	EXPECT_ERR(mkdir("f", 0755), EEXIST);
	EXPECT_ERR(mkdir("f/x", 0755), ENOTDIR);
	EXPECT_ERR(mkdir("nonexistent/x", 0755), ENOENT);
	TRY(mkdir("e/", 0755));
	TRY(symlink("dangling", "l"));
	EXPECT_ERR(mkdir("l", 0755), EEXIST);
	/* Issue 8: S_ISVTX comes from mode too; a new directory is empty */
	TRY(mkdir("v", 01777));
	TRY(stat("v", &st));
	CHECK((st.st_mode & 07777) == 01755, "mkdir 01777 under umask 022: mode %o, want 1755 (S_ISVTX from mode)",
	      st.st_mode & 07777);
	CHECK(count_entries("v", NULL, 0) == 0, "a new directory is not empty");
	return R_PASS;
}

static int t_dir_rmdir(void)
{
	TRY(mkdir("d", 0755));
	TRY(mkfile("d/f", "x", 1));
	EXPECT_ERR(rmdir("d"), ENOTEMPTY, EEXIST);
	TRY(unlink("d/f"));
	TRY(rmdir("d"));
	EXPECT_ERR(rmdir("d"), ENOENT);
	TRY(mkfile("f", "x", 1));
	EXPECT_ERR(rmdir("f"), ENOTDIR);
	TRY(mkdir("e", 0755));
	EXPECT_ERR(rmdir("e/."), EINVAL);
	CHECK(rmdir("e/..") < 0, "rmdir with a final dot-dot succeeded");
	TRY(symlink("e", "le"));
	EXPECT_ERR(rmdir("le"), ENOTDIR);
	errno = 0;
	if (unlink("e") == 0) {
		CHECK(geteuid() == 0, "unlink() of a directory succeeded without privileges");
		SOFT("unlink() of a directory succeeded (allowed with privileges if the implementation supports it)");
	} else if (errno == EISDIR) {
		SOFT("unlink() of a directory fails with EISDIR (Linux, unlink(2); POSIX requires EPERM)");
	} else {
		CHECK(errno == EPERM, "unlink() of a directory failed with %s, want EPERM", en(errno));
	}
	DONE();
}

#define RD_N 600

static void rd_name(char *b, size_t l, int i)
{
	snprintf(b, l, "entry_%04d_%0180d", i, 0);
}

static int t_dir_readdir_all(void)
{
	unsigned char seen[RD_N] = { 0 };
	int dot = 0, dotdot = 0;
	struct dirent *de;
	char n[256];
	DIR *d;

	for (int i = 0; i < RD_N; i++) {
		rd_name(n, sizeof(n), i);
		if (i % 10 == 0)
			TRY(mkdir(n, 0755));
		else
			close(TRY(open(n, O_CREAT | O_EXCL | O_WRONLY, 0644)));
	}
	d = opendir(".");
	CHECK(d, "opendir: %s", en(errno));
	errno = 0;
	while ((de = readdir(d))) {
		int i;

		if (!strcmp(de->d_name, ".")) {
			dot++;
			continue;
		}
		if (!strcmp(de->d_name, "..")) {
			dotdot++;
			continue;
		}
		if (sscanf(de->d_name, "entry_%d_", &i) != 1 || i < 0 || i >= RD_N)
			FAIL("unexpected entry '%.40s'", de->d_name);
		rd_name(n, sizeof(n), i);
		CHECK(!strcmp(n, de->d_name), "mangled name '%.40s...'", de->d_name);
		CHECK(!seen[i]++, "entry %d returned twice", i);
		errno = 0;
	}
	CHECK(errno == 0, "readdir failed: %s", en(errno));
	closedir(d);
	for (int i = 0; i < RD_N; i++)
		CHECK(seen[i], "entry %d of %d not returned by readdir", i, RD_N);
	CHECK(dot <= 1 && dotdot <= 1 && dot == dotdot, "'.' returned %d times, '..' %d times (both once or neither)", dot,
	      dotdot);
	return R_PASS;
}

static int t_dir_rewinddir(void)
{
	bool has_new = false, has_f0 = false;
	struct dirent *de;
	char n[16];
	int cnt = 0;
	DIR *d;

	for (int i = 0; i < 5; i++) {
		snprintf(n, sizeof(n), "f%d", i);
		TRY(mkfile(n, "x", 1));
	}
	d = opendir(".");
	CHECK(d, "opendir: %s", en(errno));
	while ((de = readdir(d)))
		cnt += de->d_name[0] == 'f';
	CHECK(cnt == 5, "first pass saw %d files", cnt);
	TRY(mkfile("new", "x", 1));
	TRY(unlink("f0"));
	rewinddir(d);
	while ((de = readdir(d))) {
		has_new |= !strcmp(de->d_name, "new");
		has_f0 |= !strcmp(de->d_name, "f0");
	}
	closedir(d);
	CHECK(has_new, "after rewinddir() a file created after opendir() is not listed");
	CHECK(!has_f0, "after rewinddir() a removed file is still listed");
	return R_PASS;
}

static int t_dir_seekdir(void)
{
	static char names[300][256];
	long pos[300];
	struct dirent *de;
	int n = 0, ks[4];
	char nm[256];
	DIR *d;

	for (int i = 0; i < 300; i++) {
		rd_name(nm, sizeof(nm), i);
		close(TRY(open(nm, O_CREAT | O_EXCL | O_WRONLY, 0644)));
	}
	d = opendir(".");
	CHECK(d, "opendir: %s", en(errno));
	for (;;) {
		long p = telldir(d);

		de = readdir(d);
		if (!de || n >= 300)
			break;
		pos[n] = p;
		snprintf(names[n], sizeof(names[n]), "%s", de->d_name);
		n++;
	}
	ks[0] = 0;
	ks[1] = n / 3;
	ks[2] = n / 2;
	ks[3] = n - 1;
	for (int j = 0; j < 4; j++) {
		seekdir(d, pos[ks[j]]);
		CHECK(telldir(d) == pos[ks[j]], "telldir() right after seekdir(%ld) returned %ld", pos[ks[j]], telldir(d));
		de = readdir(d);
		CHECK(de && !strcmp(de->d_name, names[ks[j]]),
		      "seekdir to the position of entry %d returned '%.30s', want '%.30s'", ks[j],
		      de ? de->d_name : "(end)", names[ks[j]]);
	}
	closedir(d);
	return R_PASS;
}

static int t_dir_unlink_while_reading(void)
{
	struct dirent *de;
	char nm[256], first[256];
	int left;
	DIR *d;

	for (int i = 0; i < 400; i++) {
		rd_name(nm, sizeof(nm), i);
		close(TRY(open(nm, O_CREAT | O_EXCL | O_WRONLY, 0644)));
	}
	d = opendir(".");
	CHECK(d, "opendir: %s", en(errno));
	while ((de = readdir(d))) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		TRY(unlink(de->d_name));
	}
	closedir(d);
	left = count_entries(".", first, sizeof(first));
	CHECK(left == 0, "readdir skipped %d of 400 entries while the loop unlinked the returned ones (rm -rf pattern); e.g. %.30s",
	      left, first);
	return R_PASS;
}

static int t_dir_chdir_getcwd(void)
{
	char here[PATH_MAX], cwd[PATH_MAX];
	struct stat s, c, h;
	size_t hl;
	int dfd;

	TRY(mkdir("sub", 0755));
	TRY(stat("sub", &s));
	TRY(stat(".", &h));
	CHECK(getcwd(here, sizeof(here)), "getcwd: %s", en(errno));
	hl = strlen(here);
	TRY(chdir("sub"));
	TRY(stat(".", &c));
	CHECK(c.st_ino == s.st_ino, "stat(\".\") after chdir is not the directory");
	CHECK(getcwd(cwd, sizeof(cwd)), "getcwd: %s", en(errno));
	CHECK(!strncmp(cwd, here, hl) && !strcmp(cwd + hl, "/sub"), "getcwd returned %s", cwd);
	TRY(stat("..", &c));
	CHECK(c.st_ino == h.st_ino, "'..' is not the parent");
	TRY(rename("../sub", "../sub2"));
	CHECK(getcwd(cwd, sizeof(cwd)), "getcwd after the cwd was renamed: %s", en(errno));
	CHECK(!strncmp(cwd, here, hl) && !strcmp(cwd + hl, "/sub2"), "getcwd after rename returned %s", cwd);
	TRY(chdir(".."));
	dfd = TRY(open("sub2", O_RDONLY | O_DIRECTORY));
	TRY(fchdir(dfd));
	TRY(stat(".", &c));
	CHECK(c.st_ino == s.st_ino, "fchdir");
	TRY(chdir(here));
	return R_PASS;
}

/* ------------------------------------------------------------ links */

static int t_link_basic(void)
{
	struct stat a, b;
	char x[16];
	int fd;

	TRY(mkfile("a", "data", 4));
	TRY(link("a", "b"));
	TRY(stat("a", &a));
	TRY(stat("b", &b));
	CHECK(a.st_ino == b.st_ino && a.st_nlink == 2 && b.st_nlink == 2,
	      "hard links: ino %llu/%llu nlink %lu/%lu", (unsigned long long)a.st_ino,
	      (unsigned long long)b.st_ino, (unsigned long)a.st_nlink, (unsigned long)b.st_nlink);
	fd = TRY(open("b", O_WRONLY | O_APPEND));
	CHECK(write(fd, "X", 1) == 1, "write");
	close(fd);
	CHECK(readfile("a", x, sizeof(x)) == 5 && !memcmp(x, "dataX", 5), "write through one link not seen through the other");
	TRY(unlink("a"));
	TRY(stat("b", &b));
	CHECK(b.st_nlink == 1, "nlink %lu after unlinking one of two links", (unsigned long)b.st_nlink);
	CHECK(readfile("b", x, sizeof(x)) == 5, "content lost after unlinking the other link");
	EXPECT_ERR(link("b", "b"), EEXIST);
	EXPECT_ERR(link("nonexistent", "c"), ENOENT);
	EXPECT_ERR(link("b", "nodir/c"), ENOENT);
	EXPECT_ERR(link("b", "b/c"), ENOTDIR);
	EXPECT_ERR(link("b", "c/"), ENOENT, ENOTDIR);
	TRY(symlink("dangling", "dl"));
	EXPECT_ERR(link("b", "dl"), EEXIST);
	/* without AT_SYMLINK_FOLLOW the new link is to the symlink itself */
	TRY(lstat("dl", &a));
	if (linkat(AT_FDCWD, "dl", AT_FDCWD, "dl2", 0) == 0) {
		TRY(lstat("dl2", &b));
		CHECK(S_ISLNK(b.st_mode) && b.st_ino == a.st_ino, "linkat() without AT_SYMLINK_FOLLOW did not link the symlink itself");
	} else {
		CHECK(errno != ENOENT, "linkat() of a dangling symlink without AT_SYMLINK_FOLLOW followed it: ENOENT");
		SOFT("hard link to a symlink: %s", en(errno));
	}
	TRY(mkdir("d", 0755));
	errno = 0;
	if (link("d", "e") == 0) {
		CHECK(geteuid() == 0, "link() of a directory succeeded without privileges");
		SOFT("link() of a directory succeeded (allowed with privileges if the implementation supports it)");
	} else {
		CHECK(errno == EPERM, "link() of a directory failed with %s, want EPERM", en(errno));
	}
	DONE();
}

static int t_symlink_basic(void)
{
	char buf[128];
	struct stat st;
	ssize_t k;

	TRY(symlink("target/path/x", "l"));
	k = readlink("l", buf, sizeof(buf));
	CHECK(k == 13 && !memcmp(buf, "target/path/x", 13), "readlink returned %zd", k);
	k = readlink("l", buf, 3);
	CHECK(k == 3 && !memcmp(buf, "tar", 3), "readlink into a 3 byte buffer returned %zd", k);
	TRY(lstat("l", &st));
	CHECK(S_ISLNK(st.st_mode) && st.st_size == 13, "lstat size %lld", (long long)st.st_size);
	EXPECT_ERR(symlink("x", "l"), EEXIST);
	TRY(mkfile("f", "hello", 5));
	EXPECT_ERR(readlink("f", buf, sizeof(buf)), EINVAL);
	EXPECT_ERR(readlink("nonexistent", buf, sizeof(buf)), ENOENT);
	EXPECT_ERR(symlink("x", "new/"), ENOENT, ENOTDIR);
	EXPECT_ERR(symlink("x", "f/"), ENOTDIR, EEXIST);	/* not ENOENT: "f" exists */
	return R_PASS;
}

static int t_symlink_follow(void)
{
	struct stat a, b;
	char x[8];

	TRY(mkfile("tgt", "hello", 5));
	TRY(symlink("tgt", "l"));
	CHECK(readfile("l", x, sizeof(x)) == 5 && !memcmp(x, "hello", 5), "open through a symlink");
	TRY(stat("l", &a));
	TRY(stat("tgt", &b));
	CHECK(a.st_ino == b.st_ino, "stat does not follow the symlink");
	TRY(symlink("nonexistent", "dl"));
	EXPECT_ERR(stat("dl", &a), ENOENT);
	TRY(lstat("dl", &a));
	TRY(mkdir("d", 0755));
	TRY(mkfile("d/in", "x", 1));
	TRY(symlink("d", "ld"));
	TRY(stat("ld/in", &a));
	TRY(stat("ld/.", &a));
	CHECK(S_ISDIR(a.st_mode), "symlink to a directory");
	TRY(symlink("lb", "la"));
	TRY(symlink("la", "lb"));
	EXPECT_ERR(open("la", O_RDONLY), ELOOP);
	EXPECT_ERR(stat("la", &a), ELOOP);
	return R_PASS;
}

static int t_symlink_long_target(void)
{
	char t[4001], r[4096];
	ssize_t k;

	memset(t, 'a', 4000);
	for (int i = 100; i < 4000; i += 100)
		t[i] = '/';
	t[4000] = 0;
	if (symlink(t, "l")) {
		long sm;

		CHECK(errno == ENAMETOOLONG, "symlink with a 4000 byte target: %s", en(errno));
		errno = 0;
		sm = pathconf(".", _PC_SYMLINK_MAX);
		if (sm >= 0 && sm < 4000)
			SKIP("SYMLINK_MAX is %ld", sm);
		SOFT("a 4000 byte symlink target is rejected with ENAMETOOLONG, but pathconf(_PC_SYMLINK_MAX) reports %s",
		     sm < 0 ? "no limit" : "a larger limit");
		DONE();
	}
	k = readlink("l", r, sizeof(r));
	CHECK(k == 4000 && !memcmp(r, t, 4000), "readlink of a 4000 byte target returned %zd", k);
	return R_PASS;
}

/* ------------------------------------------------------------ rename */

static int t_rename_basic(void)
{
	struct stat a, b;
	char x[8];

	TRY(mkfile("a", "A", 1));
	TRY(stat("a", &a));
	TRY(rename("a", "b"));
	TRY(stat("b", &b));
	CHECK(a.st_ino == b.st_ino, "rename changed the inode number");
	EXPECT_ERR(stat("a", &b), ENOENT);
	TRY(mkfile("c", "C", 1));
	TRY(rename("b", "c"));
	TRY(stat("c", &b));
	CHECK(b.st_ino == a.st_ino && readfile("c", x, 8) == 1 && x[0] == 'A', "rename over an existing file");
	EXPECT_ERR(stat("b", &b), ENOENT);
	TRY(rename("c", "c"));
	CHECK(readfile("c", x, 8) == 1, "rename(c, c) removed c");
	TRY(mkdir("d1", 0755));
	TRY(rename("c", "d1/c"));
	TRY(stat("d1/c", &b));
	TRY(symlink("d1/c", "sl"));
	TRY(rename("sl", "sl2"));
	TRY(lstat("sl2", &b));
	CHECK(S_ISLNK(b.st_mode), "renaming a symlink did not rename the symlink");
	TRY(stat("d1/c", &b));
	TRY(mkfile("t", "T", 1));
	TRY(stat("t", &a));
	TRY(rename("t", "sl2"));
	TRY(lstat("sl2", &b));
	CHECK(S_ISREG(b.st_mode) && b.st_ino == a.st_ino, "rename over a symlink did not replace the symlink");
	CHECK(readfile("d1/c", x, 8) == 1 && x[0] == 'A', "rename over a symlink changed its target");
	return R_PASS;
}

static int t_rename_same_inode(void)
{
	struct stat a, b;

	TRY(mkfile("a", "x", 1));
	TRY(link("a", "b"));
	TRY(rename("a", "b"));
	CHECK(stat("a", &a) == 0, "rename between two links of one file removed the source name");
	TRY(stat("b", &b));
	CHECK(a.st_ino == b.st_ino && b.st_nlink == 2, "rename between links changed the file");
	return R_PASS;
}

static int t_rename_dir(void)
{
	struct stat st;

	TRY(mkdir("a", 0755));
	TRY(mkfile("a/f", "x", 1));
	TRY(mkdir("b", 0755));
	TRY(rename("a", "b"));
	TRY(stat("b/f", &st));
	EXPECT_ERR(stat("a", &st), ENOENT);
	TRY(rename("b", "b"));
	TRY(stat("b/f", &st));
	return R_PASS;
}

static int t_rename_dir_dotdot(void)
{
	struct stat q, p0, p1, m;

	TRY(mkdir("p", 0755));
	TRY(mkdir("q", 0755));
	TRY(mkdir("p/m", 0755));
	TRY(mkfile("p/m/x", "x", 1));
	TRY(stat("q", &q));
	TRY(stat("p", &p0));
	TRY(rename("p/m", "q/m"));
	TRY(stat("q/m/..", &m));
	CHECK(m.st_ino == q.st_ino, "'..' of the moved directory still refers to the old parent");
	TRY(stat("q/m/x", &m));
	EXPECT_ERR(stat("p/m", &m), ENOENT);
	TRY(chdir("q/m"));
	TRY(stat("..", &m));
	CHECK(m.st_ino == q.st_ino, "'..' from inside the moved directory is wrong");
	TRY(chdir("../.."));
	if (p0.st_nlink >= 3) {
		TRY(stat("p", &p1));
		if (p1.st_nlink != p0.st_nlink - 1)
			SOFT("old parent nlink %lu -> %lu after a subdirectory moved out",
			     (unsigned long)p0.st_nlink, (unsigned long)p1.st_nlink);
	}
	DONE();
}

static int t_rename_errors(void)
{
	struct stat st;

	TRY(mkdir("d", 0755));
	TRY(mkdir("e", 0755));
	TRY(mkfile("e/f", "x", 1));
	TRY(mkfile("f", "x", 1));
	TRY(mkdir("d2", 0755));
	TRY(mkdir("d/sub", 0755));
	EXPECT_ERR(rename("d", "f"), ENOTDIR);
	EXPECT_ERR(rename("f", "d2"), EISDIR);	/* d2 is empty: only EISDIR applies */
	EXPECT_ERR(rename("d2", "e"), ENOTEMPTY, EEXIST);
	EXPECT_ERR(rename("d", "d/sub/x"), EINVAL);
	EXPECT_ERR(rename("d", "d/sub"), EINVAL);
	EXPECT_ERR(rename("nonexistent", "x"), ENOENT);
	EXPECT_ERR(rename("f", "nodir/x"), ENOENT);
	EXPECT_ERR(rename("f/", "g"), ENOTDIR);
	EXPECT_ERR(rename("f", "f/x"), ENOTDIR);
	EXPECT_ERR(rename(".", "x"), EINVAL, EBUSY);	/* "." is in use: the working directory */
	EXPECT_ERR(rename("d/..", "x"), EINVAL, EBUSY);	/* so is "d/.." */
	errno = 0;
	CHECK(rename("d/.", "x") < 0, "rename of \"d/.\" succeeded");
	if (errno == EBUSY)
		SOFT("rename of a final dot component: EBUSY (Linux VFS; POSIX: EINVAL, d is not in use)");
	else
		CHECK(errno == EINVAL, "rename(\"d/.\") failed with %s, want EINVAL", en(errno));
	/* trailing slashes on new (Issue 8) */
	EXPECT_ERR(rename("f", "g/"), ENOTDIR);
	EXPECT_ERR(rename("f", "e/f/"), ENOTDIR);
	if (rename("d2", "d3/") == 0) {
		SOFT("rename(dir, \"new/\") succeeded; POSIX requires failure when new is no existing directory (Linux allows it)");
		TRY(rename("d3", "d2"));
	}
	TRY(stat("d/sub", &st));
	TRY(stat("e/f", &st));
	TRY(stat("f", &st));
	DONE();
}

static int t_rename_renameat2(void)
{
	char x[4];

	TRY(mkfile("a", "A", 1));
	TRY(mkfile("b", "B", 1));
	if (renameat2(AT_FDCWD, "a", AT_FDCWD, "b", RENAME_NOREPLACE) == 0)
		FAIL("RENAME_NOREPLACE replaced an existing file");
	if (errno == EINVAL || errno == ENOSYS)
		SKIP("renameat2 flags not supported: %s", en(errno));
	CHECK(errno == EEXIST, "RENAME_NOREPLACE: %s, want EEXIST", en(errno));
	/* the VFS answers the EEXIST case itself; this one reaches the fs */
	if (renameat2(AT_FDCWD, "a", AT_FDCWD, "c", RENAME_NOREPLACE)) {
		if (errno == EINVAL)
			SKIP("file system does not support renameat2 flags (EINVAL)");
		FAIL("RENAME_NOREPLACE to a new name: %s", en(errno));
	}
	if (renameat2(AT_FDCWD, "b", AT_FDCWD, "c", RENAME_EXCHANGE)) {
		SOFT("RENAME_EXCHANGE: %s", en(errno));
		DONE();
	}
	CHECK(readfile("b", x, 4) == 1 && x[0] == 'A' && readfile("c", x, 4) == 1 && x[0] == 'B',
	      "RENAME_EXCHANGE did not swap the files");
	DONE();
}

/* ------------------------------------------------------------ permissions */

static int t_perm_chmod(void)
{
	struct stat st;
	int fd;

	TRY(mkfile("f", "x", 1));
	TRY(chmod("f", 0751));
	TRY(stat("f", &st));
	CHECK((st.st_mode & 07777) == 0751, "chmod 0751: mode %o", st.st_mode & 07777);
	fd = TRY(open("f", O_RDONLY));
	TRY(fchmod(fd, 0640));
	TRY(fstat(fd, &st));
	CHECK((st.st_mode & 07777) == 0640, "fchmod 0640: mode %o", st.st_mode & 07777);
	TRY(chmod("f", 04755));
	TRY(stat("f", &st));
	CHECK((st.st_mode & 0777) == 0755, "chmod 04755 by the owner: mode %o", st.st_mode & 07777);
	if (!(st.st_mode & S_ISUID))	/* implementation-defined restrictions may ignore it */
		SOFT("chmod 04755 by the owner ignored S_ISUID");
	TRY(chmod("f", S_IFDIR | 0644));
	TRY(stat("f", &st));
	CHECK(S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0644, "chmod(S_IFDIR | 0644) did not ignore the file type bits: mode %o",
	      st.st_mode);
	TRY(mkdir("d", 0755));
	TRY(chmod("d", 01777));
	TRY(stat("d", &st));
	CHECK((st.st_mode & 07777) == 01777, "chmod 01777 on a directory: mode %o", st.st_mode & 07777);
	TRY(symlink("f", "l"));
	TRY(chmod("l", 0600));
	TRY(stat("f", &st));
	CHECK((st.st_mode & 07777) == 0600, "chmod through a symlink did not change the target");
	EXPECT_ERR(chmod("nonexistent", 0644), ENOENT);
	if (geteuid() == 0) {
		TRY(chown("f", NOBODY2, NOBODY2));
		if (drop_to(NOBODY, NOBODY) || access(".", X_OK)) {
			SOFT("could not repeat as uid %d", NOBODY);
			DONE();
		}
		EXPECT_ERR(chmod("f", 0777), EPERM);
	}
	DONE();
}

static int t_perm_chmod_sgid_clear(void)
{
	struct stat st;

	TRY(mkfile("f", "x", 1));
	TRY(chown("f", NOBODY, NOBODY2));
	NEED_UNPRIV();
	TRY(chmod("f", 02755));
	TRY(stat("f", &st));
	CHECK(!(st.st_mode & S_ISGID), "chmod g+s by a process outside the file's group kept S_ISGID (mode %o)",
	      st.st_mode & 07777);
	return R_PASS;
}

static int t_perm_chown_root(void)
{
	struct stat st;
	int fd;

	TRY(mkfile("f", "x", 1));
	TRY(chown("f", NOBODY, NOBODY2));
	TRY(stat("f", &st));
	CHECK(st.st_uid == NOBODY && st.st_gid == NOBODY2, "chown: %u:%u", st.st_uid, st.st_gid);
	fd = TRY(open("f", O_RDONLY));
	TRY(fchown(fd, 1, 1));
	TRY(fstat(fd, &st));
	CHECK(st.st_uid == 1 && st.st_gid == 1, "fchown: %u:%u", st.st_uid, st.st_gid);
	TRY(chown("f", -1, 3));
	TRY(stat("f", &st));
	CHECK(st.st_uid == 1 && st.st_gid == 3, "chown(-1, 3): %u:%u", st.st_uid, st.st_gid);
	TRY(symlink("f", "l"));
	TRY(lchown("l", 2, 2));
	TRY(lstat("l", &st));
	CHECK(st.st_uid == 2, "lchown did not change the symlink");
	TRY(stat("f", &st));
	CHECK(st.st_uid == 1, "lchown changed the target");
	TRY(chmod("f", 06755));
	TRY(chown("f", 4, 4));
	TRY(stat("f", &st));
	if (st.st_mode & (S_ISUID | S_ISGID))
		SOFT("chown by root kept S_ISUID/S_ISGID (mode %o; Linux clears them)", st.st_mode & 07777);
	DONE();
}

static int t_perm_chown_unpriv(void)
{
	gid_t groups[256], other = 0;
	struct stat st;
	int ng;

	NEED_UNPRIV();
	TRY(mkfile("f", "x", 1));
	EXPECT_ERR(chown("f", 0, -1), EPERM);
	ng = getgroups(256, groups);
	for (other = 0; other < 65535; other++) {
		bool member = other == getegid();

		for (int i = 0; i < ng; i++)
			member |= groups[i] == other;
		if (!member)
			break;
	}
	EXPECT_ERR(chown("f", -1, other), EPERM);
	TRY(chown("f", geteuid(), getegid()));
	TRY(chmod("f", 06755));
	TRY(stat("f", &st));
	if (!(st.st_mode & (S_ISUID | S_ISGID)))
		SKIP("chmod 06755 kept neither S_ISUID nor S_ISGID (implementation-defined)");
	TRY(chown("f", geteuid(), getegid()));
	TRY(stat("f", &st));
	CHECK(!(st.st_mode & (S_ISUID | S_ISGID)), "unprivileged chown kept S_ISUID/S_ISGID (mode %o)",
	      st.st_mode & 07777);
	return R_PASS;
}

static int t_perm_write_kills_suid(void)
{
	struct stat st;
	int fd;

	NEED_UNPRIV();
	TRY(mkfile_c("f", 'x', 10));
	fd = TRY(open("f", O_WRONLY));
	TRY(chmod("f", 06755));
	CHECK(write(fd, "y", 1) == 1, "write");
	TRY(fstat(fd, &st));
	CHECK(!(st.st_mode & S_ISUID), "write by an unprivileged process kept S_ISUID (mode %o)", st.st_mode & 07777);
	CHECK(!(st.st_mode & S_ISGID), "write by an unprivileged process kept S_ISGID on a group-executable file (mode %o)",
	      st.st_mode & 07777);
	TRY(chmod("f", 04755));
	TRY(ftruncate(fd, 5));
	TRY(fstat(fd, &st));
	CHECK(!(st.st_mode & S_ISUID), "ftruncate kept S_ISUID (mode %o)", st.st_mode & 07777);
	TRY(chmod("f", 04755));
	TRY(truncate("f", 3));
	TRY(stat("f", &st));
	CHECK(!(st.st_mode & S_ISUID), "truncate kept S_ISUID (mode %o)", st.st_mode & 07777);
	return R_PASS;
}

static int t_perm_access(void)
{
	NEED_UNPRIV();
	TRY(mkfile("f", "x", 1));
	TRY(chmod("f", 0640));
	TRY(access("f", R_OK));
	TRY(access("f", W_OK));
	TRY(access("f", F_OK));
	EXPECT_ERR(access("f", X_OK), EACCES);
	TRY(chmod("f", 0100));
	TRY(access("f", X_OK));
	EXPECT_ERR(access("f", R_OK), EACCES);
	EXPECT_ERR(access("f", W_OK), EACCES);
	TRY(mkdir("d", 0755));
	TRY(mkfile("d/g", "x", 1));
	TRY(chmod("d", 0600));
	EXPECT_ERR(access("d/g", F_OK), EACCES);
	TRY(chmod("d", 0700));
	return R_PASS;
}

static int t_perm_sticky(void)
{
	TRY(mkdir("s", 0777));
	TRY(chmod("s", 01777));
	TRY(mkfile("s/other", "x", 1));
	TRY(chown("s/other", NOBODY2, NOBODY2));
	TRY(mkfile("s/mine", "x", 1));
	TRY(chown("s/mine", NOBODY, NOBODY));
	TRY(mkfile("s/mine2", "x", 1));
	TRY(chown("s/mine2", NOBODY, NOBODY));
	TRY(mkdir("w", 0777));
	TRY(chmod("w", 0777));
	TRY(mkfile("w/other", "x", 1));
	TRY(chown("w/other", NOBODY2, NOBODY2));
	TRY(mkdir("t", 0777));
	TRY(chmod("t", 01777));
	TRY(mkfile("t/other", "x", 1));
	TRY(chown("t/other", NOBODY2, NOBODY2));
	TRY(chown("t", NOBODY, NOBODY));
	NEED_UNPRIV();
	EXPECT_ERR(unlink("s/other"), EPERM, EACCES);
	EXPECT_ERR(rename("s/other", "s/x"), EPERM, EACCES);
	EXPECT_ERR(rename("s/mine2", "s/other"), EPERM, EACCES);
	TRY(unlink("s/mine"));
	TRY(unlink("w/other"));
	CHECK(unlink("t/other") == 0, "the owner of a sticky directory cannot remove another user's file in it: %s",
	      en(errno));
	return R_PASS;
}

static int t_perm_setgid_dir(void)
{
	gid_t g = 0, groups[256];
	struct stat st;

	if (geteuid() == 0) {
		g = NOBODY2;
	} else {
		int n = getgroups(256, groups);

		for (int i = 0; i < n && !g; i++)
			if (groups[i] != getegid())
				g = groups[i];
		if (!g)
			SKIP("needs root or a supplementary group");
	}
	TRY(mkdir("sg", 0775));
	TRY(chown("sg", -1, g));
	TRY(chmod("sg", 02775));
	TRY(stat("sg", &st));
	CHECK(st.st_mode & S_ISGID, "chmod g+s on a directory dropped S_ISGID");
	close(TRY(open("sg/f", O_CREAT | O_WRONLY, 0644)));
	TRY(stat("sg/f", &st));
	CHECK(st.st_gid == g, "file in a set-gid directory got gid %u, want the directory's %u", st.st_gid, g);
	TRY(mkdir("sg/d", 0755));
	TRY(stat("sg/d", &st));
	CHECK(st.st_gid == g && (st.st_mode & S_ISGID),
	      "subdirectory of a set-gid directory: gid %u mode %o, want gid %u and S_ISGID", st.st_gid,
	      st.st_mode & 07777, g);
	return R_PASS;
}

/* ------------------------------------------------------------ special files */

static int t_special_fifo(void)
{
	struct stat st;
	char b[4];
	int r, w;

	TRY(mkfifo("p", 0666));
	TRY(lstat("p", &st));
	CHECK(S_ISFIFO(st.st_mode) && (st.st_mode & 0777) == 0644, "mkfifo: mode %o", st.st_mode);
	EXPECT_ERR(mkfifo("p", 0644), EEXIST);
	EXPECT_ERR(open("p", O_WRONLY | O_NONBLOCK), ENXIO);
	r = TRY(open("p", O_RDONLY | O_NONBLOCK));
	w = TRY(open("p", O_WRONLY));
	CHECK(write(w, "abc", 3) == 3, "write to the FIFO");
	CHECK(read(r, b, 4) == 3 && !memcmp(b, "abc", 3), "read from the FIFO");
	TRY(symlink("dangling", "l"));
	EXPECT_ERR(mkfifo("l", 0644), EEXIST);
	return R_PASS;
}

static int t_special_unix_socket(void)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	struct stat st;
	int s, c, a, s2;
	char b[8];

	strcpy(sa.sun_path, "sock");
	s = TRY(socket(AF_UNIX, SOCK_STREAM, 0));
	TRY(bind(s, (struct sockaddr *)&sa, sizeof(sa)));
	TRY(lstat("sock", &st));
	CHECK(S_ISSOCK(st.st_mode), "bound AF_UNIX path is not S_IFSOCK (mode %o)", st.st_mode);
	TRY(listen(s, 1));
	c = TRY(socket(AF_UNIX, SOCK_STREAM, 0));
	TRY(connect(c, (struct sockaddr *)&sa, sizeof(sa)));
	a = TRY(accept(s, NULL, NULL));
	CHECK(write(c, "ping", 4) == 4 && read(a, b, 8) == 4 && !memcmp(b, "ping", 4), "socket data");
	s2 = TRY(socket(AF_UNIX, SOCK_STREAM, 0));
	EXPECT_ERR(bind(s2, (struct sockaddr *)&sa, sizeof(sa)), EADDRINUSE);
	/* Issue 8: any existing name, also a symlink, is an address in use */
	TRY(mkfile("f", "x", 1));
	TRY(symlink("dangling", "l"));
	strcpy(sa.sun_path, "f");
	EXPECT_ERR(bind(s2, (struct sockaddr *)&sa, sizeof(sa)), EADDRINUSE);
	strcpy(sa.sun_path, "l");
	EXPECT_ERR(bind(s2, (struct sockaddr *)&sa, sizeof(sa)), EADDRINUSE);
	CHECK(lstat("dangling", &st) < 0, "bind() to a dangling symlink created its target");
	return R_PASS;
}

static int t_special_o_tmpfile(void)
{
	char p[64], x[8];
	struct stat st;
	int fd;

	fd = open(".", O_TMPFILE | O_RDWR, 0600);
	if (fd < 0) {
		if (errno == EOPNOTSUPP || errno == EISDIR || errno == EINVAL)
			SKIP("O_TMPFILE: %s", en(errno));
		FAIL("O_TMPFILE: %s", en(errno));
	}
	CHECK(write(fd, "tmp", 3) == 3, "write");
	TRY(fstat(fd, &st));
	CHECK(st.st_nlink == 0, "O_TMPFILE file has st_nlink %lu", (unsigned long)st.st_nlink);
	CHECK(count_entries(".", NULL, 0) == 0, "O_TMPFILE file is visible in the directory");
	snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
	TRY(linkat(AT_FDCWD, p, AT_FDCWD, "linked", AT_SYMLINK_FOLLOW));
	CHECK(readfile("linked", x, 8) == 3 && !memcmp(x, "tmp", 3), "linked O_TMPFILE content");
	return R_PASS;
}

static int t_seek_data_hole(void)
{
	char b[4096];
	off_t r;
	int fd;

	memset(b, 'a', sizeof(b));
	fd = TRY(open("f", O_CREAT | O_RDWR | O_TRUNC, 0644));
	CHECK(write(fd, b, 4096) == 4096, "write");
	r = lseek(fd, 0, SEEK_DATA);
	CHECK(r >= 0 || errno != EINVAL, "SEEK_DATA rejected with EINVAL: POSIX.1-2024 requires SEEK_DATA and SEEK_HOLE");
	CHECK(r == 0, "SEEK_DATA from 0 on a fully written file returned %lld", (long long)r);
	r = lseek(fd, 0, SEEK_HOLE);
	CHECK(r == 4096, "SEEK_HOLE from 0 on a fully written 4096 byte file returned %lld", (long long)r);
	EXPECT_ERR(lseek(fd, 4096, SEEK_DATA), ENXIO);
	EXPECT_ERR(lseek(fd, 4096, SEEK_HOLE), ENXIO);
	EXPECT_ERR(lseek(fd, 100000, SEEK_DATA), ENXIO);
	CHECK(lseek(fd, 0, SEEK_CUR) == 4096, "a failed SEEK_DATA/SEEK_HOLE moved the file offset to %lld",
	      (long long)lseek(fd, 0, SEEK_CUR));
	CHECK(pwrite(fd, "b", 1, 1 << 20) == 1, "pwrite");
	r = lseek(fd, 8192, SEEK_DATA);
	CHECK(r >= 8192 && r <= (1 << 20), "SEEK_DATA from 8192 returned %lld, want 8192..1048576", (long long)r);
	r = lseek(fd, 0, SEEK_HOLE);
	CHECK(r >= 4096 && r <= (1 << 20) + 1, "SEEK_HOLE from 0 returned %lld", (long long)r);
	return R_PASS;
}

static int t_alloc_posix_fallocate(void)
{
	char *b = malloc(1 << 20);
	struct stat st;
	int fd, r, ro;

	fd = TRY(open("f", O_CREAT | O_RDWR | O_TRUNC, 0644));
	CHECK(write(fd, "hello", 5) == 5, "write");
	r = posix_fallocate(fd, 0, 1 << 20);
	if (r == EOPNOTSUPP || r == ENOSYS)
		SKIP("posix_fallocate: %s", en(r));
	CHECK(r == 0, "posix_fallocate: %s", en(r));
	TRY(fstat(fd, &st));
	CHECK(st.st_size == 1 << 20, "size %lld after posix_fallocate(0, 1 MiB)", (long long)st.st_size);
	CHECK(pread_full(fd, b, 1 << 20, 0) == 1 << 20, "short read");
	CHECK(!memcmp(b, "hello", 5) && first_not(b + 5, 0, (1 << 20) - 5) < 0,
	      "posix_fallocate destroyed data or allocated non-zero blocks");
	CHECK(posix_fallocate(fd, 0, 100) == 0, "posix_fallocate inside the file");
	TRY(fstat(fd, &st));
	CHECK(st.st_size == 1 << 20, "posix_fallocate inside the file changed the size to %lld", (long long)st.st_size);
	ro = TRY(open("f", O_RDONLY));
	r = posix_fallocate(ro, 0, 10);
	CHECK(r == EBADF, "posix_fallocate on an O_RDONLY fd returned %s, want EBADF", en(r));
	return R_PASS;
}

static int t_xattr_user(void)
{
	char v[16], list[256];
	ssize_t k;
	bool found = false;

	TRY(mkfile("f", "x", 1));
	if (setxattr("f", "user.fp", "val", 3, 0)) {
		if (errno == ENOTSUP)
			SKIP("user xattrs not supported");
		FAIL("setxattr: %s", en(errno));
	}
	k = getxattr("f", "user.fp", v, sizeof(v));
	CHECK(k == 3 && !memcmp(v, "val", 3), "getxattr returned %zd", k);
	CHECK(getxattr("f", "user.fp", NULL, 0) == 3, "size probe");
	EXPECT_ERR(getxattr("f", "user.fp", v, 1), ERANGE);
	k = listxattr("f", list, sizeof(list));
	for (ssize_t i = 0; i < k; i += strlen(list + i) + 1)
		found |= !strcmp(list + i, "user.fp");
	CHECK(found, "listxattr does not list user.fp");
	EXPECT_ERR(setxattr("f", "user.fp", "x", 1, XATTR_CREATE), EEXIST);
	EXPECT_ERR(setxattr("f", "user.none", "x", 1, XATTR_REPLACE), ENODATA);
	TRY(removexattr("f", "user.fp"));
	EXPECT_ERR(getxattr("f", "user.fp", v, sizeof(v)), ENODATA);
	return R_PASS;
}

/* ------------------------------------------------------------ table */

#define F(x) "functions/" x ".html"
#define XBD4 "basedefs/V1_chap04.html"
#define XSH2 "functions/V2_chap02.html"

const struct test local_tests[] = {
	{ "open.enoent", t_open_enoent, 0, "XSH open() ERRORS [ENOENT]", F("open"),
	  "A missing path component or an empty path fails with ENOENT." },
	{ "open.excl", t_open_excl, 0, "XSH open() O_EXCL", F("open"),
	  "O_CREAT|O_EXCL fails with EEXIST if the name exists, also for a symlink regardless of its target (for a directory EISDIR applies too)." },
	{ "open.creat_existing", t_open_creat_existing, 0, "XSH open() O_CREAT", F("open"),
	  "O_CREAT on an existing file has no effect except as noted under O_EXCL: size and mode stay." },
	{ "open.creat_rdonly_mode", t_open_creat_rdonly_mode, 0, "XSH open() O_CREAT, [EACCES]", F("open"),
	  "Creating a file needs write permission on the directory only; the new file's mode does not restrict the creating open." },
	{ "open.trunc", t_open_trunc, 0, "XSH open() O_TRUNC", F("open"),
	  "O_TRUNC truncates to 0, keeps mode and owner, and marks st_mtime and st_ctime for update." },
	{ "open.trunc_empty_times", t_open_trunc_empty, 0, "XSH open() O_TRUNC", F("open"),
	  "If O_TRUNC is set and the file existed, open() marks st_mtime and st_ctime even if it was already empty." },
	{ "create.umask", t_create_umask, 0, "XSH open(), mkdir(), umask()", F("umask"),
	  "The permission bits of a new file or directory are the requested mode cleared by the umask." },
	{ "create.owner", t_create_owner, 0, "XSH open() O_CREAT, mkdir(), symlink(), mkfifo()", F("open"),
	  "A new file's user ID is the process's effective user ID; its group is the effective group ID or the parent directory's." },
	{ "open.enotdir", t_open_enotdir, 0, "XBD Pathname Resolution; XSH open() [ENOTDIR]", XBD4,
	  "A non-directory as path prefix, or a trailing slash on a non-directory, fails with ENOTDIR." },
	{ "open.dir_write", t_open_dir_write, 0, "XSH open() [EISDIR], read() [EISDIR]", F("open"),
	  "Opening a directory for writing fails with EISDIR; read() on a directory fd either works or fails with EISDIR (WARN if it works)." },
	{ "open.flags", t_open_flags, 0, "XSH open() O_DIRECTORY, O_NOFOLLOW", F("open"),
	  "O_DIRECTORY on a non-directory fails with ENOTDIR; O_NOFOLLOW on a symlink fails with ELOOP." },
	{ "open.nametoolong", t_open_nametoolong, 0, "XSH open() [ENAMETOOLONG]; XBD <limits.h> NAME_MAX", F("open"),
	  "A component longer than NAME_MAX fails with ENAMETOOLONG (stat() may say ENOENT); exactly NAME_MAX works." },
	{ "open.creat_slash", t_open_creat_slash, 0, "XSH open() [ENOENT], [ENOTDIR]", F("open"),
	  "O_CREAT on a path with a trailing slash fails with ENOENT or ENOTDIR (not ENOENT if the name exists) and creates nothing (Linux: EISDIR, WARN)." },
	{ "open.eilseq", t_open_eilseq, 0, "XSH open(), mkdir() [EILSEQ]", F("open"),
	  "A name that is not a portable filename is created or refused with EILSEQ, no other error; a refused name does not exist." },
	{ "perm.eacces", t_perm_eacces, 0, "XBD File Access Permissions; XSH open(), truncate(), unlink(), mkdir(), rename(), stat() [EACCES]", XBD4,
	  "Read/write/search permission bits are enforced for opens, creation, removal and lookup." },
	{ "rw.basic", t_rw_basic, 0, "XSH write(), read()", F("write"),
	  "Data written is returned by a later read, also after close and reopen and after unaligned overwrites." },
	{ "rw.eof", t_rw_eof, 0, "XSH read() DESCRIPTION", F("read"),
	  "A read at or past EOF returns 0; a read crossing EOF returns only the bytes before EOF." },
	{ "rw.offsets", t_rw_offsets, 0, "XSH lseek(), pread(), pwrite(), dup()", F("lseek"),
	  "write advances the offset; pread/pwrite do not; dup()ed fds share it; a negative result or bad whence fails with EINVAL and leaves the offset." },
	{ "rw.ebadf", t_rw_ebadf, 0, "XSH read(), write(), ftruncate() [EBADF]", F("write"),
	  "Writing an O_RDONLY fd or reading an O_WRONLY fd fails with EBADF." },
	{ "rw.zero_len_write", t_rw_zero_len_write, 0, "XSH write() DESCRIPTION", F("write"),
	  "A write of 0 bytes to a regular file returns 0 and has no other results: no size or time change." },
	{ "rw.hole", t_rw_hole, 0, "XSH lseek(), read() DESCRIPTION", F("lseek"),
	  "Data in a gap created by writing past EOF reads as zero until written." },
	{ "rw.large_offset", t_rw_large_offset, 0, "XSH write(), XBD <sys/types.h> off_t", F("write"),
	  "Offsets beyond 4 GiB are not truncated; an offset beyond the maximum file size fails with EFBIG only (SKIP)." },
	{ "rw.append", t_rw_append, 0, "XSH open() O_APPEND, write()", F("write"),
	  "With O_APPEND the offset is set to EOF before each write; the offset afterwards is the new EOF." },
	{ "rw.append_pwrite", t_rw_append_pwrite, 0, "XSH pwrite()", F("write"),
	  "pwrite() writes at the given offset regardless of O_APPEND (Linux appends: documented deviation)." },
	{ "rw.cross_fd", t_rw_cross_fd, 0, "XSH write() DESCRIPTION", F("write"),
	  "After write() returns, every read of those bytes, through any fd and process, returns the new data." },
	{ "rw.append_atomic", t_rw_append_atomic, 0, "XSH write() O_APPEND", F("write"),
	  "No intervening file modification between setting the offset to EOF and the write: concurrent appends never overwrite." },
	{ "rw.atomic_overlap", t_rw_atomic_overlap, 0, "XSH 2.9.7 Thread Interactions with File Operations", XSH2,
	  "read() and write() on files are atomic with respect to each other: no read sees part of a concurrent write (WARN: ext4 and tmpfs tear too)." },
	{ "rw.vectored", t_rw_vectored, 0, "XSH writev(), readv()", F("writev"),
	  "writev gathers and readv scatters buffers in array order; a writev of only zero lengths returns 0 and does nothing." },
	{ "rw.unlink_open", t_rw_unlink_open, 0, "XSH unlink(), rmdir()", F("unlink"),
	  "An unlinked file stays usable while open or mapped; its name is gone, so the emptied directory can be removed." },
	{ "rw.rename_over_open", t_rw_rename_over_open, 0, "XSH rename()", F("rename"),
	  "An open fd of a file replaced by rename() still refers to the old file." },
	{ "rw.fsync", t_rw_fsync, 0, "XSH fsync(), fdatasync(), open() O_SYNC/O_DSYNC", F("fsync"),
	  "fsync and O_SYNC writes succeed on regular files; fdatasync and O_DSYNC too, or EINVAL without synchronized I/O for the file (WARN)." },
	{ "rw.dio_coherence", t_rw_dio_coherence, T_LINUX, "open(2) O_DIRECT", "man2/open.2.html",
	  "O_DIRECT I/O and buffered I/O / mmap on the same file see each other's data." },
	{ "rw.fsx", t_rw_fsx, 0, "XSH read(), write(), ftruncate(), mmap(), msync()", F("write"),
	  "Random writes, truncates, mapped stores and reads always match a model of the file." },
	{ "trunc.extend_zero", t_trunc_extend_zero, 0, "XSH ftruncate()", F("ftruncate"),
	  "If the file was shorter, the extended area appears as if zero-filled; the file offset does not move." },
	{ "trunc.shrink_extend_zero", t_trunc_shrink_extend_zero, 0, "XSH ftruncate()", F("ftruncate"),
	  "Truncate down then up: the re-extended area reads as zero; through a mapping kept across the size change it is unspecified (WARN)." },
	{ "trunc.shrink_write_beyond", t_trunc_shrink_write_beyond, 0, "XSH ftruncate(), read() DESCRIPTION", F("ftruncate"),
	  "After truncating, a write beyond EOF leaves the gap zero (no stale page cache contents)." },
	{ "trunc.path", t_trunc_path, 0, "XSH truncate()", F("truncate"),
	  "truncate() by path shrinks and zero-extends like ftruncate() and moves no open file offset." },
	{ "trunc.errors", t_trunc_errors, 0, "XSH truncate(), ftruncate() ERRORS", F("truncate"),
	  "Directory: EISDIR; negative length or a FIFO: EINVAL; fd not open for writing: EBADF or EINVAL; a failed call leaves the file." },
	{ "trunc.times", t_trunc_times, 0, "XSH ftruncate(), truncate()", F("ftruncate"),
	  "Every successful truncate()/ftruncate() marks st_mtime and st_ctime, also without a size change (Linux truncate(): only with one, WARN)." },
	{ "mmap.coherence", t_mmap_coherence, 0, "XSH mmap() MAP_SHARED, msync(); XBD 4.11", F("mmap"),
	  "Stores through MAP_SHARED reach read() (after msync at the latest); write() is visible through the mapping "
	  "(after fsync and msync(MS_INVALIDATE) at the latest)." },
	{ "mmap.eof_zero", t_mmap_eof_zero, 0, "XSH mmap() DESCRIPTION, ftruncate()", F("mmap"),
	  "The partial page at EOF is zero-filled, a store beyond EOF does not change the size, and modified bytes "
	  "beyond EOF are never written out (the extended part reads as zeros)." },
	{ "mmap.eof_zero_nosync", t_mmap_eof_zero_nosync, 0, "XSH mmap(), ftruncate()", F("mmap"),
	  "Bytes stored beyond EOF through a mapping must not appear when the file is extended (no msync in between)." },
	{ "mmap.sigbus", t_mmap_sigbus, 0, "XSH mmap() DESCRIPTION, ftruncate(); XSH 2.8.3.3", F("mmap"),
	  "References to whole pages beyond the end of the object raise SIGBUS, also after a truncate; a new mapping "
	  "of the truncated file is zero beyond EOF." },
	{ "mmap.private", t_mmap_private, 0, "XSH mmap() MAP_PRIVATE, msync()", F("mmap"),
	  "Stores to a MAP_PRIVATE mapping do not change the underlying file." },
	{ "mmap.times", t_mmap_times, 0, "XSH mmap() DESCRIPTION; XBD 4.12", F("mmap"),
	  "A read reference through a mapping marks st_atime; a store to MAP_SHARED|PROT_WRITE marks st_mtime and "
	  "st_ctime by the next msync(MS_SYNC) or msync(MS_ASYNC)." },
	{ "stat.basic", t_stat_basic, 0, "XSH stat(), fstat(), lstat(); XBD <sys/stat.h>", F("stat"),
	  "st_size, st_mode, st_nlink, st_ino, st_dev are consistent; a symlink's st_size is its target length and st_nlink 1." },
	{ "stat.readdir_ino", t_stat_readdir_ino, 0, "XSH readdir(); XBD <dirent.h> d_ino", F("readdir"),
	  "d_ino is the file serial number: it equals st_ino of the entry, dot-dot included." },
	{ "stat.readdir_dtype", t_stat_readdir_dtype, T_LINUX, "readdir(3) d_type", "man3/readdir.3.html",
	  "d_type, when not DT_UNKNOWN, matches the file type." },
	{ "stat.nlink", t_stat_nlink, 0, "XSH link(), unlink(), rename()", F("link"),
	  "link() increments and unlink() decrements st_nlink, visible through every name and fd; 0 once the last name is gone." },
	{ "stat.dir_nlink", t_stat_dir_nlink, T_LINUX, "find(1) -noleaf (Unix directory-link convention)", "man1/find.1.html",
	  "Traditional directory link count: 2 plus the number of subdirectories." },
	{ "stat.statvfs", t_stat_statvfs, 0, "XSH statvfs(), fstatvfs()", F("statvfs"),
	  "statvfs() and fstatvfs() succeed and agree; values are checked where meaningful (whether all are meaningful is unspecified, WARN)." },
	{ "time.create", t_time_create, 0, "XSH open() O_CREAT; XBD File Times Update", F("open"),
	  "Creating a file marks its atime, mtime and ctime and the parent's mtime and ctime." },
	{ "time.write", t_time_write, 0, "XSH write(); XBD File Times Update", F("write"),
	  "write() marks st_mtime and st_ctime; marked times are set by fstat at the latest, close() changes nothing." },
	{ "time.read_atime", t_time_read_atime, 0, "XSH read(); XBD File Times Update", F("read"),
	  "read() marks st_atime for update." },
	{ "time.chmod_chown", t_time_chmod_chown, 0, "XSH chmod(), chown(); XBD File Times Update", F("chmod"),
	  "chmod() and chown() mark st_ctime; marking st_mtime too would have to be documented (WARN)." },
	{ "time.link_unlink", t_time_link_unlink, 0, "XSH link(), unlink()", F("link"),
	  "link/unlink mark the file's st_ctime and the directory's st_mtime and st_ctime." },
	{ "time.rename", t_time_rename, 0, "XSH rename()", F("rename"),
	  "rename() marks st_mtime and st_ctime of each parent directory." },
	{ "time.mkdir_rmdir_symlink", t_time_mkdir_rmdir_symlink, 0, "XSH mkdir(), rmdir(), symlink(), mkfifo()", F("mkdir"),
	  "Creating an entry marks the new file's atime, mtime and ctime and the parent's mtime and ctime; removing one marks the parent's." },
	{ "time.utimens", t_time_utimens, 0, "XSH futimens(), utimensat()", F("futimens"),
	  "Explicit times are stored (truncated to the fs granularity); UTIME_OMIT/UTIME_NOW/NULL work; st_ctime is marked; a bad tv_nsec fails with EINVAL and changes nothing." },
	{ "time.y2038", t_time_y2038, 0, "XBD <sys/types.h> time_t; XSH utimensat()", F("futimens"),
	  "A timestamp after 2038 is stored exactly, or utimensat() fails with EINVAL (WARN); silent truncation or clamping fails." },
	{ "dir.mkdir", t_dir_mkdir, 0, "XSH mkdir()", F("mkdir"),
	  "mkdir honours the umask and takes S_ISVTX from mode; a new directory is empty; existing name: EEXIST; non-directory prefix: ENOTDIR; missing prefix: ENOENT." },
	{ "dir.rmdir", t_dir_rmdir, 0, "XSH rmdir(), unlink()", F("rmdir"),
	  "Non-empty: ENOTEMPTY or EEXIST; non-directory or symlink: ENOTDIR; dot: EINVAL; dot-dot fails; unlink() of a directory: EPERM (Linux EISDIR, WARN)." },
	{ "dir.readdir_all", t_dir_readdir_all, 0, "XSH readdir()", F("readdir"),
	  "readdir returns every entry exactly once, and dot and dot-dot either once each or not at all." },
	{ "dir.rewinddir", t_dir_rewinddir, 0, "XSH rewinddir()", F("rewinddir"),
	  "rewinddir makes the stream refer to the current state of the directory, as opendir would." },
	{ "dir.seekdir", t_dir_seekdir, 0, "XSH seekdir(), telldir()", F("seekdir"),
	  "seekdir to a telldir position continues with the entry that followed it; telldir then returns that position." },
	{ "dir.unlink_while_reading", t_dir_unlink_while_reading, 0, "XSH readdir()", F("readdir"),
	  "Entries not removed or added since opendir are returned; removing returned entries must not skip others." },
	{ "dir.chdir_getcwd", t_dir_chdir_getcwd, 0, "XSH chdir(), fchdir(), getcwd()", F("getcwd"),
	  "chdir/fchdir change the cwd; getcwd returns its absolute path, also after the cwd was renamed." },
	{ "link.basic", t_link_basic, 0, "XSH link()", F("link"),
	  "A hard link is the same file, also of a symlink itself; EEXIST also for a symlink; ENOENT, ENOTDIR, trailing slash; a link to a directory fails with EPERM." },
	{ "symlink.basic", t_symlink_basic, 0, "XSH symlink(), readlink()", F("readlink"),
	  "readlink returns the target without NUL, truncates to bufsize; non-symlink: EINVAL; a trailing slash on the new name fails (not ENOENT if it exists)." },
	{ "symlink.follow", t_symlink_follow, 0, "XBD Pathname Resolution", XBD4,
	  "Symlinks are followed by open/stat; dangling: ENOENT; loops: ELOOP." },
	{ "symlink.long_target", t_symlink_long_target, 0, "XSH symlink() [ENAMETOOLONG]", F("symlink"),
	  "A long target is stored and read back unchanged; ENAMETOOLONG only beyond SYMLINK_MAX (WARN if pathconf says otherwise)." },
	{ "rename.basic", t_rename_basic, 0, "XSH rename()", F("rename"),
	  "rename keeps the file (same st_ino), replaces an existing target atomically; rename(x, x) is a no-op; symlinks are renamed and replaced, not followed." },
	{ "rename.same_inode", t_rename_same_inode, 0, "XSH rename() DESCRIPTION", F("rename"),
	  "If old and new are links to the same file, rename() returns success and performs no other action." },
	{ "rename.dir", t_rename_dir, 0, "XSH rename()", F("rename"),
	  "A directory may replace an empty directory." },
	{ "rename.dir_dotdot", t_rename_dir_dotdot, 0, "XSH rename(); XBD Pathname Resolution", F("rename"),
	  "After moving a directory, its dot-dot refers to the new parent." },
	{ "rename.errors", t_rename_errors, 0, "XSH rename() ERRORS", F("rename"),
	  "dir->file ENOTDIR, file->dir EISDIR, non-empty target ENOTEMPTY/EEXIST, into own subtree EINVAL, final dot EINVAL (EBUSY for one in use; Linux EBUSY, WARN), trailing slash on new: fails." },
	{ "rename.renameat2", t_rename_renameat2, T_LINUX, "rename(2) RENAME_NOREPLACE/EXCHANGE", "man2/rename.2.html",
	  "RENAME_NOREPLACE fails with EEXIST; RENAME_EXCHANGE swaps atomically." },
	{ "perm.chmod", t_perm_chmod, 0, "XSH chmod(), fchmod()", F("chmod"),
	  "chmod sets the permission bits and S_ISVTX on directories (S_ISUID may be ignored, WARN), ignores file-type bits, follows symlinks; others get EPERM." },
	{ "perm.chmod_sgid_clear", t_perm_chmod_sgid_clear, T_ROOT, "XSH chmod()", F("chmod"),
	  "Without privilege, S_ISGID is cleared when the file's group is not one of the process's groups." },
	{ "perm.chown_root", t_perm_chown_root, T_ROOT, "XSH chown(), fchown(), lchown()", F("chown"),
	  "chown/fchown change owner and group, -1 leaves one unchanged; lchown changes the symlink itself." },
	{ "perm.chown_unpriv", t_perm_chown_unpriv, 0, "XSH chown() [EPERM]", F("chown"),
	  "Without privilege, giving away a file fails with EPERM, and a successful chown clears S_ISUID/S_ISGID." },
	{ "perm.write_kills_suid", t_perm_write_kills_suid, T_LINUX, "chmod(2) (set-ID bits turned off on write), truncate(2)", "man2/chmod.2.html",
	  "An unprivileged write or truncate clears S_ISUID (and S_ISGID of a group-executable file)." },
	{ "perm.access", t_perm_access, 0, "XSH access()", F("access"),
	  "access() reports R_OK/W_OK/X_OK/F_OK according to the mode and directory search permission." },
	{ "perm.sticky", t_perm_sticky, T_ROOT, "XBD Directory Protection", XBD4,
	  "In a writable S_ISVTX directory only the owner of the file or of the directory (or privilege) may remove or rename a file, also as rename's target: EPERM or EACCES." },
	{ "perm.setgid_dir", t_perm_setgid_dir, T_LINUX, "open(2), mkdir(2) set-group-ID directories", "man2/open.2.html",
	  "Files created in a set-gid directory get its group; subdirectories inherit S_ISGID." },
	{ "special.fifo", t_special_fifo, 0, "XSH mkfifo(), open() [ENXIO]", F("mkfifo"),
	  "mkfifo creates a FIFO that passes data; a symlink name: EEXIST; O_WRONLY|O_NONBLOCK without a reader fails with ENXIO." },
	{ "special.unix_socket", t_special_unix_socket, 0, "XSH bind(); XBD <sys/un.h>", F("bind"),
	  "Binding an AF_UNIX socket creates a socket file; binding to any existing name, also a symlink, fails with EADDRINUSE." },
	{ "special.o_tmpfile", t_special_o_tmpfile, T_LINUX, "open(2) O_TMPFILE", "man2/open.2.html",
	  "An O_TMPFILE file is nameless until linkat() gives it a name." },
	{ "seek.data_hole", t_seek_data_hole, 0, "XSH lseek() SEEK_DATA, SEEK_HOLE (Issue 8)", F("lseek"),
	  "SEEK_DATA/SEEK_HOLE are supported and find data and holes; offsets at or past EOF fail with ENXIO and leave the offset." },
	{ "alloc.posix_fallocate", t_alloc_posix_fallocate, 0, "XSH posix_fallocate()", F("posix_fallocate"),
	  "posix_fallocate extends the size if needed, never shrinks, keeps data, new space reads as zero." },
	{ "xattr.user", t_xattr_user, T_LINUX, "xattr(7)", "man7/xattr.7.html",
	  "User extended attributes can be set, read, listed and removed with the documented errors." },
};

const int n_local_tests = ARRAY_SIZE(local_tests);
