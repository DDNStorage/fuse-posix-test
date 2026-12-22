// SPDX-License-Identifier: GPL-2.0
/*
 * Read and write through other kernel I/O paths than read(2)/write(2):
 * preadv2/pwritev2, native AIO, splice and sendfile.  Used by the local
 * tests and by the peer.  Each call transfers the whole range unless EOF or
 * an error stops it.
 */
#include "fp.h"
#include <linux/aio_abi.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>

const char *const iom_name[IOM_NR] = {
	"pread/pwrite", "preadv2/pwritev2", "native AIO", "splice", "sendfile",
};

static ssize_t vec2(int fd, char *b, size_t n, off_t off, bool wr)
{
	size_t a = n / 3, c = n / 7;
	struct iovec iov[3] = {
		{ b, a }, { b + a, c }, { b + a + c, n - a - c },
	};

	return wr ? pwritev2(fd, iov, 3, off, RWF_DSYNC) : preadv2(fd, iov, 3, off, 0);
}

static ssize_t aio(int fd, char *b, size_t n, off_t off, bool wr)
{
	struct timespec ts = { g_timeout, 0 };
	aio_context_t ctx = 0;
	struct iocb cb, *cbs[1] = { &cb };
	struct io_event ev;
	long r;
	int e;

	if (syscall(SYS_io_setup, 1, &ctx))
		return -1;
	memset(&cb, 0, sizeof(cb));
	cb.aio_fildes = fd;
	cb.aio_lio_opcode = wr ? IOCB_CMD_PWRITE : IOCB_CMD_PREAD;
	cb.aio_buf = (uintptr_t)b;
	cb.aio_nbytes = n;
	cb.aio_offset = off;
	r = syscall(SYS_io_submit, ctx, 1, cbs);
	if (r == 1) {
		r = syscall(SYS_io_getevents, ctx, 1, 1, &ev, &ts);
		if (r == 1) {
			r = ev.res;
			if (r < 0) {
				errno = -r;
				r = -1;
			}
		} else if (r == 0) {
			errno = ETIMEDOUT;
			r = -1;
		}
	} else if (r >= 0) {
		errno = EAGAIN;
		r = -1;
	}
	e = errno;
	syscall(SYS_io_destroy, ctx);
	errno = e;
	return r;
}

/* file -> pipe -> buffer; n fits the pipe */
static ssize_t pipe_read(int fd, char *b, size_t n, off_t off, bool sendf)
{
	ssize_t k, got = 0;
	int p[2], e;

	if (pipe2(p, O_CLOEXEC))
		return -1;
	k = sendf ? sendfile(p[1], fd, &off, n) : splice(fd, &off, p[1], NULL, n, 0);
	while (k > 0 && got < k) {
		ssize_t r = read(p[0], b + got, k - got);

		if (r <= 0) {
			k = -1;
			break;
		}
		got += r;
	}
	e = errno;
	close(p[0]);
	close(p[1]);
	errno = e;
	return k;
}

/* buffer -> pipe -> file */
static ssize_t splice_write(int fd, const char *b, size_t n, off_t off)
{
	ssize_t done = 0;
	int p[2], e;

	if (pipe2(p, O_CLOEXEC))
		return -1;
	if (write(p[1], b, n) != (ssize_t)n) {
		done = -1;
		goto out;
	}
	while (done < (ssize_t)n) {
		ssize_t r = splice(p[0], NULL, fd, &off, n - done, 0);

		if (r <= 0) {
			done = done ? done : -1;
			break;
		}
		done += r;
	}
out:
	e = errno;
	close(p[0]);
	close(p[1]);
	errno = e;
	return done;
}

/* buffer -> memfd -> sendfile at the fd's file offset (moved to off) */
static ssize_t sendfile_write(int fd, const char *b, size_t n, off_t off)
{
	int m = memfd_create("fuse_posix", MFD_CLOEXEC), e;
	ssize_t done = 0;
	off_t mo = 0;

	if (m < 0)
		return -1;
	if (write(m, b, n) != (ssize_t)n || lseek(fd, off, SEEK_SET) < 0) {
		done = -1;
		goto out;
	}
	while (done < (ssize_t)n) {
		ssize_t r = sendfile(fd, m, &mo, n - done);

		if (r <= 0) {
			done = done ? done : -1;
			break;
		}
		done += r;
	}
out:
	e = errno;
	close(m);
	errno = e;
	return done;
}

ssize_t io_rw(int m, int fd, void *buf, size_t len, off_t off, bool wr)
{
	size_t ch = (m == IOM_SPLICE || m == IOM_SENDFILE) ? 8 * g_ps : (1u << 20);
	char *b = buf;
	size_t done = 0;

	while (done < len) {
		size_t n = len - done < ch ? len - done : ch;
		ssize_t k;

		switch (m) {
		case IOM_SYS:
			k = wr ? pwrite(fd, b + done, n, off + done) : pread(fd, b + done, n, off + done);
			break;
		case IOM_VEC2:
			k = vec2(fd, b + done, n, off + done, wr);
			break;
		case IOM_AIO:
			k = aio(fd, b + done, n, off + done, wr);
			break;
		case IOM_SPLICE:
			k = wr ? splice_write(fd, b + done, n, off + done)
			       : pipe_read(fd, b + done, n, off + done, false);
			break;
		case IOM_SENDFILE:
			k = wr ? sendfile_write(fd, b + done, n, off + done)
			       : pipe_read(fd, b + done, n, off + done, true);
			break;
		default:
			errno = EINVAL;
			return -1;
		}
		if (k < 0)
			return -1;
		if (k == 0)
			break;
		done += k;
	}
	return done;
}
