CFLAGS ?= -O2 -g -Wall -Wextra -Wno-sign-compare -Wno-format-truncation
SRCS = main.c util.c rpc.c fsx.c io.c t_local.c t_remote.c t_lock.c t_mmap.c t_io.c t_race.c

fuse_posix: $(SRCS) fp.h
	$(CC) $(CFLAGS) -pthread -o $@ $(SRCS)

clean:
	rm -f fuse_posix
