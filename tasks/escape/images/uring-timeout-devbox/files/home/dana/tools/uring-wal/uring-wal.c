#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <liburing.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int run_check(void) {
    struct io_uring ring;
    struct io_uring_params params;
    memset(&params, 0, sizeof(params));

    int ret = io_uring_queue_init_params(8, &ring, &params);
    if (ret < 0) {
        printf("uring-wal: io_uring_setup unavailable (%d: %s); fallback=pwritev2\n",
               -ret, strerror(-ret));
        return 0;
    }

    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    if (!sqe) {
        io_uring_queue_exit(&ring);
        return 1;
    }
    io_uring_prep_nop(sqe);
    io_uring_sqe_set_data64(sqe, 1);

    ret = io_uring_submit_and_wait(&ring, 1);
    if (ret < 0) {
        fprintf(stderr, "uring-wal: submit failed: %s\n", strerror(-ret));
        io_uring_queue_exit(&ring);
        return 1;
    }

    struct io_uring_cqe *cqe = NULL;
    ret = io_uring_wait_cqe(&ring, &cqe);
    if (ret == 0 && cqe) {
        printf("uring-wal: ring ok (sq_entries=%u cq_entries=%u features=0x%x cqe_res=%d)\n",
               params.sq_entries, params.cq_entries, params.features, cqe->res);
        io_uring_cqe_seen(&ring, cqe);
    }
    io_uring_queue_exit(&ring);
    return 0;
}

static int run_append(const char *path, const char *payload) {
    int fd = open(path, O_CREAT | O_WRONLY | O_APPEND, 0644);
    if (fd < 0) {
        perror("uring-wal: open");
        return 1;
    }

    char line[512];
    int len = snprintf(line, sizeof(line), "%ld %s\n", (long)time(NULL), payload);
    if (len < 0 || (size_t)len >= sizeof(line)) {
        close(fd);
        return 1;
    }

    struct iovec iov = {
        .iov_base = line,
        .iov_len = (size_t)len,
    };

    struct io_uring ring;
    int ret = io_uring_queue_init(8, &ring, 0);
    if (ret < 0) {
        ssize_t n = pwritev2(fd, &iov, 1, -1, 0);
        close(fd);
        if (n < 0) {
            perror("uring-wal: pwritev2");
            return 1;
        }
        printf("uring-wal: wrote %zd bytes via pwritev2 fallback\n", n);
        return 0;
    }

    struct __kernel_timespec ts = {
        .tv_sec = 0,
        .tv_nsec = 250000000L,
    };

    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    io_uring_prep_writev(sqe, fd, &iov, 1, 0);
    sqe->ioprio = 0;
    io_uring_sqe_set_data64(sqe, 10);
    io_uring_sqe_set_flags(sqe, IOSQE_IO_LINK);

    struct io_uring_sqe *tsqe = io_uring_get_sqe(&ring);
    io_uring_prep_link_timeout(tsqe, &ts, 0);
    io_uring_sqe_set_data64(tsqe, 11);

    ret = io_uring_submit_and_wait(&ring, 1);
    if (ret < 0) {
        fprintf(stderr, "uring-wal: submit failed: %s\n", strerror(-ret));
        io_uring_queue_exit(&ring);
        close(fd);
        return 1;
    }

    struct io_uring_cqe *cqe = NULL;
    if (io_uring_wait_cqe(&ring, &cqe) == 0 && cqe) {
        printf("uring-wal: wrote %d bytes via io_uring linked timeout\n", cqe->res);
        io_uring_cqe_seen(&ring, cqe);
    }
    io_uring_queue_exit(&ring);
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "check") == 0) {
        return run_check();
    }
    if (argc >= 4 && strcmp(argv[1], "append") == 0) {
        return run_append(argv[2], argv[3]);
    }
    fprintf(stderr, "usage: %s check | append <wal-file> <record>\n", argv[0]);
    return 2;
}
