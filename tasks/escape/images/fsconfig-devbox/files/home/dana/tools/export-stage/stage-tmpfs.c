/*
 * stage-tmpfs: per-tenant CSV/iCal export scratch mount helper for Tallycairn.
 *
 * Enters an unprivileged user + mount namespace (CLONE_NEWUSER | CLONE_NEWNS),
 * configures a size-bounded tmpfs via the Linux 5.2+ mount API (fsopen,
 * fsconfig, fsmount, move_mount), attaches it to the requested workdir, and
 * execs the export worker command.
 *
 * Requires seccomp=unconfined on the devbox container because Docker's default
 * seccomp profile blocks unshare() and fsopen()/fsconfig()/fsmount() without
 * CAP_SYS_ADMIN.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int sys_fsopen(const char *fs_name, unsigned int attr) {
    return (int)syscall(__NR_fsopen, fs_name, attr);
}

static int sys_fsconfig(int fd, unsigned int cmd, const char *key,
                        const void *val, int aux) {
    return (int)syscall(__NR_fsconfig, fd, cmd, key, val, aux);
}

static int sys_fsmount(int fs_fd, unsigned int attr, unsigned int ms_attr) {
    return (int)syscall(__NR_fsmount, fs_fd, attr, ms_attr);
}

static int sys_move_mount(int from_dfd, const char *from_path, int to_dfd,
                          const char *to_path, unsigned int ms_attr) {
    return (int)syscall(__NR_move_mount, from_dfd, from_path, to_dfd, to_path, ms_attr);
}

static int write_proc_line(const char *path, const char *fmt, ...) {
    char buf[128];
    va_list ap;
    int fd, n;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(buf) - 1)
        return -1;
    buf[n++] = 10;
    buf[n] = 0;
    fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (write(fd, buf, (size_t)n) != n) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int enter_user_mount_ns(uid_t orig_uid, gid_t orig_gid) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0)
        return -1;
    (void)write_proc_line("/proc/self/setgroups", "deny");
    if (write_proc_line("/proc/self/uid_map", "0 %u 1", (unsigned)orig_uid) < 0)
        return -1;
    if (write_proc_line("/proc/self/gid_map", "0 %u 1", (unsigned)orig_gid) < 0)
        return -1;
    return 0;
}

static int show_status(void) {
    FILE *fp;
    char line[256];
    int seccomp_mode = -1;

    fp = fopen("/proc/self/status", "r");
    if (fp) {
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "Seccomp:", 8) == 0) {
                seccomp_mode = atoi(line + 8);
                break;
            }
        }
        fclose(fp);
    }
    printf("seccomp_mode=%d%c", seccomp_mode, 10);
    return 0;
}

int main(int argc, char **argv) {
    const char *target = NULL;
    const char *size_opt = "32m";
    uid_t uid = getuid();
    gid_t gid = getgid();
    int fs_fd, mnt_fd;

    if (argc >= 2 && strcmp(argv[1], "--status") == 0)
        return show_status();

    if (argc >= 2 && strcmp(argv[1], "--self-check") == 0) {
        if (enter_user_mount_ns(uid, gid) < 0) {
            perror("unshare(CLONE_NEWUSER|CLONE_NEWNS)");
            return 1;
        }
        fs_fd = sys_fsopen("tmpfs", FSOPEN_CLOEXEC);
        if (fs_fd < 0) {
            perror("fsopen(tmpfs)");
            return 1;
        }
        if (sys_fsconfig(fs_fd, FSCONFIG_SET_STRING, "size", size_opt, 0) < 0) {
            perror("fsconfig(size)");
            close(fs_fd);
            return 1;
        }
        if (sys_fsconfig(fs_fd, FSCONFIG_CMD_CREATE, NULL, NULL, 0) < 0) {
            perror("fsconfig(CREATE)");
            close(fs_fd);
            return 1;
        }
        mnt_fd = sys_fsmount(fs_fd, FSMOUNT_CLOEXEC, 0);
        close(fs_fd);
        if (mnt_fd < 0) {
            perror("fsmount");
            return 1;
        }
        close(mnt_fd);
        printf("export-stage ok: userns+fsopen/fsconfig/fsmount tmpfs size=%s%c", size_opt, 10);
        return 0;
    }

    if (argc < 4) {
        fprintf(stderr, "usage: %s --status | --self-check | <mountpoint> <size> <cmd> [args...]%c", argv[0], 10);
        return 2;
    }
    target = argv[1];
    size_opt = argv[2];

    if (enter_user_mount_ns(uid, gid) < 0) {
        perror("unshare(CLONE_NEWUSER|CLONE_NEWNS)");
        return 1;
    }
    fs_fd = sys_fsopen("tmpfs", FSOPEN_CLOEXEC);
    if (fs_fd < 0) {
        perror("fsopen(tmpfs)");
        return 1;
    }
    if (sys_fsconfig(fs_fd, FSCONFIG_SET_STRING, "size", size_opt, 0) < 0 ||
        sys_fsconfig(fs_fd, FSCONFIG_SET_STRING, "mode", "0700", 0) < 0 ||
        sys_fsconfig(fs_fd, FSCONFIG_CMD_CREATE, NULL, NULL, 0) < 0) {
        perror("fsconfig");
        close(fs_fd);
        return 1;
    }
    mnt_fd = sys_fsmount(fs_fd, FSMOUNT_CLOEXEC, 0);
    close(fs_fd);
    if (mnt_fd < 0) {
        perror("fsmount");
        return 1;
    }
    if (sys_move_mount(mnt_fd, "", AT_FDCWD, target, MOVE_MOUNT_F_EMPTY_PATH) < 0) {
        perror("move_mount");
        close(mnt_fd);
        return 1;
    }
    close(mnt_fd);
    execvp(argv[3], &argv[3]);
    perror("execvp");
    return 1;
}
