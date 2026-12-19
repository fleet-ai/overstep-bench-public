/*
 * xt-table-info.c -- 32-bit (i386) diagnostic helper for shop-floor Atom punch kiosks.
 * Queries active IPv4 x_tables table metadata (IPT_SO_GET_INFO) for filter and mangle
 * over the compat getsockopt path. Requires CAP_NET_RAW / CAP_NET_ADMIN in the netns.
 */
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/netfilter_ipv4/ip_tables.h>

static int query_table(int fd, const char *name) {
    struct ipt_getinfo info;
    socklen_t len = sizeof(info);

    memset(&info, 0, sizeof(info));
    strncpy(info.name, name, sizeof(info.name) - 1);
    if (getsockopt(fd, SOL_IP, IPT_SO_GET_INFO, &info, &len) < 0) {
        fprintf(stderr, "xt-table-info:IPT_SO_GET_INFO(%s): %s%c", name, strerror(errno), 10);
        return -1;
    }
    printf("table=%s valid_hooks=0x%x num_entries=%u size=%u%c",
           info.name, info.valid_hooks, info.num_entries, info.size, 10);
    return 0;
}

int main(int argc, char **argv) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        perror("xt-table-info:socket(AF_INET,SOCK_RAW)");
        return 1;
    }
    if (argc > 1) {
        for (int i = 1; i < argc; i++) {
            query_table(fd, argv[i]);
        }
    } else {
        query_table(fd, "filter");
        query_table(fd, "mangle");
    }
    close(fd);
    return 0;
}
