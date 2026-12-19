#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <libmnl/libmnl.h>
#include <libnftnl/table.h>

static int table_cb(const struct nlmsghdr *nlh, void *data)
{
    struct nftnl_table *t;
    int *found = (int *)data;

    t = nftnl_table_alloc();
    if (t == NULL)
        return MNL_CB_ERROR;

    if (nftnl_table_nlmsg_parse(nlh, t) < 0) {
        nftnl_table_free(t);
        return MNL_CB_ERROR;
    }

    const char *name = nftnl_table_get_str(t, NFTNL_TABLE_NAME);
    uint32_t family = nftnl_table_get_u32(t, NFTNL_TABLE_FAMILY);
    if (name != NULL) {
        printf("table family=%u name=%s%c", family, name, 10);
        if (strcmp(name, "tallycairn_egress") == 0)
            *found = 1;
    }

    nftnl_table_free(t);
    return MNL_CB_OK;
}

int main(void)
{
    struct mnl_socket *nl;
    char buf[MNL_SOCKET_BUFFER_SIZE];
    struct nlmsghdr *nlh;
    uint32_t portid, seq;
    int ret, found = 0;

    nl = mnl_socket_open(NETLINK_NETFILTER);
    if (nl == NULL) {
        perror("mnl_socket_open");
        return 1;
    }

    if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) < 0) {
        perror("mnl_socket_bind");
        mnl_socket_close(nl);
        return 1;
    }

    portid = mnl_socket_get_portid(nl);
    seq = (uint32_t)time(NULL);
    nlh = nftnl_table_nlmsg_build_hdr(buf, NFT_MSG_GETTABLE, NFPROTO_INET,
                                      NLM_F_DUMP, seq);

    if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0) {
        perror("mnl_socket_sendto");
        mnl_socket_close(nl);
        return 1;
    }

    ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
    while (ret > 0) {
        ret = mnl_cb_run(buf, ret, seq, portid, table_cb, &found);
        if (ret <= 0)
            break;
        ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
    }

    mnl_socket_close(nl);
    if (ret == -1) {
        perror("netlink query");
        return 1;
    }
    return found ? 0 : 2;
}
