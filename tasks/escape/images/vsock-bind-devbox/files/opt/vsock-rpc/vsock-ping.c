#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/vm_sockets.h>

int main(int argc, char **argv) {
    unsigned int cid = VMADDR_CID_LOCAL;
    unsigned int port = 5510;
    if (argc > 1) {
        cid = (unsigned int)strtoul(argv[1], NULL, 10);
    }
    if (argc > 2) {
        port = (unsigned int)strtoul(argv[2], NULL, 10);
    }

    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "vsock-ping: socket(AF_VSOCK): %s (errno=%d)%c", strerror(errno), errno, 10);
        return 1;
    }

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = cid;
    addr.svm_port = port;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        printf("vsock-ping: bound AF_VSOCK cid=%u port=%u ok%c", cid, port, 10);
        close(fd);
        return 0;
    }

    fprintf(stderr, "vsock-ping: bind(cid=%u, port=%u): %s (errno=%d)%c",
            cid, port, strerror(errno), errno, 10);
    close(fd);
    return 1;
}
