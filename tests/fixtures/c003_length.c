#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <stdlib.h>

struct pkt { unsigned short len; char data[64]; };

void handle(int fd) {
    char hdr[2], body[64], out[64];
    read(fd, hdr, 2);
    int n = hdr[0] * 256 + hdr[1];
    recv(fd, body, n, 0); // expect: C003
    memcpy(out, body, n); // expect: C003
}

void handle_safe(int fd) {
    char hdr[2], body[64];
    read(fd, hdr, 2);
    int n = hdr[0] * 256 + hdr[1];
    if (n < 0 || n > (int)sizeof body) return;
    recv(fd, body, n, 0);
}

int main(int argc, char **argv) {
    char dst[32];
    size_t len = strtoul(argv[1], NULL, 10);
    memcpy(dst, argv[2], len); // expect: C003
    size_t ok = strtoul(argv[1], NULL, 10);
    if (ok >= sizeof dst) return 1;
    memcpy(dst, argv[2], ok);
    return 0;
}
