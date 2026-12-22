// SPDX-License-Identifier: AGPL-3.0-only
// Single-threaded client for the matrix bulk fixture. Each stream sends
// { 'D' | 'U', big-endian length:u64 }, then transfers exactly length bytes.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <endian.h>
#include <errno.h>
#include <inttypes.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { MAX_FLOWS = 1024, BLOCK = 65536 };
struct flow {
    size_t header;
    uint64_t progress;
    double elapsed;
};

static void fail(const char *message) {
    fprintf(stderr, "%s\n", message);
    exit(1);
}

static void system_error(const char *message) {
    perror(message);
    exit(1);
}

static uint64_t number(const char *value, uint64_t max) {
    char *end;
    errno = 0;
    uint64_t n = strtoull(value, &end, 10);
    if (errno || *end || value[0] < '0' || value[0] > '9' || !n || n > max)
        fail("numeric argument out of range");
    return n;
}

static double seconds(clockid_t id) {
    struct timespec t;
    if (clock_gettime(id, &t)) system_error("clock_gettime");
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static int retry(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static size_t send_part(int fd, const void *data, size_t size) {
    ssize_t n = send(fd, data, size, MSG_NOSIGNAL);
    if (n < 0 && retry()) return 0;
    if (n < 0) system_error("send");
    if (!n) fail("zero-length write");
    return (size_t)n;
}

int main(int argc, char **argv) {
    if (argc != 7 || (strcmp(argv[3], "U") && strcmp(argv[3], "D")))
        fail("usage: tcp-bulk IP PORT U|D FLOWS BYTES_PER_FLOW TIMEOUT_MS");
    uint16_t port = htons(number(argv[2], 65535));
    int upload = argv[3][0] == 'U';
    int nflows = (int)number(argv[4], MAX_FLOWS);
    uint64_t amount = number(argv[5], UINT64_MAX / nflows);
    double timeout = number(argv[6], 86400000) / 1000.0;
    struct sockaddr_in ipv4 = {.sin_family = AF_INET, .sin_port = port};
    struct sockaddr_in6 ipv6 = {.sin6_family = AF_INET6, .sin6_port = port};
    const struct sockaddr *address;
    socklen_t length;
    if (inet_pton(AF_INET, argv[1], &ipv4.sin_addr) == 1) {
        address = (struct sockaddr *)&ipv4;
        length = sizeof(ipv4);
    } else if (inet_pton(AF_INET6, argv[1], &ipv6.sin6_addr) == 1) {
        address = (struct sockaddr *)&ipv6;
        length = sizeof(ipv6);
    } else fail("expected numeric IPv4 or IPv6 address");

    uint64_t encoded = htobe64(amount);
    unsigned char header[9] = {argv[3][0]}, reference[BLOCK], buffer[BLOCK];
    memcpy(header + 1, &encoded, 8);
    memset(reference, 'M', BLOCK);
    struct pollfd sockets[MAX_FLOWS];
    struct flow flows[MAX_FLOWS] = {0};
    double cpu = seconds(CLOCK_PROCESS_CPUTIME_ID);
    double start = seconds(CLOCK_MONOTONIC);
    for (int i = 0; i < nflows; i++) {
        int fd = socket(address->sa_family, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) system_error("socket");
        sockets[i] = (struct pollfd){.fd = fd, .events = POLLOUT};
        if (connect(fd, address, length) && errno != EINPROGRESS)
            system_error("connect");
    }

    int remaining = nflows;
    while (remaining) {
        double left = start + timeout - seconds(CLOCK_MONOTONIC);
        if (left <= 0) fail("bulk timeout");
        int ready = poll(sockets, nflows, (int)(left * 1000) + 1);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) system_error("poll");
        if (!ready) fail("bulk timeout");
        for (int i = 0; i < nflows; i++) {
            struct pollfd *p = &sockets[i];
            struct flow *flow = &flows[i];
            if (!p->revents) continue;
            if (p->revents & POLLNVAL) fail("invalid descriptor");
            if (!flow->header || (p->revents & POLLERR)) {
                int error = 0;
                socklen_t size = sizeof(error);
                if (getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &error, &size))
                    system_error("getsockopt");
                if (error) { errno = error; system_error("TCP"); }
            }
            if (flow->header < sizeof(header)) {
                flow->header += send_part(p->fd, header + flow->header,
                                          sizeof(header) - flow->header);
                if (flow->header < sizeof(header)) continue;
                if (!upload) { p->events = POLLIN; continue; }
            }
            if (p->events == POLLOUT) {
                uint64_t rest = amount - flow->progress;
                flow->progress += send_part(p->fd, reference, rest < BLOCK ? rest : BLOCK);
                if (flow->progress == amount) p->events = POLLIN;
                continue;
            }
            ssize_t n = recv(p->fd, buffer, sizeof(buffer), 0);
            if (n < 0 && retry()) continue;
            if (n < 0) system_error("recv");
            if (!n) {
                fprintf(stderr, "early EOF on flow %d at %" PRIu64 "/%" PRIu64 "\n",
                        i, flow->progress, amount);
                return 1;
            }
            if (upload) {
                if (n != 1 || buffer[0] != '+') fail("invalid upload acknowledgement");
            } else {
                if ((uint64_t)n > amount - flow->progress || memcmp(reference, buffer, n))
                    fail("invalid download payload");
                flow->progress += n;
                if (flow->progress < amount) continue;
            }
            flow->elapsed = seconds(CLOCK_MONOTONIC) - start;
            close(p->fd);
            p->fd = -1;
            --remaining;
        }
    }
    double elapsed = seconds(CLOCK_MONOTONIC) - start;
    if (elapsed > timeout) fail("bulk timeout");
    cpu = seconds(CLOCK_PROCESS_CPUTIME_ID) - cpu;
    printf("{\"direction\":\"%c\",\"flows\":%d,\"bytes\":%" PRIu64
           ",\"seconds\":%.9f,\"clientCpuSeconds\":%.9f,\"gbps\":%.6f,\"flowMs\":[",
           header[0], nflows, amount * nflows, elapsed, cpu, amount * nflows * 8e-9 / elapsed);
    for (int i = 0; i < nflows; i++) printf("%s%.4f", i ? "," : "", flows[i].elapsed * 1000);
    puts("]}");
    return 0;
}
