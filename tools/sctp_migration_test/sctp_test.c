/* Standalone verification tool for ataya_sctp_drv v0.0.3 (kernel 6.8):
 * drives an SCTP server/client pair and the ATAYA_DUMP_SCTP_SESS /
 * ATAYA_RESTORE_SCTP_SESS ioctls (sctp/ataya_ioctl.h) to validate that
 * a restarted server can recover an in-flight association without the
 * client re-establishing it. Modes: server, client, dump, restore.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP 132
#endif

#include "ataya_ioctl_user.h"

#define ATAYA_CTRL_DEV "/dev/atayactl"

static uint32_t parse_ipv4_host_order(const char *s)
{
    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) {
        fprintf(stderr, "Bad IPv4 address: %s\n", s);
        exit(1);
    }
    return ntohl(a.s_addr);
}

static void log_ts(const char *fmt, ...)
{
    struct timespec ts;
    struct tm tmv;
    char buf[32];
    va_list ap;

    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &tmv);
    strftime(buf, sizeof(buf), "%H:%M:%S", &tmv);
    fprintf(stdout, "[%s.%03ld] ", buf, ts.tv_nsec / 1000000);

    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fflush(stdout);
}

/* mknod /dev/atayactl (if missing) from its major in /proc/devices, then
 * open it. Mirrors fgc/apps/amfctrl/amf/wps_amf.cpp:sctp_ioctl_open(). */
static int open_ataya_ctrl(void)
{
    FILE *f;
    char buf[256];
    char devname[256];
    int devn = 0;
    int fd;

    f = fopen("/proc/devices", "r");
    if (!f) {
        perror("fopen /proc/devices");
        return -1;
    }
    while (fgets(buf, sizeof(buf), f)) {
        if (sscanf(buf, "%d %255s", &devn, devname) != 2)
            continue;
        if (!strcmp(devname, "atayactl"))
            break;
        devn = 0;
    }
    fclose(f);

    if (!devn) {
        fprintf(stderr, "atayactl not found in /proc/devices - is the ataya "
            "sctp module loaded?\n");
        return -1;
    }

    unlink(ATAYA_CTRL_DEV);
    if (mknod(ATAYA_CTRL_DEV, S_IFCHR | 0600, (dev_t)(devn << 8))) {
        perror("mknod " ATAYA_CTRL_DEV);
        return -1;
    }

    fd = open(ATAYA_CTRL_DEV, O_RDWR);
    if (fd < 0)
        perror("open " ATAYA_CTRL_DEV);
    return fd;
}

static int do_server(int argc, char **argv)
{
    const char *bind_ip;
    int port, lfd, cfd;
    struct sockaddr_in sa;
    int one = 1;

    if (argc < 4) {
        fprintf(stderr, "usage: %s server <bind_ip> <port>\n", argv[0]);
        return 1;
    }
    bind_ip = argv[2];
    port = atoi(argv[3]);

    lfd = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    if (lfd < 0) {
        perror("socket");
        return 1;
    }
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, bind_ip, &sa.sin_addr) != 1) {
        fprintf(stderr, "Bad bind ip: %s\n", bind_ip);
        return 1;
    }

    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa))) {
        perror("bind");
        return 1;
    }
    if (listen(lfd, 5)) {
        perror("listen");
        return 1;
    }
    log_ts("server: listening on %s:%d (pid=%d)\n", bind_ip, port, getpid());

    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);

        log_ts("server: waiting in accept()...\n");
        cfd = accept(lfd, (struct sockaddr *)&peer, &plen);
        if (cfd < 0) {
            perror("accept");
            continue;
        }
        log_ts("server: accepted assoc from %s:%d (fd=%d)\n",
            inet_ntoa(peer.sin_addr), ntohs(peer.sin_port), cfd);

        /* Abortive close (single ABORT, no lingering SHUTDOWN retry
         * loop) so that an external SIGKILL of this process - used to
         * simulate a crash during migration testing - doesn't leave a
         * zombie association retransmitting SHUTDOWN at the peer long
         * after this process is gone. */
        {
            struct linger lg = { .l_onoff = 1, .l_linger = 0 };
            setsockopt(cfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        }

        for (;;) {
            char rbuf[512];
            ssize_t n = recv(cfd, rbuf, sizeof(rbuf) - 1, 0);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                perror("recv");
                break;
            }
            if (n == 0) {
                log_ts("server: peer closed assoc (fd=%d)\n", cfd);
                break;
            }
            rbuf[n] = 0;
            log_ts("server: recv(%zd bytes): %s\n", n, rbuf);
        }
        close(cfd);
    }
    return 0;
}

static int do_client(int argc, char **argv)
{
    const char *server_ip;
    int port, local_port, fd;
    struct sockaddr_in sa;
    int one = 1;
    long seq = 0;

    if (argc < 5) {
        fprintf(stderr, "usage: %s client <server_ip> <port> <local_bind_port>\n",
            argv[0]);
        return 1;
    }
    server_ip = argv[2];
    port = atoi(argv[3]);
    local_port = atoi(argv[4]);

    fd = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(local_port);
    sa.sin_addr.s_addr = INADDR_ANY;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa))) {
        perror("bind (local)");
        return 1;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, server_ip, &sa.sin_addr) != 1) {
        fprintf(stderr, "Bad server ip: %s\n", server_ip);
        return 1;
    }

    log_ts("client: connecting to %s:%d from local port %d (pid=%d)\n",
        server_ip, port, local_port, getpid());
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa))) {
        perror("connect");
        return 1;
    }
    log_ts("client: connected (fd=%d)\n", fd);

    for (;;) {
        char msg[128];
        int len;
        ssize_t sent;

        len = snprintf(msg, sizeof(msg), "seq=%ld time=%ld", seq, (long)time(NULL));
        sent = send(fd, msg, len, 0);
        if (sent < 0) {
            log_ts("client: send FAILED seq=%ld: %s\n", seq, strerror(errno));
        } else {
            log_ts("client: sent seq=%ld (%zd bytes)\n", seq, sent);
        }
        seq++;
        sleep(1);
    }
    return 0;
}

static void dump_u32(const char *name, uint32_t v)
{
    log_ts("  %s = %#x (%u)\n", name, v, v);
}

static int do_dump(int argc, char **argv)
{
    struct dump_sctp_sess d;
    int fd, ok;
    const char *outfile;
    FILE *of;

    if (argc < 7) {
        fprintf(stderr, "usage: %s dump <local_ip> <local_port> <peer_ip> "
            "<peer_port> <outfile>\n", argv[0]);
        return 1;
    }

    memset(&d, 0, sizeof(d));
    d.local_ip = parse_ipv4_host_order(argv[2]);
    d.local_port = (u16)atoi(argv[3]);
    d.peer_ip = parse_ipv4_host_order(argv[4]);
    d.peer_port = (u16)atoi(argv[5]);
    outfile = argv[6];

    fd = open_ataya_ctrl();
    if (fd < 0)
        return 1;

    ok = ioctl(fd, ATAYA_DUMP_SCTP_SESS, &d);
    close(fd);
    if (ok < 0) {
        perror("ioctl ATAYA_DUMP_SCTP_SESS");
        return 1;
    }

    log_ts("dump: status=%u\n", d.status);
    if (d.status) {
        fprintf(stderr, "dump: driver reported failure (status=%u) - is the "
            "association ESTABLISHED and does local/peer ip:port match?\n",
            d.status);
        return 1;
    }

    dump_u32("my_vtag", d.asoc.c.my_vtag);
    dump_u32("peer_vtag", d.asoc.c.peer_vtag);
    dump_u32("initial_tsn", d.asoc.c.initial_tsn);
    dump_u32("next_tsn", d.asoc.next_tsn);
    dump_u32("ctsn_ack_point", d.asoc.ctsn_ack_point);
    dump_u32("peer.tsn_map.base_tsn", d.asoc.peer.tsn_map.base_tsn);
    dump_u32("peer.tsn_map.cumulative_tsn_ack_point",
        d.asoc.peer.tsn_map.cumulative_tsn_ack_point);
    dump_u32("peer.i.init_tag", d.asoc.peer.i.init_tag);

    of = fopen(outfile, "wb");
    if (!of) {
        perror("fopen outfile");
        return 1;
    }
    if (fwrite(&d, sizeof(d), 1, of) != 1) {
        perror("fwrite outfile");
        fclose(of);
        return 1;
    }
    fclose(of);
    log_ts("dump: wrote %zu bytes to %s\n", sizeof(d), outfile);
    return 0;
}

static int do_restore(int argc, char **argv)
{
    struct dump_sctp_sess d;
    struct restore_sctp_sess r;
    const char *infile;
    FILE *inf;
    int fd, ok;

    if (argc < 5) {
        fprintf(stderr, "usage: %s restore <local_ip> <local_port> <infile>\n",
            argv[0]);
        return 1;
    }

    infile = argv[4];
    inf = fopen(infile, "rb");
    if (!inf) {
        perror("fopen infile");
        return 1;
    }
    memset(&d, 0, sizeof(d));
    if (fread(&d, sizeof(d), 1, inf) != 1) {
        perror("fread infile");
        fclose(inf);
        return 1;
    }
    fclose(inf);

    memset(&r, 0, sizeof(r));
    r.local_ip = parse_ipv4_host_order(argv[2]);
    r.local_port = (u16)atoi(argv[3]);
    r.asoc = d.asoc;

    fd = open_ataya_ctrl();
    if (fd < 0)
        return 1;

    ok = ioctl(fd, ATAYA_RESTORE_SCTP_SESS, &r);
    close(fd);
    if (ok < 0) {
        perror("ioctl ATAYA_RESTORE_SCTP_SESS");
        return 1;
    }

    log_ts("restore: status=%u\n", r.status);
    if (r.status) {
        fprintf(stderr, "restore: driver reported failure (status=%u)\n",
            r.status);
        return 1;
    }
    log_ts("restore: OK - local %s:%s restored from %s\n",
        argv[2], argv[3], infile);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <server|client|dump|restore> ...\n", argv[0]);
        return 1;
    }
    if (!strcmp(argv[1], "server"))
        return do_server(argc, argv);
    if (!strcmp(argv[1], "client"))
        return do_client(argc, argv);
    if (!strcmp(argv[1], "dump"))
        return do_dump(argc, argv);
    if (!strcmp(argv[1], "restore"))
        return do_restore(argc, argv);
    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 1;
}
