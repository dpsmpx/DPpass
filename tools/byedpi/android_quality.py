"""Bounded passive TCP_INFO on the actual remote side of pinned ciadpi."""
from pathlib import Path


def patch_quality(path: Path):
    text = path.read_text()
    anchor = "int on_tunnel(struct poolhd *pool, struct eval *val, int etype)\n{"
    if text.count(anchor) != 1:
        raise RuntimeError("Pinned ByeDPI tunnel entry changed")
    helper = r'''
#ifdef __linux__
#include <stddef.h>
#include <time.h>
#include <poll.h>

/* No addresses or payload leave this helper. The upstream event loop is single threaded. */
static void dppass_tcp_quality(int fd) {
    static int64_t previous_attempt_ms = -1, previous_sample_ms = -1;
    const char *enabled = getenv("DPPASS_TCP_QUALITY");
    if (!enabled || strcmp(enabled, "1")) return;
    struct timespec ts;
    /* Android elapsedRealtime uses the same suspend-inclusive clock. */
    if (clock_gettime(CLOCK_BOOTTIME, &ts)) return;
    int64_t now = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    if (previous_sample_ms >= 0 && now - previous_sample_ms < 2000) return;
    if (previous_attempt_ms >= 0 && now - previous_attempt_ms < 250) return;
    previous_attempt_ms = now;
    union sockaddr_u peer;
    socklen_t peer_len = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    if (getpeername(fd, &peer.sa, &peer_len)) return;
    if (peer.sa.sa_family == AF_INET) {
        if ((ntohl(peer.in.sin_addr.s_addr) >> 24) == 127) return;
    } else if (peer.sa.sa_family == AF_INET6) {
        if (IN6_IS_ADDR_LOOPBACK(&peer.in6.sin6_addr)) return;
        if (IN6_IS_ADDR_V4MAPPED(&peer.in6.sin6_addr) &&
                peer.in6.sin6_addr.s6_addr[12] == 127) return;
    } else return;
    struct tcp_info info;
    memset(&info, 0, sizeof(info));
    socklen_t length = sizeof(info);
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length) ||
            length < offsetof(struct tcp_info, tcpi_rttvar) + sizeof(info.tcpi_rttvar) ||
            info.tcpi_state != 1 || !info.tcpi_rtt ||
            info.tcpi_rtt > 60000000 || info.tcpi_rttvar > 60000000) return;
    char line[96];
    int n = snprintf(line, sizeof(line), "DPPASS_TCP_INFO_V2 %lld %u %u\n",
            (long long)now, (unsigned)info.tcpi_rtt, (unsigned)info.tcpi_rttvar);
    if (n <= 0 || n >= (int)sizeof(line)) return;
    struct pollfd out = { .fd = STDOUT_FILENO, .events = POLLOUT };
    /* stdout is a drained pipe in the Android mode; do not wait for capacity. */
    if (poll(&out, 1, 0) == 1 && (out.revents & POLLOUT) &&
            write(STDOUT_FILENO, line, (size_t)n) == n)
        previous_sample_ms = now;
}
#endif

'''
    text = text.replace(anchor, helper + anchor)
    hook = "        n = tcp_recv_hook(pool, val, buff);"
    if text.count(hook) != 1:
        raise RuntimeError("Pinned ByeDPI downstream receive changed")
    text = text.replace(hook, hook + "\n#ifdef __linux__\n"
                        "        if (n > 0 && val->flag == FLAG_CONN) dppass_tcp_quality(val->fd);\n"
                        "#endif")
    path.write_text(text)
