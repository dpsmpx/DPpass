#!/usr/bin/env python3
"""Exercise both isolated queue profiles with real packets in a fresh netns."""

import os
import select
import socket
import struct
import subprocess
import sys
from contextlib import contextmanager

QUEUE = "46192"
WINDOW_QUEUE = "46193"
RECEIPT = b"ready 3 1=pass 2=pass 3=pass\n"
WINDOW_RECEIPT = b"ready 3 input=wsize\n"
FIXTURE = b"dppass isolated packet fixture\0" * 33


@contextmanager
def helper(binary, *args, receipt=RECEIPT):
    proc = subprocess.Popen([binary, *(args or ("serve", QUEUE))], stdout=subprocess.PIPE)
    try:
        readers, _, _ = select.select([proc.stdout], [], [], 5)
        assert readers and proc.stdout.readline() == receipt, "NFQUEUE readiness missing"
        yield
    finally:
        proc.terminate()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
    assert proc.returncode == 0, f"queue helper exit {proc.returncode}"


@contextmanager
def queue_rule(table, selector, queue, bypass=False):
    rule = [*selector, "-j", "NFQUEUE", "--queue-num", queue]
    if bypass:
        rule.append("--queue-bypass")
    subprocess.run([table, "-t", "mangle", "-A", *rule], timeout=5, check=True)
    try:
        yield
    finally:
        subprocess.run([table, "-t", "mangle", "-D", *rule], timeout=5, check=True)


def output_rule(table, protocol, address, port, bypass=False):
    selector = ["OUTPUT", "-o", "lo", "-p", protocol, "-d", address, "--dport", str(port)]
    return queue_rule(table, selector, QUEUE, bypass=bypass)


def exchange_udp(family, address, table, bypass=False):
    with socket.socket(family, socket.SOCK_DGRAM) as server, socket.socket(family, socket.SOCK_DGRAM) as client:
        server.settimeout(3)
        server.bind((address, 0))
        with output_rule(table, "udp", address, server.getsockname()[1], bypass):
            client.sendto(FIXTURE, server.getsockname())
            received, _ = server.recvfrom(4096)
            assert received == FIXTURE, f"{table}: UDP payload changed"


def exchange_tcp(family, address, table):
    with socket.socket(family, socket.SOCK_STREAM) as server, socket.socket(family, socket.SOCK_STREAM) as client:
        server.settimeout(3)
        client.settimeout(3)
        server.bind((address, 0))
        server.listen(1)
        with output_rule(table, "tcp", address, server.getsockname()[1]):
            client.connect(server.getsockname())
            client.sendall(FIXTURE)
            client.shutdown(socket.SHUT_WR)
            conn, _ = server.accept()
            with conn, conn.makefile("rb") as stream:
                conn.settimeout(3)
                assert stream.read() == FIXTURE, f"{table}: TCP payload changed"


def advertised_window(server, family):
    with socket.socket(family, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(server.getsockname())
        with server.accept()[0] as peer:
            peer.settimeout(3)
            # Linux tcp_info.tcpi_snd_wnd reports the peer's window from
            # the SYN-ACK before any application data is sent.
            info = client.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
            assert len(info) == 232, "kernel lacks the TCP_INFO send window"
            window = struct.unpack_from("=I", info, 228)[0]
            client.sendall(FIXTURE)
            client.shutdown(socket.SHUT_WR)
            with peer.makefile("rb") as stream:
                assert stream.read() == FIXTURE, "window test broke the byte stream"
            return window


def exchange_window(family, address, table):
    with socket.socket(family, socket.SOCK_STREAM) as server:
        server.settimeout(3)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 128 * 1024)
        server.bind((address, 443))
        server.listen(1)
        original = advertised_window(server, family)
        assert original > 4096, f"{table}: invalid baseline window {original}"
        selector = [
            "INPUT", "-i", "lo", "-p", "tcp", "-s", address, "--sport", "443",
            "--tcp-flags", "SYN,ACK,FIN,RST", "SYN,ACK",
            "-m", "conntrack", "--ctstate", "ESTABLISHED", "--ctdir", "REPLY",
            "--ctproto", "tcp", "--ctorigdstport", "443",
        ]
        with queue_rule(table, selector, WINDOW_QUEUE):
            changed = advertised_window(server, family)
            assert changed == 4096, f"{table}: expected 4096 from SYN-ACK, got {changed}"
        with queue_rule(table, ["OUTPUT", "-o", *selector[2:]], WINDOW_QUEUE):
            assert advertised_window(server, family) > 4096, f"{table}: OUTPUT must pass unchanged"
        assert advertised_window(server, family) > 4096, f"{table}: window rule was not removed"


def main(binary):
    if os.geteuid() != 0 or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("test requires a fresh loopback-only network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], timeout=5, check=True)
    with helper(binary):
        other = subprocess.run([binary, "serve", QUEUE], capture_output=True, timeout=5, check=False)
        assert other.returncode != 0 and not other.stdout, "a second owner claimed the bound queue"
        exchange_udp(socket.AF_INET, "127.0.0.1", "iptables-nft")
        exchange_udp(socket.AF_INET6, "::1", "ip6tables-nft")
        exchange_tcp(socket.AF_INET, "127.0.0.1", "iptables-nft")
        exchange_tcp(socket.AF_INET6, "::1", "ip6tables-nft")
    # The old binding is gone, so a new rule expressly allowing bypass
    # forwards without a helper. A subsequent owner can bind the same queue.
    exchange_udp(socket.AF_INET, "127.0.0.1", "iptables-nft", bypass=True)
    with helper(binary):
        exchange_udp(socket.AF_INET, "127.0.0.1", "iptables-nft")
        with helper(binary, "serve-wsize", WINDOW_QUEUE, "4096", "-", receipt=WINDOW_RECEIPT):
            exchange_window(socket.AF_INET, "127.0.0.1", "iptables-nft")
            exchange_window(socket.AF_INET6, "::1", "ip6tables-nft")
            exchange_udp(socket.AF_INET, "127.0.0.1", "iptables-nft")
    print("NFQUEUE preserved IPv4/IPv6 TCP and UDP, exclusive ownership, shutdown and rebind")
    print("NFQUEUE rewrote inbound IPv4/IPv6 SYN-ACK windows and preserved the TCP byte stream")


if __name__ == "__main__":
    main(sys.argv[1])
