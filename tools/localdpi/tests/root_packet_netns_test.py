#!/usr/bin/env python3
"""Exercise the metadata-only queue helper with real packets in a fresh netns."""

import os
import select
import socket
import subprocess
import sys
from contextlib import contextmanager

QUEUE = "46192"
RECEIPT = b"ready 3 1=pass 2=pass 3=pass\n"
FIXTURE = b"dppass isolated packet fixture\0" * 33


@contextmanager
def helper(binary):
    proc = subprocess.Popen([binary, "serve", QUEUE], stdout=subprocess.PIPE)
    try:
        readers, _, _ = select.select([proc.stdout], [], [], 5)
        assert readers and proc.stdout.readline() == RECEIPT, "NFQUEUE readiness missing"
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
def output_rule(table, protocol, address, port, bypass=False):
    rule = [
        "OUTPUT", "-o", "lo", "-p", protocol, "-d", address, "--dport", str(port),
        "-j", "NFQUEUE", "--queue-num", QUEUE,
    ]
    if bypass:
        rule.append("--queue-bypass")
    subprocess.run([table, "-t", "mangle", "-A", *rule], timeout=5, check=True)
    try:
        yield
    finally:
        subprocess.run([table, "-t", "mangle", "-D", *rule], timeout=5, check=True)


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
    print("NFQUEUE preserved IPv4/IPv6 TCP and UDP, exclusive ownership, shutdown and rebind")


if __name__ == "__main__":
    main(sys.argv[1])
