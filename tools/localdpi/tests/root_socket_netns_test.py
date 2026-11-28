#!/usr/bin/env python3
"""Verify original destinations inside a fresh, loopback-only network namespace."""

import os
import pathlib
import select
import socket
import subprocess
import sys
import tempfile


def command(*args, env):
    subprocess.run(args, env=env, check=True, timeout=5)


def read_to_eof(conn):
    data = bytearray()
    while chunk := conn.recv(4096):
        data.extend(chunk)
    return data


def verify(binary, family, local, destination, table, env):
    with socket.socket(family, socket.SOCK_STREAM) as server, socket.socket(family, socket.SOCK_STREAM) as client:
        server.settimeout(4)
        client.settimeout(4)
        server.bind((destination, 443))
        server.listen(1)
        client.bind((local, 0))
        source_port = str(client.getsockname()[1])
        relay_port = "40529"
        if source_port == relay_port:
            relay_port = "40530"
        listen = f"[{local}]:{relay_port}" if family == socket.AF_INET6 else f"{local}:{relay_port}"
        proc = subprocess.Popen([binary, "serve", listen], stdout=subprocess.PIPE)
        try:
            ready, _, _ = select.select([proc.stdout], [], [], 4)
            assert ready and os.read(proc.stdout.fileno(), 64) == b"ready\n", f"{table}: no readiness"
            # Only this fixture's bound client port is redirected. The
            # helper's separate outbound connection reaches the real server.
            command(
                table, "-t", "nat", "-A", "OUTPUT", "-p", "tcp",
                "-s", local, "--sport", source_port, "-d", destination, "--dport", "443",
                "-j", "REDIRECT", "--to-ports", relay_port, env=env,
            )
            client.connect((destination, 443))
            upstream, _ = server.accept()
            with upstream:
                upstream.settimeout(4)
                request = b"original destination fixture\0" * 128
                client.sendall(request)
                client.shutdown(socket.SHUT_WR)
                assert read_to_eof(upstream) == request, f"{table}: request changed"
                response = b"half-close preserved\0"
                upstream.sendall(response)
                upstream.shutdown(socket.SHUT_WR)
                assert read_to_eof(client) == response, f"{table}: response changed"
        finally:
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
        assert proc.returncode == 0, f"{table}: helper exit {proc.returncode}"


def main():
    if os.geteuid() != 0 or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("test requires a fresh loopback-only network namespace")
    binary = str(pathlib.Path(sys.argv[1]).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="dppass-xtables-") as directory:
        env = dict(os.environ, XTABLES_LOCKFILE=str(pathlib.Path(directory) / "lock"))
        command("ip", "link", "set", "lo", "up", env=env)
        command("ip", "addr", "add", "192.0.2.20/32", "dev", "lo", env=env)
        command("ip", "-6", "addr", "add", "2001:db8::20/128", "dev", "lo", "nodad", env=env)
        verify(binary, socket.AF_INET, "127.0.0.1", "192.0.2.20", "iptables-nft", env)
        verify(binary, socket.AF_INET6, "::1", "2001:db8::20", "ip6tables-nft", env)
    print("ROOT socket relay verified on IPv4 and IPv6 in a private network namespace")


if __name__ == "__main__":
    main()
