#!/usr/bin/env python3
"""Verify original destinations and scoped REDIRECT inside private network namespaces."""

import json
import os
import pathlib
import select
import socket
import subprocess
import sys
import tempfile
import time


def command(*args, env):
    subprocess.run(args, env=env, check=True, timeout=5)


def read_to_eof(conn):
    data = bytearray()
    while chunk := conn.recv(4096):
        data.extend(chunk)
    return data


def expect_line(proc, line):
    ready, _, _ = select.select([proc.stdout], [], [], 5)
    assert ready and proc.stdout.readline() == line, f"missing fixture handoff: {line!r}"


def verify(binary, family, local, destination, table, env, relay_base, pass_mask=None):
    tcp_plan = pass_mask is not None
    with socket.socket(family, socket.SOCK_STREAM) as server, socket.socket(family, socket.SOCK_STREAM) as client:
        server.settimeout(4)
        client.settimeout(4)
        server.bind((destination, 443))
        server.listen(1)
        client.bind((local, 0))
        source_port = str(client.getsockname()[1])
        # Each case owns a distinct port pair; earlier connections may
        # still be in TIME_WAIT even after the helper has exited.
        relay_port = str(relay_base)
        if source_port == relay_port:
            relay_port = str(relay_base + 1)
        listen = f"[{local}]:{relay_port}" if family == socket.AF_INET6 else f"{local}:{relay_port}"
        args = [binary, "serve", listen]
        if tcp_plan:
            state = pathlib.Path(env["XTABLES_LOCKFILE"]).parent
            epoch = state / "epoch"
            snapshot = state / f"{table}-evidence.json"
            session = "456789abcdef0123456789abcdef0123"
            epoch.write_text(f"v2 {session} 7 WIFI {pass_mask}\n", encoding="ascii")
            args += ["tcp-plan", str(epoch), session, str(snapshot)]
        proc = subprocess.Popen(args, stdout=subprocess.PIPE)
        try:
            expect_line(proc, b"ready\n")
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
                request = (b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n" if tcp_plan
                           else b"original destination fixture\0" * 128)
                client.sendall(request)
                client.shutdown(socket.SHUT_WR)
                assert read_to_eof(upstream) == request, f"{table}: request changed"
                response = b"half-close preserved\0"
                upstream.sendall(response)
                upstream.shutdown(socket.SHUT_WR)
                assert read_to_eof(client) == response, f"{table}: response changed"
                if tcp_plan:
                    deadline = time.monotonic() + 4
                    while not snapshot.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert json.loads(snapshot.read_text()) == {
                        "version": 2, "executor": 2, "session": session,
                        "generation": 7, "network": "WIFI", "observations": [
                            {"sequence": 1, "transport": 2, "method": "pass" if pass_mask & 2 else "split",
                             "downstream_bytes": len(response), "first_reply_timeout": False},
                        ],
                    }
        finally:
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
        assert proc.returncode == 0, f"{table}: helper exit {proc.returncode}"


def android_peer():
    print("namespace", flush=True)
    assert sys.stdin.buffer.readline() == b"configure\n"
    command("ip", "link", "set", "dppass-peer", "up", env=os.environ)
    command("ip", "addr", "add", "192.0.2.2/24", "dev", "dppass-peer", env=os.environ)
    with socket.socket() as server:
        server.bind(("192.0.2.2", 443))
        server.listen(2)
        server.settimeout(8)
        print("listening", flush=True)
        for payload in (b"root direct", b"application relayed"):
            conn, _ = server.accept()
            with conn:
                conn.settimeout(4)
                assert read_to_eof(conn) == payload
                conn.sendall(b"reply:" + payload)


def verify_android_ipv4_rule(binary, env):
    # The endpoint is off-host so addrtype selects UNICAST. A second
    # namespace contains the server and has no route to any external network.
    peer = subprocess.Popen(
        ["unshare", "--net", "--", sys.executable, str(pathlib.Path(__file__).resolve()), "--android-peer"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env,
    )
    relay = None
    try:
        expect_line(peer, b"namespace\n")
        command("ip", "link", "add", "dppass-client", "type", "veth", "peer", "name",
                "dppass-peer", "netns", str(peer.pid), env=env)
        command("ip", "link", "set", "dppass-client", "up", env=env)
        command("ip", "addr", "add", "192.0.2.1/24", "dev", "dppass-client", env=env)
        peer.stdin.write(b"configure\n")
        peer.stdin.flush()
        expect_line(peer, b"listening\n")
        relay = subprocess.Popen([binary, "serve", "127.0.0.1:40539"], stdout=subprocess.PIPE)
        expect_line(relay, b"ready\n")
        # Same predicates as RootSocketRedirect. Verify UID exclusion and
        # the helper's outgoing dial both reach the intended server.
        command(
            "iptables-nft", "-t", "nat", "-I", "OUTPUT", "-p", "tcp",
            "-m", "owner", "!", "--uid-owner", "0", "-m", "addrtype", "--dst-type", "UNICAST",
            "!", "-d", "169.254.0.0/16", "-m", "multiport", "--dports", "80,443",
            "-m", "comment", "--comment", "dppass-root-socket", "-j", "REDIRECT", "--to-ports", "40539",
            env=env,
        )

        def packet_count():
            result = subprocess.check_output(
                ["iptables-nft", "-t", "nat", "-vnx", "-L", "OUTPUT"], text=True, env=env, timeout=5,
            )
            counters = [int(line.split()[0]) for line in result.splitlines() if "dppass-root-socket" in line]
            assert len(counters) == 1, result
            return counters[0]

        client = """import socket, sys
with socket.create_connection(('192.0.2.2', 443), timeout=4) as stream:
    payload = sys.argv[1].encode()
    stream.sendall(payload)
    stream.shutdown(socket.SHUT_WR)
    with stream.makefile('rb') as reply:
        assert reply.read() == b'reply:' + payload
"""
        command(sys.executable, "-c", client, "root direct", env=env)
        assert packet_count() == 0, "ROOT traffic was redirected"
        command("setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                sys.executable, "-c", client, "application relayed", env=env)
        assert packet_count() > 0, "application traffic bypassed the listener"
        assert peer.wait(timeout=5) == 0
    finally:
        for process in (relay, peer):
            if process is not None:
                process.terminate()
                try:
                    process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()


def main():
    if sys.argv[1:] == ["--android-peer"]:
        android_peer()
        return
    if os.geteuid() != 0 or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("test requires a fresh loopback-only network namespace")
    binary = str(pathlib.Path(sys.argv[1]).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="dppass-xtables-") as directory:
        env = dict(os.environ, XTABLES_LOCKFILE=str(pathlib.Path(directory) / "lock"))
        command("ip", "link", "set", "lo", "up", env=env)
        command("ip", "addr", "add", "192.0.2.20/32", "dev", "lo", env=env)
        command("ip", "-6", "addr", "add", "2001:db8::20/128", "dev", "lo", "nodad", env=env)
        verify(binary, socket.AF_INET, "127.0.0.1", "192.0.2.20", "iptables-nft", env, 40529)
        verify(binary, socket.AF_INET6, "::1", "2001:db8::20", "ip6tables-nft", env, 40531)
        verify(binary, socket.AF_INET, "127.0.0.1", "192.0.2.20", "iptables-nft", env, 40533, pass_mask=0)
        verify(binary, socket.AF_INET6, "::1", "2001:db8::20", "ip6tables-nft", env, 40535, pass_mask=2)
        verify_android_ipv4_rule(binary, env)
    print("ROOT socket baseline and TCP planning verified on IPv4 and IPv6 in a private network namespace")


if __name__ == "__main__":
    main()
