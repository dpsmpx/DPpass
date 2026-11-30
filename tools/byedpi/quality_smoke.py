"""Real ciadpi data path in an isolated Linux namespace; no external network."""
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from smoke import read_exact

TOKEN = "a" * 48
SAMPLE = re.compile(rb"DPPASS_TCP_INFO_V2 ([0-9]+) ([0-9]+) ([0-9]+)\n")


def read_samples(proc, duration):
    deadline = time.monotonic() + duration
    data = bytearray()
    while time.monotonic() < deadline:
        ready, _, _ = select.select([proc.stdout], [], [], max(0, deadline - time.monotonic()))
        if not ready:
            break
        chunk = os.read(proc.stdout.fileno(), 4096)
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > 16384:
            raise AssertionError("unexpected native output size")
    return [tuple(map(int, m.groups())) for m in SAMPLE.finditer(data)]


def exchange(client, upstream):
    request = b"GET /fixture HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n"
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    client.sendall(request)
    assert read_exact(upstream, len(request)) == request
    upstream.sendall(reply)
    assert read_exact(client, len(reply)) == reply


def scenario(binary, address, enabled, expected):
    with socket.socket() as target, socket.socket() as reservation:
        target.bind((address, 0))
        target.listen()
        target.settimeout(3)
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        reservation.close()
        env = {**os.environ, "DPPASS_SOCKS_TOKEN": TOKEN}
        env["DPPASS_TCP_QUALITY"] = enabled
        proc = subprocess.Popen([str(binary), "--ip", "127.0.0.1", "--port", str(port), "--no-domain"],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 5
            while True:
                if proc.poll() is not None:
                    raise AssertionError("ciadpi exited before readiness")
                try:
                    client = socket.create_connection(("127.0.0.1", port), timeout=0.5)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.05)
            with client:
                client.settimeout(3)
                client.sendall(b"\x05\x01\x02")
                assert read_exact(client, 2) == b"\x05\x02"
                client.sendall(b"\x01\x06dppass\x30" + TOKEN.encode())
                assert read_exact(client, 2) == b"\x01\x00"
                client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(address)
                               + struct.pack("!H", target.getsockname()[1]))
                assert read_exact(client, 4) == b"\x05\x00\x00\x01"
                read_exact(client, 6)
                upstream, _ = target.accept()
                with upstream:
                    upstream.settimeout(3)
                    before = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
                    exchange(client, upstream)
                    first = read_samples(proc, 0.35)
                    exchange(client, upstream)
                    rapid = read_samples(proc, 0.35)
                    assert not rapid, "second sample inside rate limit"
                    if expected:
                        assert len(first) == 1, "expected one external TCP_INFO sample"
                        ts, rtt, var = first[0]
                        assert before <= ts <= time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
                        assert 0 < rtt <= 60_000_000 and 0 <= var <= 60_000_000
                        time.sleep(2.05)
                        exchange(client, upstream)
                        second = read_samples(proc, 0.35)
                        assert len(second) == 1 and second[0][0] - ts >= 2000
                    else:
                        assert not first, "disabled or loopback emitted TCP_INFO"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdout.close()


def main():
    # The caller must create a fresh network namespace. Refuse a host namespace.
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("quality smoke requires isolated network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", "192.0.2.1/32", "dev", "lo"], check=True)
    binary = Path(sys.argv[1]).resolve()
    scenario(binary, "192.0.2.1", "1", True)
    scenario(binary, "127.0.0.1", "1", False)
    scenario(binary, "192.0.2.1", "0", False)
    print("ByeDPI isolated external TCP_INFO smoke passed")


if __name__ == "__main__":
    main()
