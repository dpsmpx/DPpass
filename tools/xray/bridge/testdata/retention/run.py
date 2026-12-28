"""Measure Xray client retention in isolated Linux test processes only.

Run from the repository root with Python 3 and the Go version in tools/xray.
See docs/research/TRANSPORT_RETENTION.md and UDP_DISPATCHER_RACE.md.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MODULE = HERE.parents[2]
XRAY = "github.com/xtls/xray-core"
PIN = "v1.260327.1-0.20261109052709-676eaf66f8f0"
UDP_SOURCE = "76bdf02b75c5c71c424bc177c4f6284d15b4b23c271b2b5653de0ced61b86dfe"
UDP_PATCHED = "1c422d1454f4c287796aba050326dc40e8dc99fdddc5291e4f1464df917ece94"
XHTTP_SOURCE = "ed4ec0d02b7f4bed517f1326c534186e7648af81fe0c974f601a1e933666d0cd"
XHTTP_PATCHED = "4adb5ab525a5e25371abf11627e5a6fee172bf0762832055665686ce34a10299"


def packet_probe(core, env):
    """Задержать ротацию клиента только в проверенной временной копии Xray."""
    transport = core / "transport/internet/splithttp"
    source = transport / "dialer.go"
    if hashlib.sha256(source.read_bytes()).hexdigest() != XHTTP_SOURCE:
        sys.exit("Неожиданный исходник клиента XHTTP")
    transport.chmod(0o700)
    source.chmod(0o600)
    subprocess.run(["git", "apply", "--unidiff-zero", HERE / "xhttp-rotation.patch"], cwd=core, check=True)
    if hashlib.sha256(source.read_bytes()).hexdigest() != XHTTP_PATCHED:
        sys.exit("Неожиданный результат эксперимента XHTTP")
    files = {
        str(transport / "dppass_lab.go"): str(HERE / "splithttp.go.in"),
        str(transport / "dppass_rotation.go"): str(HERE / "rotation.go.in"),
        str(MODULE / "bridge/rotation_lab_test.go"): str(HERE / "rotation_test.go.in"),
    }
    overlay = core.parent / "rotation.json"
    overlay.write_text(json.dumps({"Replace": files}), encoding="utf-8")
    subprocess.run(["go", "test", "-race", "-overlay", str(overlay), "-count=10", "-timeout=120s",
                    "-run", "^TestPacketRotationLab$", "-v", "./bridge"], cwd=MODULE, env=env, check=True)


def udp_experiment(core, patch, probe, env):
    """Run only against the pinned source copied to the private workspace."""
    udp = core / "transport/internet/udp"
    source = udp / "dispatcher.go"
    if hashlib.sha256(source.read_bytes()).hexdigest() != UDP_SOURCE:
        sys.exit("Unexpected UDP dispatcher source")
    if patch:
        print("EXPERIMENTAL atomic UDP close patch in temporary copy", flush=True)
        udp.chmod(0o700)
        source.chmod(0o600)
        subprocess.run(
            ["git", "apply", "--unidiff-zero", HERE / "udp-close.patch"],
            cwd=core, check=True)
        if hashlib.sha256(source.read_bytes()).hexdigest() != UDP_PATCHED:
            sys.exit("Unexpected patched UDP dispatcher")
    if probe:
        directory = core.parent
        shutil.copyfile(source, directory / "dispatcher.go")
        shutil.copyfile(HERE / "udp_close_test.go.in", directory / "udp_close_test.go")
        subprocess.run(
            ["go", "test", "-race", "-count=100", directory / "dispatcher.go", directory / "udp_close_test.go"],
            cwd=MODULE, env=env, check=True)


def race_matrix(tmp, server_env):
    """Instrument both programs. Only the server uses the laboratory workspace."""
    overlay = Path(tmp) / "peer.json"
    peer = Path(tmp) / "peer.test"
    files = {str(MODULE / "bridge/isolated_peer_test.go"): str(HERE / "peer_test.go.in")}
    overlay.write_text(json.dumps({"Replace": files}), encoding="utf-8")
    subprocess.run(["go", "test", "-race", "-c", "-overlay", str(overlay), "-o", peer, "./bridge"],
                   cwd=MODULE, env=server_env, check=True)
    client_env = dict(os.environ, GOWORK="off", DPPASS_TLS_TEST_PEER=str(peer))
    print("Race matrix with pinned DPpass client and separate race-instrumented server", flush=True)
    tests = "^(TestTransportSession|TestGRPCStreamShutdown|TestTLSTransportPayload|TestXHTTPPayload)"
    subprocess.run(["go", "test", "-race", "-count=1", "-timeout=240s", "-run", tests, "-v", "./bridge"],
                   cwd=MODULE, env=client_env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--race", action="store_true")
    parser.add_argument("--race-matrix", action="store_true", help="Run the stock client against a separate server")
    parser.add_argument("--session-probe", action="store_true", help="Race-check cache isolation across sessions")
    parser.add_argument("--packet-probe", action="store_true", help="Проверить ротацию XHTTP packet-up с детектором гонок")
    parser.add_argument("--udp-probe", action="store_true", help="Only test concurrent UDP termination and lookup")
    parser.add_argument("--udp-close-patch", action="store_true", help="Try atomic UDP close in the temporary copy")
    parser.add_argument("--mode", choices=("raw", "grpc", "xhttp", "xhttp3"))
    args = parser.parse_args()
    if args.packet_probe and any(value for key, value in vars(args).items() if key != "packet_probe"):
        parser.error("--packet-probe запускается отдельно")
    if args.session_probe and (args.race or args.mode or args.udp_probe or args.race_matrix or args.udp_close_patch):
        parser.error("--session-probe runs independently with -race")
    if args.udp_probe and args.mode:
        parser.error("--udp-probe runs without a transport")
    if args.race_matrix and (args.race or args.mode or args.udp_probe):
        parser.error("--race-matrix runs the full transport suite independently of the retention test")
    if args.udp_close_patch and not (args.race or args.udp_probe or args.race_matrix):
        parser.error("Select a race test with the UDP experiment")
    if sys.platform != "linux":
        parser.error("Linux with /proc is required")
    env = dict(os.environ, GOWORK="off")
    subprocess.run(["go", "mod", "verify"], cwd=MODULE, env=env, check=True)
    info = json.loads(subprocess.check_output(
        ["go", "list", "-mod=readonly", "-m", "-json", XRAY], cwd=MODULE, env=env))
    if info.get("Version") != PIN or info.get("Replace"):
        parser.error("Review the laboratory overlay for this version of Xray")
    with tempfile.TemporaryDirectory() as tmp:
        # Never overlay or modify files in the Go module cache.
        core = Path(tmp) / "core"
        shutil.copytree(info["Dir"], core)
        if args.udp_probe or args.udp_close_patch:
            udp_experiment(core, args.udp_close_patch, args.udp_probe, env)
            if args.udp_probe:
                return
        transport = core / "transport/internet"
        subprocess.run(["go", "work", "init", MODULE, core], cwd=tmp, env=env, check=True)
        env["GOWORK"] = str(Path(tmp) / "go.work")
        selected = subprocess.check_output(
            ["go", "list", "-m", "-f", "{{.Dir}}", XRAY], cwd=MODULE, env=env, text=True)
        if Path(selected.strip()).resolve() != core.resolve():
            sys.exit("The laboratory workspace did not select its private copy of Xray")
        if args.packet_probe:
            packet_probe(core, env)
            return
        if args.race_matrix:
            race_matrix(tmp, env)
            return
        overlay = Path(tmp) / "lab.json"
        binary = Path(tmp) / "transport.test"
        files = {
            str(transport / name / "dppass_lab.go"): str(HERE / (name + ".go.in"))
            for name in ("grpc", "splithttp")
        }
        probe = "session_test.go.in" if args.session_probe else "retention_test.go.in"
        files[str(MODULE / "bridge/retention_lab_test.go")] = str(HERE / probe)
        overlay.write_text(json.dumps({"Replace": files}), encoding="utf-8")
        if args.session_probe:
            subprocess.run(["go", "test", "-race", "-overlay", str(overlay), "-count=10", "-timeout=120s",
                            "-run", "^TestTransportSessionLab$", "./bridge"], cwd=MODULE, env=env, check=True)
            return
        command = ["go", "test", "-c", "-overlay", str(overlay), "-o", str(binary)]
        if args.race:
            command.append("-race")
        subprocess.run([*command, "./bridge"], cwd=MODULE, env=env, check=True)
        for mode in ([args.mode] if args.mode else ["raw", "grpc", "xhttp", "xhttp3"]):
            for evict in (["0"] if mode == "raw" else ["0", "1"]):
                result = subprocess.run(
                    [binary, "-test.v", "-test.timeout=6m", "-test.run=^TestTransportRetentionLab$"],
                    cwd=MODULE / "bridge", capture_output=True, text=True,
                    env=dict(os.environ, DPPASS_LAB_MODE=mode, DPPASS_LAB_EVICT=evict))
                if result.returncode:
                    sys.stderr.write(result.stdout + result.stderr)
                    result.check_returncode()
                samples = [line.split("LAB ", 1)[1] for line in result.stdout.splitlines() if ": LAB " in line]
                if len(samples) != 5:
                    sys.exit("Incomplete retention measurements")
                print(*samples, sep="\n", flush=True)


if __name__ == "__main__":
    main()
