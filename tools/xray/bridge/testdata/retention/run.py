"""Measure Xray client retention in isolated Linux test processes only.

Run from the repository root with Python 3 and the Go version in tools/xray.
See docs/research/TRANSPORT_RETENTION.md for controls and interpretation.
"""
import argparse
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--race", action="store_true")
    parser.add_argument("--mode", choices=("raw", "grpc", "xhttp", "xhttp3"))
    args = parser.parse_args()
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
        transport = core / "transport/internet"
        subprocess.run(["go", "work", "init", MODULE, core], cwd=tmp, env=env, check=True)
        env["GOWORK"] = str(Path(tmp) / "go.work")
        selected = subprocess.check_output(
            ["go", "list", "-m", "-f", "{{.Dir}}", XRAY], cwd=MODULE, env=env, text=True)
        if Path(selected.strip()).resolve() != core.resolve():
            sys.exit("The laboratory workspace did not select its private copy of Xray")
        overlay = Path(tmp) / "lab.json"
        binary = Path(tmp) / "transport.test"
        files = {
            str(transport / name / "dppass_lab.go"): str(HERE / (name + ".go.in"))
            for name in ("grpc", "splithttp")
        }
        files[str(MODULE / "bridge/retention_lab_test.go")] = str(HERE / "retention_test.go.in")
        overlay.write_text(json.dumps({"Replace": files}), encoding="utf-8")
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
