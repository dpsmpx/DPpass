#!/usr/bin/env python3
"""Evidence for a separate V2Fly license review; never grants release approval."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

NOTICE = re.compile(r"^(LICENSE|LICENCE|COPYING|NOTICE|PATENTS|COPYRIGHT)(?:[._-].*)?$", re.I)
MAX_NOTICE = 4 << 20


def parse_buildinfo(raw):
    modules = {}
    main = None
    toolchain = None
    for line in raw.splitlines():
        # First line is the executable's path and Go version.
        if not line.startswith("\t"):
            if toolchain is None:
                toolchain = line.rsplit(": ", 1)[-1]
            continue
        fields = line.strip().split("\t")
        kind = fields[0]
        if kind == "=>":
            raise ValueError("unexpected Go module replacement")
        if kind in ("mod", "dep"):
            if len(fields) not in (3, 4):
                raise ValueError("invalid Go build metadata")
            name, version = fields[1:3]
            if kind == "mod":
                if main is not None:
                    raise ValueError("duplicate main module")
                main = name
            else:
                if name in modules or len(fields) != 4 or not fields[3].startswith("h1:"):
                    raise ValueError("unverified or duplicate dependency")
                modules[name] = {"version": version, "sum": fields[3]}
    if main != "github.com/v2fly/v2ray-core/v5" or not toolchain or not modules:
        raise ValueError("missing V2Fly build identity")
    if any(name.startswith("github.com/xtls/xray-core") for name in modules):
        raise ValueError("Xray in V2Fly worker")
    return toolchain, modules


def notice_files(directory):
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if NOTICE.fullmatch(p.name) and p.is_file() and not p.is_symlink())


def store_notices(directory, out):
    files = []
    for path in notice_files(directory):
        if not 0 < path.stat().st_size <= MAX_NOTICE:
            raise ValueError("empty or oversized notice")
        raw = path.read_bytes()
        if not 0 < len(raw) <= MAX_NOTICE:
            raise ValueError("invalid notice size")
        digest = hashlib.sha256(raw).hexdigest()
        target = out / "texts" / (digest + ".txt")
        if not target.exists():
            target.write_bytes(raw)
        files.append({"name": path.name, "sha256": digest})
    return files


def collect(binary, abi, source, env, out, revision):
    def go(*args):
        return subprocess.check_output(["go", *args], cwd=source, env=env, text=True)
    toolchain, deps = parse_buildinfo(go("version", "-m", str(binary)))
    modules = {}
    for line in go("list", "-deps", "-f", "{{with .Module}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}", "./dppass-worker").splitlines():
        if not line.strip():
            continue
        name, version, directory = line.split("\t")
        modules[name] = (version, Path(directory))
    out.mkdir(parents=True, exist_ok=True)
    (out / "texts").mkdir(exist_ok=True)
    entries = []
    for name, metadata in sorted(deps.items()):
        version, directory = modules[name]
        if version != metadata["version"]:
            raise ValueError("linked dependency differs from go list")
        files = store_notices(directory, out)
        entries.append({"module": name, **metadata, "notices": files,
                        "review": "pending" if files else "missing-root-notice"})
    for name, version, directory in (
        ("github.com/v2fly/v2ray-core/v5", revision, source),
        ("Go runtime", toolchain, Path(go("env", "GOROOT").strip())),
    ):
        files = store_notices(directory, out)
        entries.append({"module": name, "version": version, "notices": files,
                        "review": "pending" if files else "missing-root-notice"})
    report = {
        "schema": 1, "abi": abi, "worker_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "review_status": "not-approved", "toolchain": toolchain,
        "modules": entries,
    }
    (out / (abi + ".json")).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def verify_audit(out, manifest):
    expected = {"texts"}
    digests = set()
    for abi, artifact in manifest["artifacts"].items():
        name = abi + ".json"
        expected.add(name)
        report = json.loads((out / name).read_text(encoding="utf-8"))
        if (report.get("schema") != 1 or report.get("abi") != abi
                or report.get("worker_sha256") != artifact["sha256"]
                or report.get("review_status") != "not-approved"):
            raise ValueError("license inventory identity mismatch")
        modules = report["modules"]
        names = [entry["module"] for entry in modules]
        if len(set(names)) != len(names) or not {"github.com/v2fly/v2ray-core/v5", "Go runtime"} <= set(names):
            raise ValueError("incomplete or duplicate module inventory")
        for entry in modules:
            files = entry["notices"]
            if entry["review"] != ("pending" if files else "missing-root-notice"):
                raise ValueError("unexpected review status")
            for file in files:
                digest = file["sha256"]
                if not re.fullmatch(r"[a-f0-9]{64}", digest) or not NOTICE.fullmatch(file["name"]):
                    raise ValueError("invalid notice reference")
                digests.add(digest)
    if {p.name for p in out.iterdir()} != expected:
        raise ValueError("unexpected audit entries")
    if {p.name for p in (out / "texts").iterdir()} != {h + ".txt" for h in digests}:
        raise ValueError("notice set mismatch")
    for h in digests:
        path = out / "texts" / (h + ".txt")
        if path.is_symlink() or not 0 < path.stat().st_size <= MAX_NOTICE or hashlib.sha256(path.read_bytes()).hexdigest() != h:
            raise ValueError("notice integrity mismatch")
