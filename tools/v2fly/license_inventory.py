#!/usr/bin/env python3
"""Evidence for a separate V2Fly license review; never grants release approval."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

NOTICE = re.compile(r"^(LICENSE|LICENCE|COPYING|NOTICE|PATENTS|COPYRIGHT)(?:[._-].*)?$", re.I)
MAX_NOTICE = 4 << 20
CORE = "github.com/v2fly/v2ray-core/v5"
BASELINE = Path(__file__).with_name("observed_modules.json")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest key")
        result[key] = value
    return result


def parse_buildinfo(raw):
    modules = {}
    main = None
    worker = None
    toolchain = None
    for line in raw.splitlines():
        # First line is the executable's path and Go version.
        if not line.startswith("\t"):
            if toolchain is None:
                toolchain = line.rsplit(": ", 1)[-1]
            continue
        fields = line.strip().split("\t")
        kind = fields[0]
        if kind == "path":
            if worker or len(fields) != 2:
                raise ValueError("invalid main package")
            worker = fields[1]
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
    if main != CORE or worker != CORE + "/dppass-worker" or not toolchain or not modules:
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


def review_bytes(manifest, modules):
    lines = ["# V2Fly Android — D-18", "", "Status: **not-approved**", "",
             "Check license terms, source provenance and nested notices before distribution.",
             "Only root notices are indexed here.", "",
             "| ABI | Worker bytes | SHA-256 |", "|---|---:|---|"]
    for abi, item in sorted(manifest["artifacts"].items()):
        lines.append(f"| {abi} | {item['size']} | `{item['sha256']}` |")
    lines.extend(["", "| Module | Version | Root notices | Review |", "|---|---|---|---|"])
    for entry in modules:
        links = " ".join(f"[{f['name']}](texts/{f['sha256']}.txt)" for f in entry["notices"])
        lines.append(f"| `{entry['module']}` | `{entry['version']}` | {links} | {entry['review']} |")
    return ("\n".join(lines) + "\n").encode("utf-8")


def write_review(out, manifest):
    modules = json.loads(BASELINE.read_bytes(), object_pairs_hook=unique_keys)
    (out / "REVIEW.md").write_bytes(review_bytes(manifest, modules))


def verify_audit(out, manifest, directory):
    # The caller already verified the binary hashes and paths against the manifest.
    baseline = json.loads(BASELINE.read_bytes(), object_pairs_hook=unique_keys)
    expected = {"texts", "REVIEW.md"}
    if out.is_symlink() or any(p.is_symlink() for p in out.iterdir()):
        raise ValueError("symlink in license inventory")
    if (out / "REVIEW.md").read_bytes() != review_bytes(manifest, baseline):
        raise ValueError("license review summary mismatch")
    digests = set()
    for abi, artifact in manifest["artifacts"].items():
        name = abi + ".json"
        expected.add(name)
        report = json.loads((out / name).read_bytes(), object_pairs_hook=unique_keys)
        if (report.get("schema") != 1 or report.get("abi") != abi
                or report.get("worker_sha256") != artifact["sha256"]
                or report.get("review_status") != "not-approved"):
            raise ValueError("license inventory identity mismatch")
        modules = report["modules"]
        raw = subprocess.check_output(["go", "version", "-m", str(directory / artifact["path"])], text=True)
        toolchain, deps = parse_buildinfo(raw)
        linked = {name: (meta["version"], meta["sum"]) for name, meta in deps.items()}
        linked[CORE] = (manifest["revision"], None)
        linked["Go runtime"] = (toolchain, None)
        recorded = {m["module"]: (m["version"], m.get("sum")) for m in modules}
        if report.get("toolchain") != toolchain or len(recorded) != len(modules) or recorded != linked:
            raise ValueError(f"{abi}: inventory differs from linked Go modules")
        if modules != baseline:
            raise ValueError(f"{abi}: compare inventory with observed_modules.json and repeat D-18 review")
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
