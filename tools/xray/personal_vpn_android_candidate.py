#!/usr/bin/env python3
"""Build standalone Android personal VPN worker candidates (not APK inputs)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

import native

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/v2fly"))
from android_candidate import check_elf, unique_keys

BINARY = "libdppasspersonalvpn.so"
MAX_BYTES = 64 << 20
BACKEND = "personal-vpn"
REVISION = "676eaf66f8f0"


def manifest(directory, abis):
    versions = native.catalog_versions()
    entries = {}
    for abi in sorted(abis):
        relative = f"lib/{abi}/{BINARY}"
        file = directory / relative
        if file.is_symlink() or not file.is_file() or not 0 < file.stat().st_size <= MAX_BYTES:
            raise ValueError(f"{abi}: missing or oversized worker")
        data = file.read_bytes()
        check_elf(data, abi)
        entries[abi] = {"path": relative, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return {"schema": 1, "backend": BACKEND, "revision": REVISION,
            "minSdk": int(versions["android-minSdk"]), "ndk": versions["android-ndk"], "artifacts": entries}


def verify(directory, abis):
    if not abis or len(abis) != len(set(abis)) or not set(abis) <= set(native.ABIS):
        raise ValueError("invalid ABI set")
    file = directory / "manifest.json"
    if file.is_symlink() or not file.is_file() or file.stat().st_size > 8192:
        raise ValueError("invalid manifest")
    actual = json.loads(file.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    expected = manifest(directory, abis)
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("worker manifest mismatch")
    found = set()
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError("unexpected symlink")
        if path.is_file():
            found.add(path.relative_to(directory).as_posix())
        elif not path.is_dir():
            raise ValueError("unexpected entry")
    if found != {"manifest.json"} | {entry["path"] for entry in expected["artifacts"].values()}:
        raise ValueError("unexpected or missing files")
    return expected


def build(out, abis):
    if out.exists():
        raise ValueError("output exists")
    versions = native.catalog_versions()
    ndk, _ = native.ndk_dir(versions)
    clang = Path(ndk) / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    out.parent.mkdir(parents=True, exist_ok=True)
    src = ROOT / "tools/xray"
    if REVISION not in (src / "go.mod").read_text(encoding="utf-8"):
        raise ValueError("unexpected Xray revision")
    env = dict(os.environ, GOWORK="off", GOPROXY="https://proxy.golang.org",
               GOSUMDB="sum.golang.org", GOPRIVATE="", GONOSUMDB="", GONOPROXY="",
               GOFLAGS="-mod=readonly", CGO_ENABLED="1")
    for key in ("GOOS", "GOARCH", "GOARM", "GOAMD64", "GOARM64", "CC", "CXX", "CGO_CFLAGS", "CGO_LDFLAGS"):
        env.pop(key, None)
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        staged = Path(temp) / "candidate"
        staged.mkdir()
        for abi in abis:
            arch, extra, triple, _, _ = native.ABIS[abi]
            cc = clang / f"{triple}{versions['android-minSdk']}-clang"
            if not cc.is_file():
                raise ValueError("pinned NDK missing")
            target_env = dict(env, GOOS="android", GOARCH=arch, CC=str(cc), **extra)
            path = staged / "lib" / abi / BINARY
            path.parent.mkdir(parents=True)
            flags = f"-s -w -buildid= -checklinkname=0 -linkmode external -extldflags={native.ANDROID_ELF_FLAGS}"
            subprocess.run(["go", "build", "-buildmode=pie", "-trimpath", "-buildvcs=false",
                            f"-ldflags={flags}", "-o", str(path), "./cmd/dppass-personal-vpn"],
                           cwd=src, env=target_env, check=True)
            path.chmod(0o555)
        subprocess.run(["go", "mod", "verify"], cwd=src, env=env, check=True)
        (staged / "manifest.json").write_text(json.dumps(manifest(staged, abis), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        verify(staged, abis)
        staged.rename(out)
    return verify(out, abis)


def stage(directory, jni, assets, abis):
    expected = verify(directory, abis)
    for target in (jni, assets):
        if target.exists():
            raise ValueError("staging output exists")
    jni.mkdir(parents=True)
    assets.mkdir(parents=True)
    for abi, entry in expected["artifacts"].items():
        data = (directory / entry["path"]).read_bytes()
        if len(data) != entry["size"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ValueError("candidate changed during staging")
        target = jni / abi / BINARY
        target.parent.mkdir()
        target.write_bytes(data)
    asset = assets / BACKEND
    asset.mkdir()
    (asset / "manifest.json").write_text(json.dumps(expected, sort_keys=True), encoding="utf-8")
    return expected


def check_apk(directory, apk, abis):
    expected = verify(directory, abis)
    with ZipFile(apk) as z:
        names = z.namelist()
        if len(names) != len(set(names)):
            raise ValueError("duplicate APK entry")
        name = f"assets/{BACKEND}/manifest.json"
        if z.getinfo(name).file_size > 8192:
            raise ValueError("oversized manifest")
        embedded = json.loads(z.read(name), object_pairs_hook=unique_keys)
        if json.dumps(embedded, sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise ValueError("APK manifest mismatch")
        if {n for n in names if n.endswith("/" + BINARY)} != {e["path"] for e in expected["artifacts"].values()}:
            raise ValueError("APK worker ABI mismatch")
        for entry in expected["artifacts"].values():
            if z.getinfo(entry["path"]).file_size != entry["size"]:
                raise ValueError("APK worker size mismatch")
            if hashlib.sha256(z.read(entry["path"])).hexdigest() != entry["sha256"]:
                raise ValueError("APK worker digest mismatch")
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "verify", "stage", "check-apk"])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--abi", choices=sorted(native.ABIS), action="append")
    parser.add_argument("--jni", type=Path)
    parser.add_argument("--assets", type=Path)
    parser.add_argument("--apk", type=Path)
    args = parser.parse_args()
    abis = args.abi or list(native.ABIS)
    if len(abis) != len(set(abis)):
        parser.error("duplicate ABI")
    if args.action == "stage":
        if args.jni is None or args.assets is None:
            parser.error("stage requires --jni and --assets")
        result = stage(args.out.resolve(), args.jni.resolve(), args.assets.resolve(), abis)
    elif args.action == "check-apk":
        if args.apk is None:
            parser.error("check-apk requires --apk")
        result = check_apk(args.out.resolve(), args.apk.resolve(), abis)
    else:
        result = (build if args.action == "build" else verify)(args.out.resolve(), abis)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
