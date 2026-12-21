#!/usr/bin/env python3
"""Build and independently verify isolated Android V2Fly PIE candidates.

The output is a CI artifact, not an APK or a trusted release manifest.
No downloaded subscription may select an executable or its digest.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from zipfile import ZipFile, BadZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/xray"))
import native
import license_inventory
from license_inventory import unique_keys

REVISION = "b53bebbb859f2970e99432d53047a1bb8620e987"
VERSION = "5.53.0"
BINARY = native.WORKERS["v2fly"]
MAX_BYTES = 64 << 20
MANIFEST = "manifest.json"
NOTICES = "NOTICES.txt"


def check_elf(data, abi):
    _, _, _, machine, is64 = native.ABIS[abi]
    header_size = 64 if is64 else 52
    if not header_size <= len(data) <= MAX_BYTES or data[:7] != (
        b"\x7fELF" + bytes([2 if is64 else 1, 1, 1])
    ) or struct.unpack_from("<HH", data, 16) != (3, machine):
        raise ValueError(f"{abi}: invalid worker PIE header")
    if is64:
        phoff = struct.unpack_from("<Q", data, 32)[0]
        size, count = struct.unpack_from("<HH", data, 54)
        layout = "<IIQQQQQQ"
    else:
        phoff = struct.unpack_from("<I", data, 28)[0]
        size, count = struct.unpack_from("<HH", data, 42)
        layout = "<IIIIIIII"
    if not 0 < count <= 128 or size != struct.calcsize(layout) or phoff < header_size or phoff + size * count > len(data):
        raise ValueError(f"{abi}: invalid program headers")
    interpreters = []
    executable_loads = 0
    for i in range(count):
        fields = struct.unpack_from(layout, data, phoff + size * i)
        kind = fields[0]
        if is64:
            flags, offset, vaddr, _, file_size, mem_size, align = fields[1:]
        else:
            offset, vaddr, _, file_size, mem_size, flags, align = fields[1:]
        if kind in (1, 3) and offset + file_size > len(data):
            raise ValueError(f"{abi}: truncated segment")
        if kind == 1:
            if (file_size > mem_size or align < 16384 or align & (align - 1)
                    or offset % align != vaddr % align):
                raise ValueError(f"{abi}: invalid PT_LOAD alignment/size")
            if flags & 2 and flags & 1:
                raise ValueError(f"{abi}: writable executable segment")
            executable_loads += bool(flags & 1)
        if kind == 3:
            interpreters.append(data[offset:offset + file_size])
    want = b"/system/bin/linker64\0" if is64 else b"/system/bin/linker\0"
    if not executable_loads or interpreters != [want]:
        raise ValueError(f"{abi}: invalid Android interpreter or executable segment")


def read_binary(path, abi):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_BYTES:
        raise ValueError(f"{abi}: missing or oversized worker")
    data = path.read_bytes()
    check_elf(data, abi)
    return data


def make_manifest(directory, abis):
    versions = native.catalog_versions()
    entries = {}
    for abi in sorted(abis):
        path = f"lib/{abi}/{BINARY}"
        data = read_binary(directory / path, abi)
        entries[abi] = {"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return {
        "schema": 1, "backend": "v2fly", "version": VERSION,
        "revision": REVISION, "minSdk": int(versions["android-minSdk"]),
        "ndk": versions["android-ndk"], "artifacts": entries,
    }


def verify(directory, abis):
    if not abis or len(set(abis)) != len(abis) or not set(abis) <= set(native.ABIS):
        raise ValueError("invalid expected ABI set")
    manifest = directory / MANIFEST
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 8192:
        raise ValueError("invalid manifest file")
    actual = json.loads(manifest.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    expected = make_manifest(directory, abis)
    # Compare canonical encodings, so booleans are not accepted as integers.
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("manifest identity, ABI, size or digest mismatch")
    paths = {MANIFEST} | {entry["path"] for entry in expected["artifacts"].values()}
    texts = license_inventory.candidate_texts(directory, expected)
    paths.update(f"texts/{digest}.txt" for digest in texts)
    actual_paths = set()
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError("symlink in candidate")
        if path.is_file():
            actual_paths.add(path.relative_to(directory).as_posix())
        elif not path.is_dir():
            raise ValueError("unexpected candidate entry")
    if actual_paths != paths:
        raise ValueError("unexpected or missing candidate files")
    return expected


def run(cmd, cwd, env=None):
    return subprocess.check_output(cmd, cwd=cwd, env=env, text=True, stderr=None)


def build(out, abis, audit_out=None):
    # Publish only a complete verified set. Never mutate an existing output.
    if out.exists() or (audit_out is not None and audit_out.exists()):
        raise ValueError("output must not already exist")
    versions = native.catalog_versions()
    ndk, _ = native.ndk_dir(versions)
    clang = Path(ndk) / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    out.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOWORK="off", GOPROXY="https://proxy.golang.org",
               GOSUMDB="sum.golang.org", GOPRIVATE="", GONOSUMDB="", GONOPROXY="",
               GOFLAGS="-mod=readonly", CGO_ENABLED="1")
    for key in ("GOOS", "GOARCH", "GOARM", "GOAMD64", "GOARM64", "CC", "CXX", "CGO_CFLAGS", "CGO_LDFLAGS"):
        env.pop(key, None)
    with tempfile.TemporaryDirectory(prefix="v2fly-source-") as source, tempfile.TemporaryDirectory(dir=out.parent) as temp:
        src = Path(source)
        if audit_out is None:
            audit_out = Path(temp) / "audit"
        staged = Path(temp) / "candidate"
        staged.mkdir()
        run(["git", "init", "-q"], src)
        run(["git", "fetch", "--quiet", "--depth=1", "https://github.com/v2fly/v2ray-core.git", REVISION], src)
        run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"], src)
        if run(["git", "rev-parse", "HEAD"], src).strip() != REVISION or "The MIT License (MIT)" not in (src / "LICENSE").read_text():
            raise ValueError("unexpected upstream identity")
        for source_dir, target in ((ROOT / "tools/v2fly/worker", "dppass-worker"),
                                   (ROOT / "tools/xray/workerproc", "dppass-workerproc")):
            dest = src / target
            dest.mkdir()
            for file in source_dir.glob("*.go"):
                if not file.name.endswith("_test.go"):
                    shutil.copyfile(file, dest / file.name)
        for abi in abis:
            arch, extra, triple, _, _ = native.ABIS[abi]
            cc = clang / f"{triple}{versions['android-minSdk']}-clang"
            if not cc.is_file():
                raise ValueError(f"{abi}: pinned NDK compiler unavailable")
            target_env = dict(env, GOOS="android", GOARCH=arch, CC=str(cc), **extra)
            path = staged / "lib" / abi / BINARY
            path.parent.mkdir(parents=True)
            flags = f"-s -w -buildid= -linkmode external -extldflags={native.ANDROID_ELF_FLAGS}"
            deps = run(["go", "list", "-deps", "./dppass-worker"], src, target_env)
            if any(line.startswith("github.com/xtls/xray-core") for line in deps.splitlines()):
                raise ValueError("Xray linked into isolated worker")
            run(["go", "build", "-buildmode=pie", "-trimpath", "-buildvcs=false",
                 f"-ldflags={flags}", "-o", str(path), "./dppass-worker"], src, target_env)
            read_binary(path, abi)
            path.chmod(0o555)
            license_inventory.collect(path, abi, src, target_env, audit_out, REVISION)
        run(["go", "mod", "verify"], src, env)
        run(["git", "diff", "--exit-code", "--", "go.mod", "go.sum"], src)
        (staged / MANIFEST).write_text(json.dumps(make_manifest(staged, abis), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        shutil.copytree(audit_out / "texts", staged / "texts", symlinks=True)
        manifest = verify(staged, abis)
        license_inventory.write_review(audit_out, manifest)
        license_inventory.verify_audit(audit_out, manifest, staged)
        staged.rename(out)
    return verify(out, abis)


def select_abis(directory, out, abis):
    # Derive a single-ABI build input from the full verified CI set.
    # No rebuild, no trusting an unverified subset manifest.
    source = verify(directory, list(native.ABIS))
    if not abis or len(set(abis)) != len(abis) or not set(abis) <= set(source["artifacts"]):
        raise ValueError("invalid subset")
    if out.exists():
        raise ValueError("subset output must not already exist")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        target = Path(temp) / "subset"
        target.mkdir()
        shutil.copytree(directory / "texts", target / "texts", symlinks=True)
        for abi in abis:
            entry = source["artifacts"][abi]
            data = read_binary(directory / entry["path"], abi)
            if len(data) != entry["size"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise ValueError("source changed during selection")
            path = target / entry["path"]
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
            path.chmod(0o555)
        manifest = make_manifest(target, abis)
        (target / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        verify(target, abis)
        target.rename(out)
    return verify(out, abis)


def stage(directory, jni, assets, abis):
    # This is intentionally a local debug-only build input. Trust is
    # established by the developer selecting the artifact, not its hash alone.
    manifest = verify(directory, abis)
    for output in (jni, assets):
        if output.exists():
            raise ValueError("staging output must not already exist")
    jni.mkdir(parents=True)
    assets.mkdir(parents=True)
    for abi, entry in manifest["artifacts"].items():
        target = jni / abi / BINARY
        target.parent.mkdir()
        data = read_binary(directory / entry["path"], abi)
        if len(data) != entry["size"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ValueError("candidate changed during staging")
        target.write_bytes(data)
    asset = assets / "v2fly"
    asset.mkdir()
    (asset / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (asset / NOTICES).write_bytes(license_inventory.apk_notices(directory, manifest))
    return manifest


def check_apk(apk_path, directory, abis):
    manifest = verify(directory, abis)
    with ZipFile(apk_path) as apk:
        names = apk.namelist()
        native_abis = native.check_worker_layout(names, "v2fly")
        notices = apk.getinfo("assets/v2fly/" + NOTICES)
        expected = license_inventory.apk_notices(directory, manifest)
        if notices.file_size != len(expected) or apk.read(notices) != expected:
            raise ValueError("APK V2Fly notices mismatch")
        manifest_path = "assets/v2fly/" + MANIFEST
        if manifest_path not in names or apk.getinfo(manifest_path).file_size > 8192:
            raise ValueError("APK worker manifest missing or oversized")
        embedded = json.loads(apk.read(manifest_path), object_pairs_hook=unique_keys)
        if json.dumps(embedded, sort_keys=True) != json.dumps(manifest, sort_keys=True):
            raise ValueError("APK worker manifest mismatch")
        if not native_abis <= set(abis):
            raise ValueError("APK Xray ABI mismatch")
        for abi in native_abis:
            entry = manifest["artifacts"][abi]
            info = apk.getinfo(entry["path"])
            if info.file_size != entry["size"]:
                raise ValueError("APK worker size mismatch")
            data = apk.read(info)
            check_elf(data, abi)
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise ValueError("APK worker digest mismatch")
    return {"verified_abis": sorted(native_abis), "candidate": VERSION}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["build", "verify", "select", "stage", "check-apk"])
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--abi", action="append", choices=sorted(native.ABIS))
    parser.add_argument("--source", type=Path)
    parser.add_argument("--audit-out", type=Path)
    parser.add_argument("--jni", type=Path)
    parser.add_argument("--assets", type=Path)
    parser.add_argument("--apk", type=Path)
    args = parser.parse_args()
    abis = list(dict.fromkeys(args.abi or native.ABIS))
    try:
        if args.command == "select":
            if args.source is None:
                raise ValueError("select requires --source")
            result = select_abis(args.source.absolute(), args.out.absolute(), abis)
        elif args.command == "stage":
            if args.jni is None or args.assets is None:
                raise ValueError("stage requires --jni and --assets")
            result = stage(args.out.absolute(), args.jni.absolute(), args.assets.absolute(), abis)
        elif args.command == "check-apk":
            if args.apk is None:
                raise ValueError("check-apk requires --apk")
            result = check_apk(args.apk, args.out.absolute(), abis)
        elif args.command == "build":
            result = build(args.out.absolute(), abis, args.audit_out.absolute() if args.audit_out else None)
        else:
            result = verify(args.out.absolute(), abis)
            if args.audit_out:
                license_inventory.verify_audit(args.audit_out.absolute(), result, args.out.absolute())
    except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError, native.Missing, BadZipFile) as exc:
        parser.exit(1, f"V2Fly Android candidate: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
