"""Prepare one previously verified, signed ARM64 APK for the DPpass updater.

This tool does not sign, publish or independently verify an APK. CI must
verify the signer and APK content before passing its aapt badging output.
"""
import argparse
import hashlib
import re
import shutil
from pathlib import Path

MAX_APK_BYTES = 512 * 1024 * 1024
PACKAGE = re.compile(
    r"package: name='com\.dpsmpx\.dppass' versionCode='([1-9][0-9]{0,9})' "
    r"versionName='([0-9]+\.[0-9]+\.[0-9]+(?:-(?:rc|alpha)\.[0-9]+)?)'(?: .*)?"
)
PRERELEASE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-(?:rc|alpha)\.[0-9]+")
STABLE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def version_from_badging(badging: str, mode: str) -> tuple[int, str]:
    if mode not in ("artifact", "prerelease", "stable"):
        raise ValueError("Unknown update preparation mode")
    packages = [line for line in badging.splitlines() if line.startswith("package: ")]
    match = PACKAGE.fullmatch(packages[0]) if len(packages) == 1 else None
    if not match or int(match[1]) > 2147483647:
        raise ValueError("Invalid signed update package or version")
    if mode == "prerelease" and not PRERELEASE.fullmatch(match[2]):
        raise ValueError("Prerelease publication requires an rc or alpha version")
    if mode == "stable" and not STABLE.fullmatch(match[2]):
        raise ValueError("Stable publication requires a version without a suffix")
    return int(match[1]), match[2]


def prepare(apk: Path, badging: str, mode: str, out: Path) -> str:
    code, version = version_from_badging(badging, mode)
    if apk.is_symlink() or not apk.is_file() or apk.suffix != ".apk":
        raise ValueError("Expected a regular APK file")
    if not 1 <= apk.stat().st_size <= MAX_APK_BYTES:
        raise ValueError("APK size outside updater bounds")
    out.mkdir(parents=True, exist_ok=False)
    try:
        temporary = out / "candidate.apk"
        digest = hashlib.sha256()
        total = 0
        with apk.open("rb") as source, temporary.open("xb") as target:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                total += len(chunk)
                if total > MAX_APK_BYTES:
                    raise ValueError("APK exceeds updater size bound")
                digest.update(chunk)
                target.write(chunk)
        if total != apk.stat().st_size or total == 0:
            raise ValueError("APK size changed during preparation")
        sha = digest.hexdigest()
        name = f"DPpass-update-{code}-{sha}-arm64-v8a.apk"
        temporary.rename(out / name)
        (out / "UPDATE_VERSION.txt").write_text(f"{code}\n{version}\n", encoding="utf-8")
        (out / "SHA256SUMS.txt").write_text(f"{sha}  {name}\n", encoding="utf-8")
        return name
    except BaseException:
        shutil.rmtree(out)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--badging", type=Path, required=True)
    parser.add_argument("--mode", choices=("artifact", "prerelease", "stable"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(prepare(args.apk, args.badging.read_text(encoding="utf-8"), args.mode, args.out))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Update asset preparation failed: {exc}\n")


if __name__ == "__main__":
    main()
