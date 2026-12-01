#!/usr/bin/env python3
"""Check APK scope and PIE rejection with synthetic ROOT helper assets."""

import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
from zipfile import ZipFile

import native


def fixture(abi, alignment=native.PAGE_16K, interpreter=None):
    _, _, _, machine, is64 = native.ABIS[abi]
    identity = b"\x7fELF" + bytes([2 if is64 else 1, 1, 1]) + b"\0" * 9
    loader = interpreter or (b"/system/bin/linker64\0" if is64 else b"/system/bin/linker\0")
    if is64:
        header = struct.pack("<16sHHIQQQIHHHHHH", identity, 3, machine, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
        start = len(header) + 112
        load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, start + len(loader), start + len(loader), alignment)
        interp = struct.pack("<IIQQQQQQ", 3, 4, start, start, 0, len(loader), len(loader), 1)
    else:
        header = struct.pack("<16sHHIIIIIHHHHHH", identity, 3, machine, 1, 0, 52, 0, 0, 52, 32, 2, 0, 0, 0)
        start = len(header) + 64
        load = struct.pack("<IIIIIIII", 1, 0, 0, 0, start + len(loader), start + len(loader), 5, alignment)
        interp = struct.pack("<IIIIIIII", 3, start, start, 0, len(loader), len(loader), 4, 1)
    return header + load + interp + loader


class RootSocketAssetsTest(unittest.TestCase):
    def test_elf_for_each_android_abi(self):
        for abi in native.ABIS:
            with self.subTest(abi=abi):
                binary = fixture(abi)
                native.check_root_helper_elf(binary, abi, "socket")
                with self.assertRaises(RuntimeError):
                    native.check_root_helper_elf(binary[:-1], abi, "socket")
                with self.assertRaisesRegex(RuntimeError, "alignment"):
                    native.check_root_helper_elf(fixture(abi, 4096), abi, "socket")
                with self.assertRaisesRegex(RuntimeError, "interpreter"):
                    native.check_root_helper_elf(fixture(abi, interpreter=b"/lib/linker\0"), abi, "socket")

    def test_apk_assets_cover_only_its_native_abis(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.apk"
            for kind in ("socket", "packet"):
                for extra, bad_digest, expected in ((False, False, None), (True, False, "ABIs"),
                                                    (False, True, "digest")):
                    with ZipFile(path, "w") as apk:
                        apk.writestr("lib/arm64-v8a/libdppassxray.so", b"fixture")
                        for abi in ["arm64-v8a"] + (["x86_64"] if extra else []):
                            raw = fixture(abi)
                            sha = "0" * 64 if bad_digest else hashlib.sha256(raw).hexdigest()
                            apk.writestr(f"assets/root-{kind}/{abi}/helper.bin", raw)
                            apk.writestr(f"assets/root-{kind}/{abi}/helper.sha256", sha + "\n")
                    if expected:
                        with self.assertRaisesRegex(RuntimeError, expected):
                            native.check_root_helper_apk(path, kind)
                    else:
                        self.assertEqual(0, native.check_root_helper_apk(path, kind))


if __name__ == "__main__":
    unittest.main()
