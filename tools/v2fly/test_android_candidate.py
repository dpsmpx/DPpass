#!/usr/bin/env python3
import json
from pathlib import Path
import tempfile
import unittest

import android_candidate as candidate
from test_root_socket_assets import fixture


class AndroidCandidateTest(unittest.TestCase):
    def stage(self, directory, abis):
        for abi in abis:
            path = directory / "lib" / abi / candidate.BINARY
            path.parent.mkdir(parents=True)
            path.write_bytes(fixture(abi))
        manifest = directory / candidate.MANIFEST
        manifest.write_text(json.dumps(candidate.make_manifest(directory, abis)))
        return manifest

    def test_all_abis_and_reject_invalid_elf(self):
        for abi in candidate.native.ABIS:
            with self.subTest(abi=abi):
                candidate.check_elf(fixture(abi), abi)
                for bad in (fixture(abi)[:-1], fixture(abi, alignment=4096),
                            fixture(abi, interpreter=b"/lib/ld-linux.so\0")):
                    with self.assertRaises(ValueError):
                        candidate.check_elf(bad, abi)

    def test_manifest_exact_scope_and_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            abis = list(candidate.native.ABIS)
            manifest = self.stage(directory, abis)
            expected = candidate.verify(directory, abis)
            self.assertEqual(set(expected["artifacts"]), set(abis))
            with self.assertRaises(ValueError):
                candidate.verify(directory, ["arm64-v8a"])
            raw = manifest.read_text()
            manifest.write_text(raw.replace('"schema": 1', '"schema": true'))
            with self.assertRaises(ValueError):
                candidate.verify(directory, abis)
            manifest.write_text(raw.replace('"schema": 1', '"schema": 1, "schema": 1'))
            with self.assertRaises(ValueError):
                candidate.verify(directory, abis)
            manifest.write_text(raw)
            extra = directory / "extra"
            extra.write_text("extra")
            with self.assertRaises(ValueError):
                candidate.verify(directory, abis)
            extra.unlink()
            path = directory / "lib/arm64-v8a" / candidate.BINARY
            path.write_bytes(path.read_bytes() + b"x")
            with self.assertRaises(ValueError):
                candidate.verify(directory, abis)

    def test_reject_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            abis = ["x86_64"]
            self.stage(directory, abis)
            path = directory / "lib/x86_64" / candidate.BINARY
            moved = path.with_suffix(".old")
            path.rename(moved)
            path.symlink_to(moved)
            with self.assertRaises(ValueError):
                candidate.verify(directory, abis)


if __name__ == "__main__":
    unittest.main()
