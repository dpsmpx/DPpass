#!/usr/bin/env python3
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

import android_candidate as candidate
import personal_vpn_android_candidate as personal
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

    def test_personal_vpn_uses_shared_manifest_checks(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            abi = "arm64-v8a"
            binary = directory / "lib" / abi / personal.BINARY
            binary.parent.mkdir(parents=True)
            binary.write_bytes(fixture(abi))
            manifest = directory / "manifest.json"
            raw = json.dumps(personal.manifest(directory, [abi]))
            manifest.write_text(raw)
            personal.verify(directory, [abi])
            manifest.write_text('{"backend":"v2fly",' + raw[1:])
            with self.assertRaisesRegex(ValueError, "duplicate"):
                personal.verify(directory, [abi])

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

    def test_stage_and_verify_split_apk(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            abis = list(candidate.native.ABIS)
            self.stage(source, abis)
            jni, assets = root / "jni", root / "assets"
            candidate.stage(source, jni, assets, abis)
            manifest = assets / "v2fly" / candidate.MANIFEST
            abi = "arm64-v8a"
            binary = jni / abi / candidate.BINARY
            apk = root / "debug.apk"
            for mode in ("good", "missing", "corrupt", "extra"):
                with ZipFile(apk, "w") as archive:
                    archive.write(manifest, "assets/v2fly/manifest.json")
                    archive.writestr(f"lib/{abi}/libdppassxray.so", b"xray")
                    if mode != "missing":
                        archive.writestr(f"lib/{abi}/{candidate.BINARY}", binary.read_bytes() + (b"x" if mode == "corrupt" else b""))
                    if mode == "extra":
                        archive.write(jni / "x86_64" / candidate.BINARY, f"lib/x86_64/{candidate.BINARY}")
                if mode == "good":
                    self.assertEqual(["arm64-v8a"], candidate.check_apk(apk, source, abis)["verified_abis"])
                else:
                    with self.assertRaises(ValueError):
                        candidate.check_apk(apk, source, abis)

    def test_worker_isolation_in_both_candidates_and_normal_apk(self):
        check = candidate.native.check_worker_layout
        base = ["AndroidManifest.xml", "lib/arm64-v8a/libdppassxray.so"]
        self.assertEqual(check(base), set())
        for backend, other in (("v2fly", "personal-vpn"), ("personal-vpn", "v2fly")):
            worker = candidate.native.WORKERS[backend]
            own = [f"assets/{backend}/manifest.json", f"lib/arm64-v8a/{worker}"]
            good = base + own
            self.assertEqual(check(good, backend), {"arm64-v8a"})
            for entry in own:
                with self.assertRaises(ValueError):
                    check(base + [entry])
            for bad in (own, base, good + [own[0]], good + [f"assets/{other}/manifest.json"],
                        good + ["lib/arm64-v8a/" + candidate.native.WORKERS[other]],
                        good + ["lib/x86_64/libdppassxray.so"], good + ["lib/arm64-v8a/libextra.so"],
                        good + [f"assets/{worker}"], good + ["assets/../assets/extra"],
                        good + [f"assets/{backend}/old.json"]):
                with self.subTest(backend=backend, bad=bad), self.assertRaises(ValueError):
                    check(bad, backend)

    def test_select_verified_abi_without_rebuild(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, subset = root / "source", root / "subset"
            self.stage(source, list(candidate.native.ABIS))
            original = candidate.verify(source, list(candidate.native.ABIS))
            chosen = candidate.select_abis(source, subset, ["arm64-v8a"])
            self.assertEqual(chosen["artifacts"], {"arm64-v8a": original["artifacts"]["arm64-v8a"]})
            candidate.verify(subset, ["arm64-v8a"])
            with self.assertRaises(ValueError):
                candidate.select_abis(source, subset, ["arm64-v8a"])
            path = source / "lib/x86_64" / candidate.BINARY
            path.write_bytes(path.read_bytes() + b"x")
            with self.assertRaises(ValueError):
                candidate.select_abis(source, root / "bad", ["arm64-v8a"])
            self.assertFalse((root / "bad").exists())


if __name__ == "__main__":
    unittest.main()
