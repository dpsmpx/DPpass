import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare_update_asset import MAX_APK_BYTES, prepare, version_from_badging


def badging(code=169, version="0.8.3", package="com.dpsmpx.dppass"):
    return (
        f"package: name='{package}' versionCode='{code}' versionName='{version}' "
        "platformBuildVersionName='16'\napplication-label:'DPpass'\n"
    )


class PrepareUpdateAssetTest(unittest.TestCase):
    def test_artifact_accepts_final_and_prerelease_versions(self):
        for version in ("0.8.3", "0.8.3-rc.13", "0.9.0-alpha.1"):
            self.assertEqual((169, version), version_from_badging(badging(version=version), "artifact"))

    def test_prerelease_never_admits_final_version(self):
        with self.assertRaises(ValueError):
            version_from_badging(badging(), "prerelease")
        self.assertEqual((169, "0.8.3-rc.13"),
                         version_from_badging(badging(version="0.8.3-rc.13"), "prerelease"))

    def test_stable_never_admits_prerelease_version(self):
        self.assertEqual((174, "0.9.0"), version_from_badging(badging(174, "0.9.0"), "stable"))
        for version in ("0.9.0-rc.1", "0.9.0-alpha.1", "0.9.0-dev"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                version_from_badging(badging(version=version), "stable")

    def test_invalid_identity_or_version_fails(self):
        for text in (
            badging(package="com.dpsmpx.dppass.alpine"), badging(code=0),
            badging(code=2147483648), badging(code="0169"),
            badging(version="0.8.3-dev"), badging(version="0.8.3/other"),
            badging() + badging(), "", "prefix " + badging(),
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                version_from_badging(text, "artifact")

    def test_unknown_mode_fails(self):
        with self.assertRaises(ValueError):
            version_from_badging(badging(), "stable-publication")

    def test_asset_name_and_checksum_are_bound_to_exact_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "signed.apk"
            data = b"synthetic fixture, not a signed APK"
            apk.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            out = root / "update"
            name = prepare(apk, badging(), "artifact", out)
            self.assertEqual(f"DPpass-update-169-{digest}-arm64-v8a.apk", name)
            self.assertEqual(data, (out / name).read_bytes())
            self.assertEqual("169\n0.8.3\n", (out / "UPDATE_VERSION.txt").read_text())
            self.assertEqual(f"{digest}  {name}\n", (out / "SHA256SUMS.txt").read_text())
            self.assertEqual(data, apk.read_bytes())

    def test_existing_destination_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "signed.apk"
            apk.write_bytes(b"fixture")
            out = root / "update"
            out.mkdir()
            original = out / "existing"
            original.write_bytes(b"original")
            with self.assertRaises(FileExistsError):
                prepare(apk, badging(), "artifact", out)
            self.assertEqual(b"original", original.read_bytes())

    def test_invalid_apk_leaves_no_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "signed.apk"
            out = root / "update"
            apk.touch()
            with self.assertRaises(ValueError):
                prepare(apk, badging(), "artifact", out)
            with apk.open("wb") as file:
                file.truncate(MAX_APK_BYTES + 1)
            with self.assertRaises(ValueError):
                prepare(apk, badging(), "artifact", out)
            self.assertFalse(out.exists())

    def test_symlink_not_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.apk"
            target.write_bytes(b"fixture")
            apk = root / "signed.apk"
            try:
                apk.symlink_to(target)
            except OSError:
                self.skipTest("symlinks unavailable")
            with self.assertRaises(ValueError):
                prepare(apk, badging(), "artifact", root / "update")


if __name__ == "__main__":
    unittest.main()
