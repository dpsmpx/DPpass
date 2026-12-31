"""Проверка метаданных Android JNI без установки SDK и без сборки Go."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import android_notices as audit
from run import PIN, XRAY, verify_android_build


class AndroidBuildTest(unittest.TestCase):
    def setUp(self):
        self.settings = {"GOOS": "android", "GOARCH": "arm", "GOARM": "7,hardfloat",
                         "CGO_ENABLED": "1", "-buildmode": "c-shared", "-trimpath": "true",
                         "-tags": "localdpi_native"}
        self.deps = [{"Path": XRAY, "Version": PIN, "Sum": "h1:core"},
                     {"Path": "example.org/lib", "Version": "v1.0.0", "Sum": "h1:lib"}]
        self.sums = {f"{XRAY} {PIN} h1:core", "example.org/lib v1.0.0 h1:lib"}

    def verify(self, **changes):
        settings = self.settings | changes
        info = {"Path": "github.com/dpsmpx/dppass/tools/xray/jni", "Deps": self.deps,
                "Settings": [{"Key": k, "Value": v} for k, v in settings.items()]}
        return verify_android_build(info, "armeabi-v7a", PIN, self.sums)

    def test_linked_modules(self):
        self.assertEqual(self.verify(), {XRAY: PIN, "example.org/lib": "v1.0.0"})

    def test_wrong_build(self):
        for key, value in (("GOARM", "6"), ("GOARCH", "amd64"), ("GOOS", "linux"),
                           ("-tags", "localdpi_native,dppass_testinbound"), ("CGO_ENABLED", "0")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(**{key: value})

    def test_wrong_version_with_valid_sum(self):
        self.deps[0]["Version"] = "v1.0.0"
        self.sums.add(f"{XRAY} v1.0.0 h1:core")
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_core(self):
        self.deps.pop(0)
        with self.assertRaises(ValueError):
            self.verify()

    def test_replaced_dependency(self):
        self.deps[1]["Replace"] = {"Path": "../lib"}
        with self.assertRaises(ValueError):
            self.verify()

    def test_transitive_sum(self):
        self.deps[1]["Sum"] = "h1:different"
        with self.assertRaises(ValueError):
            self.verify()

    def test_duplicate_core(self):
        self.deps.append(self.deps[0])
        with self.assertRaises(ValueError):
            self.verify()


class AndroidNoticesTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "a/b").mkdir(parents=True)
        (self.root / "LICENSE").write_text("root")
        self.rows = [f"m\tv1\t{self.root}\t{self.root / 'a/b'}"]
        self.linked = {"m": "v1"}
        matrix = patch.object(audit.notices, "components", return_value=[("go", "m", "v1", "MIT")])
        matrix.start()
        self.addCleanup(matrix.stop)

    def test_package_graph(self):
        roots, dirs = audit.package_directories(self.rows * 2, self.linked)
        self.assertEqual({"m": self.root}, roots)
        self.assertEqual({"m": {Path("a"), Path("a/b")}}, dirs)
        for bad in [[], [self.rows[0].replace("v1", "v2")], [self.rows[0].replace("m\t", "n\t")],
                    [self.rows[0] + "/../x"], self.rows + ["m\tv1\t/other\t/other"]]:
            with self.subTest(rows=bad), self.assertRaises(ValueError):
                audit.package_directories(bad, self.linked)
        with self.assertRaises(ValueError):
            audit.package_directories(self.rows, self.linked | {"extra": "v1"})

    def test_release_version_must_match_matrix(self):
        rows = [self.rows[0].replace("v1", "v2")]
        with self.assertRaises(ValueError):
            audit.verify(rows, {"m": "v2"}, False)
        self.assertEqual(audit.verify(self.rows, self.linked, False), audit.verify(rows, {"m": "v2"}, True))

    def test_review_required_only_along_package_path(self):
        (self.root / "a/unused").mkdir()
        (self.root / "a/unused/LICENSE").write_text("excluded")
        self.assertEqual(0, audit.verify(self.rows, self.linked, False)[1])
        notice = self.root / "a/NOTICE"
        notice.write_text("parent")
        with self.assertRaises(ValueError):
            audit.verify(self.rows, self.linked, False)
        with patch.dict(audit.sources.NESTED, {"m": ("a/NOTICE",)}):
            expected = audit.sources.digest("root\n\n--- a/NOTICE ---\nparent")
            with patch.dict(audit.sources.REVIEWED, {"m": expected}):
                self.assertEqual(({"m": expected}, 1), audit.verify(self.rows, self.linked, False))
                notice.write_text("changed")
                with self.assertRaises(ValueError):
                    audit.verify(self.rows, self.linked, False)
                notice.unlink()
                with self.assertRaises(ValueError):
                    audit.verify(self.rows, self.linked, False)

    def test_candidate_only_files(self):
        with patch.object(audit.sources, "XRAY", "m"), patch.object(
                audit, "HTTP2", {"a/b/PATENTS": audit.sources.digest("grant")}):
            notice = self.root / "a/b/PATENTS"
            notice.write_text("grant")
            self.assertEqual(({"m": audit.sources.digest("root")}, 1), audit.verify(self.rows, self.linked, True))
            with self.assertRaises(ValueError):
                audit.verify(self.rows, self.linked, False)
            notice.write_text("changed")
            with self.assertRaises(ValueError):
                audit.verify(self.rows, self.linked, True)


if __name__ == "__main__":
    unittest.main()
