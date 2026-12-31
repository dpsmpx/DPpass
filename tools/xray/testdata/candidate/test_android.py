"""Проверка метаданных Android JNI без установки SDK и без сборки Go."""
import unittest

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


if __name__ == "__main__":
    unittest.main()
