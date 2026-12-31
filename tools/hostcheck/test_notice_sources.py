import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "legal"))
import notice_sources


class NoticeSourcesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, data):
        (self.root / name).write_bytes(data)

    def test_primary_and_all_root_notices(self):
        for name in ("LICENSE", "LICENSE-MIT", "COPYING.extra", "NOTICE.txt", "PATENTS", "COPYRIGHT.md"):
            self.write(name, name.encode())
        self.write("README.md", b"unrelated")
        base, full = notice_sources.bundle(self.root)
        self.assertEqual("LICENSE\n", base)
        self.assertEqual("LICENSE\n" + "".join(f"\n--- {n} ---\n{n}\n" for n in (
            "COPYING.extra", "COPYRIGHT.md", "LICENSE-MIT", "NOTICE.txt", "PATENTS",
        )), full)

    def test_primary_precedence_and_no_primary(self):
        self.write("NOTICE", b"notice")
        self.assertIsNone(notice_sources.bundle(self.root))
        self.write("COPYING", b"copying")
        self.write("LICENSE.md", b"primary")
        self.assertEqual("primary\n", notice_sources.bundle(self.root)[0])

    def test_directories_not_mistaken_for_files(self):
        (self.root / "LICENSES").mkdir()
        (self.root / "NOTICE").mkdir()
        self.write("LICENSE", b"license")
        self.assertEqual(("license\n", "license\n"), notice_sources.bundle(self.root))

    def test_bad_optional_text_fails(self):
        self.write("LICENSE", b"license")
        for raw in (b"", b" \t\n", b"bad\x00text", b"\xff"):
            with self.subTest(raw=raw):
                self.write("NOTICE", raw)
                with self.assertRaises(ValueError):
                    notice_sources.bundle(self.root)

    def test_symlink_refused(self):
        self.write("LICENSE", b"license")
        (self.root / "NOTICE").symlink_to(self.root / "LICENSE")
        with self.assertRaises(ValueError):
            notice_sources.bundle(self.root)

    def test_limits_and_bom(self):
        self.write("LICENSE", b"\xef\xbb\xbflicense")
        self.write("NOTICE", b"notice")
        self.assertEqual("license\n", notice_sources.bundle(self.root)[0])
        with patch.object(notice_sources, "MAX_FILE", 8), self.assertRaises(ValueError):
            notice_sources.bundle(self.root)
        with patch.object(notice_sources, "MAX_TOTAL", 15), self.assertRaises(ValueError):
            notice_sources.bundle(self.root)

    def test_reviewed_modules(self):
        self.assertEqual(notice_sources.NESTED.keys(), notice_sources.REVIEWED.keys())
        for paths in notice_sources.NESTED.values():
            self.assertEqual(len(paths), len(set(paths)))
            for path in paths:
                self.assertEqual(self.root / path, notice_sources.nested_path(self.root, path))

    @patch.dict(notice_sources.NESTED, {"m": ("a/LICENSE", "b/LICENSE", "c/LICENSE")})
    def test_nested_paths_and_text_already_in_root(self):
        self.write("LICENSE", b"primary\nfirst\nnot second")
        for directory, text in zip("abcd", (b"first", b"second", b"third", b"unused")):
            (self.root / directory).mkdir()
            self.write(directory + "/LICENSE", text)
        base, full = notice_sources.bundle(self.root, "m")
        self.assertEqual("primary\nfirst\nnot second\n", base)
        self.assertEqual(base + "\n--- b/LICENSE ---\nsecond\n\n--- c/LICENSE ---\nthird\n", full)
        self.assertEqual((base, base), notice_sources.bundle(self.root, "other"))

    @patch.dict(notice_sources.NESTED, {"m": ("a/LICENSE",)})
    def test_required_nested_file(self):
        self.write("LICENSE", b"base")
        (self.root / "a").mkdir()
        for raw in (None, b"", b"\xff", b"\x00", b"oversize"):
            if raw is not None:
                self.write("a/LICENSE", raw)
            with self.subTest(raw=raw), patch.object(notice_sources, "MAX_TOTAL", 10), self.assertRaises(ValueError):
                notice_sources.bundle(self.root, "m")

    def test_invalid_nested_path(self):
        (self.root / "dir").symlink_to(self.root, target_is_directory=True)
        (self.root / "pkg").mkdir()
        (self.root / "pkg/LICENSE").symlink_to(self.root / "LICENSE")
        for path in ("LICENSE", "../LICENSE", "/a/LICENSE", "a/../LICENSE", "a/b.txt",
                     "a//LICENSE", "a\\b/LICENSE", "dir/LICENSE", "pkg/LICENSE"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                notice_sources.nested_path(self.root, path)


if __name__ == "__main__":
    unittest.main()
