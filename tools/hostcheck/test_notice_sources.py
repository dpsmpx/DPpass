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


if __name__ == "__main__":
    unittest.main()
