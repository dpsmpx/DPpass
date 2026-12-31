import io
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "legal"))
import notice_checks
import notice_sources

ITEMS = [("maven", "example:library", "1.0", "Apache-2.0"),
         ("data", "example data", "2026", "CC BY 4.0")]
CATALOG = ("* example:library 1.0 — Apache-2.0; текст [1]\n"
           "* example data 2026 — CC BY 4.0\n"
           "* Go (среда выполнения) go1.27.1 — BSD-3-Clause; текст [2]\n"
           "source marker\n--- [1] ---\nApache terms\n--- [2] ---\nGo terms\n")
GEO = {"assets/geodata/NOTICE.txt": "IP Geolocation by DB-IP; CC BY 4.0"}
BYE = {"lib/arm64-v8a/libciadpi.so": "binary",
       "assets/byedpi/LICENSE.txt": "hufrea Permission is hereby granted",
       "assets/byedpi/SOURCE.txt": "https://github.com/hufrea/byedpi/tree/revision"}
ALPINE = {"assets/alpine/rootfs.tgz": "archive", "assets/alpine/NOTICE.txt": "PRoot GPL-2.0",
          "assets/alpine/GPL-2.0.txt": "GNU GENERAL PUBLIC LICENSE",
          "assets/alpine/PACKAGES.txt": "Alpine installed packages"}


class NoticeChecksTest(unittest.TestCase):
    def test_complete_catalog(self):
        self.assertEqual([], notice_checks.check_catalog(CATALOG, ITEMS, ["source marker"]))

    def test_reviewed_text_and_both_xray_references(self):
        module = notice_sources.XRAY
        items = ITEMS + [("xray", "XTLS/Xray-core", "1", "MPL"), ("go", module, "v1", "MPL")]
        rows = [f"* {name} {version} — MPL; текст [3]\n" for _, name, version, _ in items[-2:]]
        block = "main\n\n--- pkg/LICENSE ---\nextra"
        catalog = "".join(rows) + CATALOG + f"--- [3] ---\n{block}\n"
        with patch.dict(notice_sources.REVIEWED, {module: notice_sources.digest(block)}):
            self.assertEqual([], notice_checks.check_catalog(catalog, items))
            for bad in [catalog.replace(block, "main"), catalog.replace("extra", "other"),
                        *(catalog.replace(row, row.replace("[3]", "[1]")) for row in rows)]:
                with self.subTest(text=bad):
                    problems = notice_checks.check_catalog(bad, items)
                    self.assertTrue(any("changed license bundle" in p for p in problems))

    def test_wrong_version_license_and_missing_reference(self):
        for old, new in [("1.0", "1.1"), ("Apache-2.0", "MIT"), ("; текст [1]", ""),
                         ("; текст [1]", "; текст [3]"), ("Apache terms", " "),
                         ("CC BY 4.0", "MIT"), ("go1.27.1", "unknown")]:
            with self.subTest(old=old, new=new):
                self.assertTrue(notice_checks.check_catalog(CATALOG.replace(old, new), ITEMS))

    def test_duplicate_rows_and_headings(self):
        for bad in (CATALOG.splitlines()[0] + "\n" + CATALOG,
                    CATALOG + "--- [1] ---\nextra\n"):
            self.assertTrue(notice_checks.check_catalog(bad, ITEMS))

    def test_missing_source_and_orphan_text(self):
        self.assertTrue(notice_checks.check_catalog(CATALOG, ITEMS, ["absent source"]))
        self.assertTrue(notice_checks.check_catalog(CATALOG + "--- [3] ---\nunused\n", ITEMS))

    def assets(self, entries):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as z:
            for name, text in entries.items():
                z.writestr(name, text)
        with zipfile.ZipFile(raw) as z:
            return notice_checks.check_assets(z)

    def test_base_and_optional_assets(self):
        self.assertEqual([], self.assets(GEO))
        self.assertEqual([], self.assets(GEO | BYE | ALPINE))

    def test_every_required_notice_detected(self):
        combined = GEO | BYE | ALPINE
        for path in combined:
            if path.endswith(".txt"):
                with self.subTest(path=path):
                    self.assertTrue(self.assets({k: v for k, v in combined.items() if k != path}))

    def test_optional_zapret_and_localdpi(self):
        for directory in ("zapret2", "localdpi"):
            self.assertTrue(self.assets(GEO | {f"assets/{directory}/marker": "x"}))

    def test_v2fly_manifest_alone_is_not_a_notice(self):
        path = "assets/v2fly/NOTICES.txt"
        for marker in ("assets/v2fly/manifest.json", "lib/arm64-v8a/libdppassv2fly.so"):
            self.assertTrue(self.assets(GEO | {marker: "{}"}))
            self.assertTrue(self.assets(GEO | {marker: "{}", path: "V2Fly Community"}))
            valid = "V2Fly Community github.com/v2fly/v2ray-core/v5 Go runtime not-approved"
            self.assertEqual([], self.assets(GEO | {marker: "{}", path: valid}))

    def test_corrupt_text(self):
        for bad in (b"\xff", b"", b"wrong copyright"):
            self.assertTrue(self.assets(GEO | BYE | {"assets/byedpi/LICENSE.txt": bad}))

    def inventory(self, records):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "rootfs.tgz"
            with tarfile.open(archive, "w:gz") as tar:
                for name, data in records:
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    tar.addfile(item, io.BytesIO(data))
            return notice_checks.alpine_packages(archive)

    def test_alpine_sorted_declared_licenses(self):
        result = self.inventory([("./lib/apk/db/installed", b"P:z\nV:2\nL:MIT\n\nP:a\nV:1\nL:GPL-2.0-only\n")])
        self.assertIn("a 1 — GPL-2.0-only\nz 2 — MIT", result)
        self.assertIn("not a completed legal review", result)

    def test_alpine_invalid_records(self):
        for data in (b"P:z\nV:2\n", b"P:z\nV:2\nL:MIT\nL:MIT", b"P:z\nV:2\nL:\n",
                     b"P:z\nV:2\nL:MIT\n\nP:z\nV:3\nL:MIT", b"P:z\nV:2\nL:M\x00IT"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.inventory([("lib/apk/db/installed", data)])

    def test_alpine_missing_and_duplicate_database(self):
        valid = ("lib/apk/db/installed", b"P:z\nV:2\nL:MIT")
        for records in ([], [valid, valid], [("../lib/apk/db/installed", valid[1])]):
            with self.assertRaises(ValueError):
                self.inventory(records)


if __name__ == "__main__":
    unittest.main()
