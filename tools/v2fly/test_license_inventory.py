#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import license_inventory as audit


class LicenseInventoryTest(unittest.TestCase):
    def test_buildinfo_rejects_replacement_and_unverified_dependency(self):
        raw = "/tmp/worker: go1.26.0\n\tpath\tgithub.com/v2fly/v2ray-core/v5/dppass-worker\n\tmod\tgithub.com/v2fly/v2ray-core/v5\t(devel)\n\tdep\tgolang.org/x/net\tv1.0.0\th1:abc\n"
        toolchain, modules = audit.parse_buildinfo(raw)
        self.assertEqual(toolchain, "go1.26.0")
        self.assertEqual(modules["golang.org/x/net"]["version"], "v1.0.0")
        for bad in (raw + "\t=>\tlocal\t(devel)\n", raw.replace("\th1:abc", ""),
                    raw.replace("golang.org/x/net", "github.com/xtls/xray-core")):
            with self.assertRaises(ValueError):
                audit.parse_buildinfo(bad)

    def test_notice_deduplication_and_bound_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            (source / "LICENSE").write_text("synthetic license")
            (source / "NOTICE.md").write_text("synthetic license")
            (source / "README.md").write_text("ignore")
            out = root / "audit"
            (out / "texts").mkdir(parents=True)
            files = audit.store_notices(source, out)
            self.assertEqual(len(files), 2)
            self.assertEqual(len(list((out / "texts").iterdir())), 1)

    def test_bad_notice_cannot_be_ignored_or_displayed(self):
        source = self.out / "source"
        source.mkdir()
        path = source / "LICENSE"
        for raw in (b"", b" ", b"\xef\xbb\xbf\n", b"before\x00after", b"\xff"):
            path.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                audit.store_notices(source, self.out)
        path.unlink()
        path.symlink_to(self.text)
        with self.assertRaises(ValueError):
            audit.store_notices(source, self.out)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name) / "audit"
        (self.out / "texts").mkdir(parents=True)
        self.baseline = Path(temp.name) / "baseline.json"
        self.text = self.out / "texts" / (hashlib.sha256(b"license").hexdigest() + ".txt")
        self.text.write_bytes(b"license")
        self.modules = [
            {"module": "golang.org/x/net", "version": "v1.0.0", "sum": "h1:abc"},
            {"module": audit.CORE, "version": "revision"},
            {"module": "Go runtime", "version": "go1.27.1"},
        ]
        for module in self.modules:
            module.update(review="pending", notices=[{"name": "LICENSE", "sha256": self.text.stem}])
        self.raw = (f"/tmp/worker: go1.27.1\n\tpath\t{audit.CORE}/dppass-worker\n"
                    f"\tmod\t{audit.CORE}\t(devel)\n\tdep\tgolang.org/x/net\tv1.0.0\th1:abc\n")
        self.baseline.write_text(json.dumps(self.modules))
        baseline = patch.object(audit, "BASELINE", self.baseline)
        baseline.start()
        self.addCleanup(baseline.stop)
        self.manifest = {"revision": "revision", "artifacts": {}}
        for abi in ("arm64-v8a", "x86_64"):
            self.manifest["artifacts"][abi] = {"sha256": "a" * 64, "size": 1, "path": abi}
            self.report = {"schema": 1, "abi": abi, "worker_sha256": "a" * 64,
                           "toolchain": "go1.27.1", "review_status": "not-approved", "modules": self.modules}
            self.path = self.out / (abi + ".json")
            self.path.write_text(json.dumps(self.report))
        audit.write_review(self.out, self.manifest)

    def verify(self):
        with patch.object(audit.subprocess, "check_output", return_value=self.raw) as go:
            audit.verify_audit(self.out, self.manifest, self.out.parent)
            self.assertEqual(go.call_count, 2)

    def test_artifact_integrity(self):
        self.verify()
        self.text.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.verify()
        self.text.write_bytes(b"license")
        (self.out / "REVIEW.md").write_text("approved")
        with self.assertRaisesRegex(ValueError, "summary"):
            self.verify()

    def test_apk_index_uses_each_text_once_and_preserves_bytes(self):
        raw = "© Example\r\nAll rights reserved.\r\n".encode()
        digest = hashlib.sha256(raw).hexdigest()
        (self.out / "texts" / (digest + ".txt")).write_bytes(raw)
        self.modules[1]["notices"].append({"name": "COPYRIGHT", "sha256": digest})
        self.baseline.write_text(json.dumps(self.modules))
        data = audit.apk_notices(self.out, dict(self.manifest, version="test"))
        self.assertIn(b"* Go runtime go1.27.1", data)
        self.assertIn(b"LICENSE [1], COPYRIGHT [2]", data)
        self.assertIn(b"not-approved", data)
        self.assertEqual(1, data.count(b"--- [1] ---\nlicense"))
        self.assertEqual(1, data.count(b"--- [2] ---\n" + raw))
        with patch.object(audit, "MAX_APK_NOTICES", len(data) - 1), self.assertRaisesRegex(ValueError, "oversized"):
            audit.apk_notices(self.out, dict(self.manifest, version="test"))

    def test_candidate_metadata_must_match_text_inventory(self):
        with patch.object(audit.subprocess, "check_output", side_effect=[self.raw, self.raw.replace("h1:abc", "h1:def")]):
            with self.assertRaisesRegex(ValueError, "x86_64: inventory differs"):
                audit.candidate_texts(self.out, self.manifest)

    def test_second_abi_missing_dependency(self):
        self.modules.pop(0)
        self.path.write_text(json.dumps(self.report))
        with self.assertRaisesRegex(ValueError, "x86_64: inventory differs"):
            self.verify()

    def test_changed_binary_metadata(self):
        self.raw = self.raw.replace("h1:", "h1:x", 1)
        with self.assertRaisesRegex(ValueError, "linked Go modules"):
            self.verify()

    def test_missing_notice_despite_matching_graph(self):
        self.modules[0].update(notices=[], review="missing-root-notice")
        self.path.write_text(json.dumps(self.report))
        with self.assertRaisesRegex(ValueError, "observed_modules"):
            self.verify()

    def test_reject_duplicate_keys_and_symlinks(self):
        self.path.write_text('{"abi":"other",' + self.path.read_text()[1:])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify()
        self.path.unlink()
        self.path.symlink_to(self.baseline)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
