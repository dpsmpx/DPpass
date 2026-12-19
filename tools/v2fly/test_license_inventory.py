#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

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
            report = {"schema": 1, "abi": "arm64-v8a", "worker_sha256": "a" * 64,
                      "review_status": "not-approved", "modules": [
                          {"module": "Go runtime", "notices": files, "review": "pending"},
                          {"module": "github.com/v2fly/v2ray-core/v5", "notices": [], "review": "missing-root-notice"},
                      ]}
            (out / "arm64-v8a.json").write_text(json.dumps(report))
            manifest = {"artifacts": {"arm64-v8a": {"sha256": "a" * 64}}}
            audit.verify_audit(out, manifest)
            path = next((out / "texts").iterdir())
            path.write_text("changed")
            with self.assertRaises(ValueError):
                audit.verify_audit(out, manifest)


if __name__ == "__main__":
    unittest.main()
