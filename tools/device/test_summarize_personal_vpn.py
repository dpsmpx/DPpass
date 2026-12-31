import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from summarize_personal_vpn import GO, JVM, summarize

class AcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.go = self.root / "go.jsonl"
        self.suites = {}
        for module, cls, method in JVM.values():
            directory = self.root / module / "build/test-results/test"
            directory.mkdir(parents=True, exist_ok=True)
            full = "com.dpsmpx.dppass." + module + "." + cls
            path = directory / ("TEST-" + full + ".xml")
            suite = self.suites.setdefault(path, ET.Element("testsuite"))
            ET.SubElement(suite, "testcase", classname=full, name=method + "()")
        for path, suite in self.suites.items():
            if path.name.endswith(".RelayTlsServerTest.xml"):
                ET.SubElement(suite, "system-out").text = (
                    "SECRET=do-not-export\n"
                    "CLI_WIREGUARD RELAY_METRICS tcp_connect_echo_ms=50 udp_echo_ms=20 dns_ms=30 forwarded=12 handshakes=8\n"
                    "CLI_WIREGUARD_PERSISTENT RELAY_METRICS tcp_connect_echo_ms=30 udp_echo_ms=10 dns_ms=12 forwarded=12 handshakes=2\n")
        self.save()
        events = [{"Test": name, "Action": "pass"} for name in GO.values()]
        events += [{"Test": GO["direct_relay_direct"], "Action": "output",
                    "Output": "dual_test.go:42: DUAL_UDP_METRIC phase=" + phase + " elapsed_ms=15\n"}
                   for phase in ("direct_initial", "local_bridge", "direct_return")]
        self.go.write_text("\n".join(map(json.dumps, events)))

    def save(self):
        for path, suite in self.suites.items():
            ET.ElementTree(suite).write(path, encoding="utf-8")

    def test_complete_report_is_not_release_approval(self):
        report = summarize(self.root, self.go)
        self.assertTrue(report["host_pass"])
        self.assertFalse(report["release_ready"])
        self.assertEqual(10, report["relay_https_ms"]["persistent"]["udp"])
        self.assertNotIn("do-not-export", json.dumps(report))

    def test_missing_skipped_failed_or_duplicate_is_not_pass(self):
        self.go.unlink()
        self.assertFalse(summarize(self.root, self.go)["host_pass"])
        path, suite = next(iter(self.suites.items()))
        first = suite.find("testcase")
        ET.SubElement(first, "skipped")
        self.save()
        self.assertIn("SKIP", summarize(self.root, self.go)["checks"].values())
        ET.SubElement(first, "failure")
        self.save()
        self.assertIn("FAIL", summarize(self.root, self.go)["checks"].values())
        suite.append(first)
        self.save()
        self.assertIn("AMBIGUOUS", summarize(self.root, self.go)["checks"].values())

if __name__ == "__main__":
    unittest.main()
