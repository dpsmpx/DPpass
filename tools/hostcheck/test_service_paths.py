"""Проверка допуска отчётов Robolectric путей подключения."""
import csv
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from check_service_paths import CASES, verify


class ServicePathsTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        with CASES.open(encoding="utf-8") as source:
            for row in csv.DictReader(source, delimiter="\t"):
                name = "com.dpsmpx.dppass.app.paths." + row["suite"]
                self.path = self.directory / f"TEST-{name}.xml"
                self.suite = ET.Element("testsuite", name=name, tests="1", failures="0", skipped="0", errors="0")
                self.case = ET.SubElement(self.suite, "testcase", classname=name, name=row["method"])
                self.save()

    def save(self):
        ET.ElementTree(self.suite).write(self.path)

    def test_complete(self):
        verify(self.directory)

    def test_missing(self):
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            verify(self.directory)

    def test_bad_case_despite_green_totals(self):
        for tag in ("failure", "error", "skipped"):
            with self.subTest(tag=tag):
                bad = ET.SubElement(self.case, tag)
                self.save()
                with self.assertRaises(ValueError):
                    verify(self.directory)
                self.case.remove(bad)

    def test_wrong_identity_or_totals(self):
        for element, key in ((self.suite, "name"), (self.case, "name"), (self.case, "classname"),
                             (self.suite, "tests"), (self.suite, "failures"), (self.suite, "skipped"), (self.suite, "errors")):
            with self.subTest(key=key):
                original = element.get(key)
                element.set(key, "2")
                self.save()
                with self.assertRaises(ValueError):
                    verify(self.directory)
                element.set(key, original)

    def test_duplicate(self):
        self.suite.append(self.case)
        self.suite.set("tests", "2")
        self.save()
        with self.assertRaises(ValueError):
            verify(self.directory)
