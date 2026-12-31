import contextlib
import io
import os
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest

import read_dpts_archive as a
from device_artifact_digest import read_bounded_file

ID = "00000000-0000-0000-0000-000000000001"
OTHER = "00000000-0000-0000-0000-000000000002"


def record(ident=ID, report=b"report", matrix=b"", timestamp=123):
    return (f"\n=== RECORD {ident} saved_epoch_ms={timestamp} ===\n"
            f"report_utf8_bytes={len(report)}\n").encode() + report + (
            f"\ncsv_utf8_bytes={len(matrix)}\n").encode() + matrix + b"\n=== END RECORD ===\n"


def bundle(*records, damaged=0, blocked=0):
    return a.HEADER + f"records={len(records)} damaged={damaged} blocked={blocked}\n".encode() + a.NOTICE + b"".join(records)


class ArchiveReaderTest(unittest.TestCase):
    def test_exact_unicode_and_crlf_and_embedded_markers(self):
        report = "Проверка — тест\n=== END RECORD ===\n".encode()
        matrix = b"format,run_state,interruption,network,host,\r\ndpts1,complete\r\n"
        raw = bundle(record(report=report, matrix=matrix), record(OTHER), damaged=1, blocked=1)
        result = a.parse(raw)
        self.assertEqual(a.extract(result, ID, "report"), report)
        self.assertEqual(a.extract(result, ID, "csv"), matrix)
        self.assertEqual(result.damaged, 1)
        self.assertEqual(result.blocked, 1)
        self.assertIn("dpts1", a.describe(result))
        self.assertNotIn("Проверка", a.describe(result))

    def test_missing_csv_and_unknown_record(self):
        archive = a.parse(bundle(record()))
        for ident, kind in [(ID, "csv"), (OTHER, "report"), (ID, "other")]:
            with self.assertRaises(ValueError):
                a.extract(archive, ident, kind)

    def test_schema_hint_not_evidence(self):
        archive = a.parse(bundle(record(matrix=b"format,suite,run_state,interruption,budget_ms,\n")))
        self.assertIn("dpts_local1", a.describe(archive))
        self.assertIn("not live evidence", a.describe(archive))

    def test_rejects_bad_counts_and_duplicates(self):
        for raw in (bundle(), bundle(record(), damaged=20), bundle(record(), record()),
                    bundle(record()).replace(b"records=1", b"records=2"),
                    bundle(record()).replace(b"records=1", b"records=01")):
            with self.assertRaises(ValueError):
                a.parse(raw)

    def test_rejects_invalid_lengths_and_delimiters(self):
        good = bundle(record())
        for raw in (good[:-1], good + b"x", good.replace(b"report_utf8_bytes=6", b"report_utf8_bytes=5"),
                    good.replace(b"report_utf8_bytes=6", b"report_utf8_bytes=999999"),
                    good.replace(b"csv_utf8_bytes=0", b"csv_utf8_bytes=-1"),
                    good.replace(b"=== END RECORD ===", b"=== OTHER ===")):
            with self.assertRaises(ValueError):
                a.parse(raw)

    def test_rejects_bad_identity_time_encoding_and_blank_report(self):
        for raw in (bundle(record(ident="../bad")), bundle(record(timestamp=0)),
                    bundle(record(timestamp=9223372036854775808)), bundle(record(report=b"\xff")),
                    bundle(record(matrix=b"\xff")), bundle(record(report=b"   "))):
            with self.assertRaises(ValueError):
                a.parse(raw)

    def test_field_and_archive_budget(self):
        full = b"x" * a.MAX_FIELD_BYTES
        self.assertEqual(a.parse(bundle(record(report=full, matrix=full))).records[0].csv, full)
        with self.assertRaises(ValueError):
            a.parse(bundle(record(report=full + b"x")))
        with self.assertRaises(ValueError):
            a.parse(b"x" * (a.MAX_ARCHIVE_BYTES + 1))

    def test_bounded_file_rejects_nonregular_empty_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            path = directory / "archive.txt"
            path.write_bytes(b"1234")
            self.assertEqual(b"1234", read_bounded_file(path, 4))
            with self.assertRaises(ValueError):
                read_bounded_file(path, 3)
            path.write_bytes(b"")
            with self.assertRaises(ValueError):
                read_bounded_file(path, 4)
            with self.assertRaises((ValueError, OSError)):
                read_bounded_file(directory, 4)

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "requires POSIX FIFO")
    def test_fifo_is_rejected_without_waiting_for_a_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "not-a-regular-file"
            os.mkfifo(path)
            with self.assertRaises(ValueError):
                a.load(path)

    def test_changed_file_metadata_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "archive.txt"
            path.write_bytes(bundle(record()))
            real = path.stat()
            changed = SimpleNamespace(st_dev=real.st_dev, st_ino=real.st_ino,
                                      st_size=real.st_size, st_mtime_ns=real.st_mtime_ns + 1,
                                      st_ctime_ns=real.st_ctime_ns)
            with patch("device_artifact_digest.os.stat", return_value=changed):
                with self.assertRaisesRegex(ValueError, "changed"):
                    a.load(path)

    def test_cli_lists_without_exposing_contents_and_rejects_missing_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "archive.txt"
            path.write_bytes(bundle(record(report=b"private example")))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(a.main([str(path)]), 0)
            self.assertIn(ID, out.getvalue())
            self.assertNotIn("private example", out.getvalue())
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(a.main([str(path), "--record", ID, "--field", "csv"]), 2)


if __name__ == "__main__":
    unittest.main()
