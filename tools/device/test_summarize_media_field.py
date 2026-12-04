import contextlib
from itertools import product
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from read_dpts_archive import parse as parse_archive
from summarize_dpts_csv import HEADER
from summarize_media_field import InputError, main, parse, render, select_matrices, template
from test_read_dpts_archive import ID, OTHER, bundle, record
from test_summarize_dpts_csv import export, row

THIRD = "00000000-0000-4000-8000-000000000003"


def field_log():
    doc = template(legacy=True)
    doc["context"] = dict(network="mobile", private_dns="automatic", stable="yes", zapret2_quic_to_tcp="off")
    doc["runs"][0]["observations"].update(google_page="pass", youtube_feed="fail", music_audio_start="fail")
    doc["runs"][1]["observations"].update(google_page="pass", youtube_feed="inconclusive", music_audio_start="fail")
    doc["runs"][2]["observations"].update(
        google_page="fail", youtube_feed="pass", music_audio_start="pass", music_audio_30s="pass",
    )
    return doc


def parsed(doc):
    return parse(json.dumps(doc).encode())


def matrix_rows(host="www.youtube.com", network="MOBILE"):
    probe_groups = (("https", ("h1", "h2")), ("tls", ("tls12", "tls13")))
    rows = []
    for phase, protocols in probe_groups:
        for ip, repeat, protocol, method in product(range(2), (1, 2), protocols, ("plain", "tlsrec-split")):
            http = phase == "https" and host != "youtubei.googleapis.com"
            rows.append(row(
                host=host, network=network, step=str(len(rows)), phase=phase, protocol=protocol, method=method,
                ip_index=str(ip), attempt=str(repeat), dns_answers="2",
                bounded_http_success=str(http).lower(),
                content_verified=str(http and host == "www.youtube.com").lower(),
            ))
    return rows


class MediaFieldReportTest(unittest.TestCase):
    def test_blank_template_has_no_recorded_results(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(main(["template", "--legacy"]), 0)
        session = parse(stdout.getvalue().encode())
        text = render(session, {})
        self.assertIn("| YouTube new video start | Not run | Not run | Not run |", text)
        self.assertIn("| Decisive observations | 0/9 | 0/9 | 0/9 |", text)
        self.assertIn("Paired counts require confirmation", text)
        self.assertIn("| YouTube API | No selected record | — |", text)

    def test_current_template_and_all_six_pairs(self):
        doc = template()
        self.assertEqual(doc["format"], "dppass_media_field_v2")
        self.assertEqual([r["mode"] for r in doc["runs"]], ["direct", "vpn_auto", "root_auto", "subscription"])
        doc["context"].update(network="mobile", private_dns="off", stable="yes", vpn_auto_quic_to_tcp="off")
        for run in doc["runs"]:
            run["observations"]["google_page"] = "pass"
        text = render(parsed(doc), {})
        self.assertIn("| DPpass off | ROOT Socket AUTO | 1/9 | 0 | 0 | 1 |", text)
        self.assertIn("| ROOT Socket AUTO | Subscription VPN | 1/9 | 0 | 0 | 1 |", text)
        self.assertEqual(text.count(" | 1/9 | 0 | 0 | 1 |"), 6)
        doc["runs"][2]["mode"] = "byedpi_vpn"
        with self.assertRaises(InputError):
            parsed(doc)

    def test_manual_observations_and_pairs_keep_missing_data_separate(self):
        doc = field_log()
        doc["runs"] = [doc["runs"][0], doc["runs"][2], doc["runs"][1]]
        text = render(parsed(doc), {})
        self.assertIn("| Check | DPpass off | ByeDPI VpnService | Zapret2 VpnService |", text)
        self.assertIn("| YouTube feed refresh | Failed | Passed | Inconclusive |", text)
        self.assertIn("| DPpass off | Zapret2 VpnService | 2/9 | 0 | 0 | 2 |", text)
        self.assertIn("| DPpass off | ByeDPI VpnService | 3/9 | 2 | 1 | 0 |", text)
        self.assertIn("| Zapret2 VpnService | ByeDPI VpnService | 2/9 | 1 | 1 | 0 |", text)
        self.assertIn("| YouTube Music audio for 30 seconds | Not run | Passed | Not run |", text)

    def test_pairing_requires_known_relevant_context(self):
        for change in (dict(stable="no"), dict(network="unknown"), dict(private_dns="unknown")):
            doc = field_log()
            doc["context"].update(change)
            text = render(parsed(doc), {})
            self.assertIn("Paired counts require confirmation", text)
            self.assertNotIn("Failed → Passed", text)
        doc = field_log()
        doc["context"]["zapret2_quic_to_tcp"] = "unknown"
        text = render(parsed(doc), {})
        self.assertIn("| DPpass off | Zapret2 VpnService | — | — | — | — |", text)
        self.assertIn("| DPpass off | ByeDPI VpnService | 3/9 | 2 | 1 | 0 |", text)
        self.assertIn("Pairs involving Zapret2 require its QUIC to TCP setting.", text)

    def test_checks_without_decisive_pairs_use_dashes(self):
        doc = field_log()
        for run in doc["runs"]:
            run["observations"] = dict.fromkeys(run["observations"], "inconclusive")
        text = render(parsed(doc), {})
        self.assertIn("| DPpass off | Zapret2 VpnService | 0/9 | — | — | — |", text)

    def test_rejects_malformed_and_unbounded_json(self):
        data = (
            b'{"format":"dppass_media_field_v1","format":"dppass_media_field_v1"}',
            b"[" * 16_000,
            b" " * (16 * 1024 + 1),
            b"\xff",
            b"{}",
        )
        for raw in data:
            with self.subTest(raw=raw[:64]), self.assertRaises(InputError):
                parse(raw)

    def test_rejects_unknown_fields_values_and_duplicate_modes(self):
        invalid = []
        doc = field_log()
        doc["context"]["unrecognized"] = "private data"
        invalid.append(doc)
        doc = field_log()
        doc["runs"][0]["observations"]["google_page"] = ["pass"]
        invalid.append(doc)
        doc = field_log()
        doc["runs"][1]["mode"] = "direct"
        invalid.append(doc)
        doc = field_log()
        del doc["runs"][0]["observations"]["youtube_feed"]
        invalid.append(doc)
        for doc in invalid:
            with self.assertRaises(InputError):
                parsed(doc)

    def test_followup_requires_a_positive_start(self):
        for followup in ("youtube_video_30s", "youtube_seek", "music_audio_30s"):
            for outcome in ("pass", "fail"):
                doc = template(legacy=True)
                doc["runs"][0]["observations"][followup] = outcome
                with self.assertRaisesRegex(InputError, "requires a recorded successful start"):
                    parsed(doc)

    def test_archive_joins_public_endpoints_and_keeps_transport_separate(self):
        api = export(*matrix_rows("youtubei.googleapis.com")).encode()
        web = export(*matrix_rows()).encode()
        archive = parse_archive(bundle(
            record(ID, report=b"private-report-text", matrix=api),
            record(OTHER, matrix=web),
        ))
        doc = template(legacy=True)
        doc["context"]["network"] = "mobile"
        session = parsed(doc)
        result = render(session, select_matrices(archive, [ID, OTHER], session.network))
        self.assertIn("| YouTube web | complete | 32/32 | 32/32 | 32/32 | 16/32 | 16/32 |", result)
        self.assertIn("| YouTube API | complete | 32/32 | 32/32 | 32/32 | 0/32 | 0/32 |", result)
        self.assertIn("| YouTube Music web | No selected record | — |", result)
        self.assertIn("| YouTube new video start | Not run | Not run | Not run |", result)
        for private in (ID, OTHER, "private-report-text", "abcdef12", "www.youtube.com", "youtubei.googleapis.com"):
            self.assertNotIn(private, result)

    def test_partial_matrix_retains_the_original_denominator(self):
        rows = matrix_rows("music.youtube.com")
        for index, fields in enumerate(rows):
            fields.update(run_state="interrupted", interruption="user_stop")
            if index:
                fields.update(binding="missing", **dict.fromkeys(HEADER[15:], ""))
        archive = parse_archive(bundle(record(matrix=export(*rows).encode())))
        result = render(parsed(field_log()), select_matrices(archive, [ID], "mobile"))
        self.assertIn("| YouTube Music web | interrupted | 1/32 | 1/32 | 1/32 | 1/32 | 0/32 |", result)
        self.assertIn("YouTube Music web · TLS/QUIC stages among matched rows · tls_verified=1", result)

    def test_wrong_order_host_timeout_and_mismatched_network_rejected(self):
        reordered = matrix_rows()
        reordered[0], reordered[1] = reordered[1], reordered[0]
        reordered[0]["step"], reordered[1]["step"] = "0", "1"
        changed_timeout = matrix_rows()
        changed_timeout[0]["timeout_ms"] = "6000"
        for rows, network in ((reordered, "mobile"), (changed_timeout, "mobile"),
                              (matrix_rows("example.com"), "mobile"), (matrix_rows(), "wifi"),
                              (matrix_rows(), "unknown")):
            archive = parse_archive(bundle(record(matrix=export(*rows).encode())))
            with self.assertRaises(InputError):
                select_matrices(archive, [ID], network)

    def test_unavailable_fields_and_repeated_selections_rejected(self):
        archive = parse_archive(bundle(
            record(ID, matrix=export(*matrix_rows()).encode()),
            record(OTHER, matrix=export(*matrix_rows()).encode()),
            record(THIRD),
        ))
        for ids in ([], [ID, ID], [ID, OTHER], [THIRD], [THIRD[:-2] + "ff"]):
            with self.assertRaises(InputError):
                select_matrices(archive, ids, "mobile")

    def test_cli_builds_report_and_fails_closed_without_echoing_file_paths(self):
        command = [sys.executable, str(Path(__file__).with_name("summarize_media_field.py")), "report"]
        with tempfile.TemporaryDirectory() as directory:
            field_path = Path(directory) / "field-session.json"
            field_path.write_text(json.dumps(field_log()), encoding="utf-8")
            archive_path = Path(directory) / "archive-private-path.txt"
            archive_path.write_bytes(bundle(
                record(ID, matrix=export(*matrix_rows()).encode()),
                record(OTHER, matrix=export(*matrix_rows("music.youtube.com")).encode()),
                record(THIRD, matrix=export(*matrix_rows("youtubei.googleapis.com")).encode()),
            ))
            inputs = command + [str(field_path), "--archive", str(archive_path)]
            success = subprocess.run(
                inputs + ["--matrix", THIRD, "--matrix", OTHER, "--matrix", ID],
                capture_output=True, encoding="utf-8", timeout=10, check=True,
            )
            self.assertIn("| YouTube web | complete | 32/32 |", success.stdout)
            self.assertIn("| YouTube Music web | complete | 32/32 |", success.stdout)
            self.assertIn("| YouTube API | complete | 32/32 |", success.stdout)
            self.assertNotIn(str(archive_path), success.stdout)
            self.assertNotIn(ID, success.stdout)
            unknown = THIRD[:-2] + "ff"
            bad = subprocess.run(inputs + ["--matrix", unknown],
                                 capture_output=True, encoding="utf-8", timeout=10, check=False)
            self.assertEqual(bad.returncode, 2)
            self.assertEqual(bad.stdout, "")
            self.assertNotIn(str(archive_path), bad.stderr)
            self.assertNotIn(unknown, bad.stderr)


if __name__ == "__main__":
    unittest.main()
