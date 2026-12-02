import csv
import io
import unittest

from summarize_dpts_csv import HEADER, parse, counts, compare, render


def row(**overrides):
    fields = dict(zip(HEADER, ["dpts1", "complete", "", "WIFI", "www.youtube.com",
                               "abcdef12", "1", "0", "https", "h1", "plain", "0",
                               "1", "5000", "matched", "ok", "tls_verified", "http/1.1",
                               "200", "256", "30", "0", "0", "true", "true", "true", "true"]))
    fields.update(overrides)
    return fields


def export(*rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=HEADER)
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


class MatrixComparisonTest(unittest.TestCase):
    def test_complete_comparison(self):
        a = parse(export(row()))
        b = parse(export(row(handshake_verified="true", transport_verified="false",
                             bounded_http_success="false", content_verified="false")))
        self.assertEqual((1, 1, 1, 1, 1, 1), counts(a.rows))
        self.assertEqual([(("https", "h1", "plain"), 1, (0, -1, -1, -1))], compare(a, b)[0])
        self.assertNotIn("abcdef12", render([a, b]))
        self.assertNotIn("www.youtube.com", render([a, b]))

    def test_missing_preserves_denominator_and_refuses_delta(self):
        fields = {k: "" for k in HEADER[15:]}
        a = parse(export(row(run_state="interrupted", interruption="user_stop"),
                         row(run_state="interrupted", interruption="user_stop", step="1",
                             protocol="h2", binding="missing", **fields)))
        self.assertEqual((2, 1, 1, 1, 1, 1), counts(a.rows))
        self.assertIsNone(compare(a, a)[0])
        self.assertIn("0/1 | — | —", render([a]))

    def test_context_and_plan_must_match(self):
        a = parse(export(row()))
        for different in (row(network="MOBILE"), row(dns_fingerprint="12345678"),
                          row(timeout_ms="6000"), row(method="split"), row(network="")):
            self.assertIsNone(compare(a, parse(export(different)))[0])

    def test_local_csv_and_empty_rejected(self):
        for text in ("format,suite\n" "dpts_local1,TLS\n", export(), ""):
            with self.assertRaises(ValueError):
                parse(text)

    def test_rejects_mixed_duplicate_or_out_of_order_rows(self):
        for second in (row(step="1", network="MOBILE"), row(step="1"), row(step="2", protocol="h2")):
            with self.assertRaises(ValueError):
                parse(export(row(), second))

    def test_rejects_fabricated_missing_measurement_and_bad_flags(self):
        for bad in (row(binding="missing"), row(transport_verified="false"),
                    row(handshake_verified="unknown"), row(dns_fingerprint=""),
                    row(elapsed_ms="-1"), row(method="=formula")):
            with self.assertRaises(ValueError):
                parse(export(bad))

    def test_api_control_never_becomes_content(self):
        with self.assertRaises(ValueError):
            parse(export(row(host="youtubei.googleapis.com")))
        a = parse(export(row(host="youtubei.googleapis.com", bounded_http_success="false",
                             content_verified="false")))
        self.assertEqual((1, 1, 1, 1, 0, 0), counts(a.rows))

    def test_byte_budget(self):
        with self.assertRaises(ValueError):
            parse("x" * (128 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
