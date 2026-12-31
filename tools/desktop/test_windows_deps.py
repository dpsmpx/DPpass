"""Offline regression tests for verified Windows downloads."""
import hashlib
import io
import os
import tempfile
import unittest
from unittest.mock import patch

import windows_deps


class WindowsDepsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        data = b"expected archive"
        self.data = data
        for mock in (
            patch.object(windows_deps, "DOWNLOADS", self.temp.name),
            patch.object(windows_deps, "versions", return_value={"wintun": "0.14.1"}),
            patch.object(windows_deps, "recorded_sha", return_value=hashlib.sha256(data).hexdigest()),
            patch.object(windows_deps.time, "sleep"),
        ):
            mock.start()
            self.addCleanup(mock.stop)

    def test_timeout_retry_and_cache(self):
        with patch.object(windows_deps.urllib.request, "urlopen", side_effect=[TimeoutError(), io.BytesIO(self.data)]) as fetch:
            path = windows_deps.fetch("wintun")
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(fetch.call_args_list[0].args[0], "https://www.wintun.net/builds/wintun-0.14.1.zip")
            self.assertEqual(fetch.call_args_list[1].args[0], "https://pkgs.netbird.io/wintun/wintun-0.14.1.zip")
            self.assertEqual(windows_deps.fetch("wintun"), path)
            self.assertEqual(fetch.call_count, 2)
        self.assertEqual(os.listdir(self.temp.name), ["wintun-0.14.1.zip"])

    def test_bad_download_fails_without_retry(self):
        with patch.object(windows_deps.urllib.request, "urlopen", return_value=io.BytesIO(b"wrong")) as fetch:
            with self.assertRaises(RuntimeError):
                windows_deps.fetch("wintun")
            self.assertEqual(fetch.call_count, 1)
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_bad_mirror_fails_closed(self):
        with patch.object(windows_deps.urllib.request, "urlopen", side_effect=[TimeoutError(), io.BytesIO(b"wrong")]) as fetch:
            with self.assertRaises(RuntimeError):
                windows_deps.fetch("wintun")
            self.assertEqual(fetch.call_count, 2)
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_bad_cache_fails_closed(self):
        path = os.path.join(self.temp.name, "wintun-0.14.1.zip")
        with open(path, "wb") as out:
            out.write(b"wrong")
        with patch.object(windows_deps.urllib.request, "urlopen") as fetch:
            with self.assertRaises(RuntimeError):
                windows_deps.fetch("wintun")
            fetch.assert_not_called()
        self.assertFalse(os.path.exists(path))

    def test_exhausted_retries_leave_no_partial_file(self):
        with patch.object(windows_deps.urllib.request, "urlopen", side_effect=TimeoutError()) as fetch:
            with self.assertRaises(windows_deps.Missing):
                windows_deps.fetch("wintun")
            self.assertEqual(fetch.call_count, windows_deps.DOWNLOAD_ATTEMPTS)
        self.assertEqual(os.listdir(self.temp.name), [])


if __name__ == "__main__":
    unittest.main()
