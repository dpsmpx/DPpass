import io
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import github_read as github


@patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "GH_TOKEN": "fixture"}, clear=True)
class ReadTest(unittest.TestCase):
    path = "repos/dpsmpx/DPpass/releases?per_page=100"

    @patch("github_read.subprocess.check_output", side_effect=AssertionError)
    @patch("github_read.build_opener")
    def test_api_uses_only_https_get_and_preserves_query(self, opener, cli):
        response = io.BytesIO(b'[{"id":123}]')
        response.status = 200
        call = opener.return_value.open
        call.return_value = response
        self.assertEqual(github.api(self.path), [{"id": 123}])
        request = call.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.github.com/" + self.path)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.get_header("Authorization"), "Bearer fixture")
        self.assertTrue(response.closed)
        opener.assert_called_once_with(github._NoRedirect)
        self.assertIsNone(github._NoRedirect().redirect_request(request, None, 302, "", {}, "https://example.org"))

    @patch("github_read.build_opener")
    def test_refuse_errors_without_printing_secrets(self, opener):
        for status, body in [(206, b"[]"), (200, b"fixture"), (200, b"")]:
            response = io.BytesIO(body)
            response.status = status
            opener.return_value.open.return_value = response
            with self.assertRaises(ValueError) as error:
                github.api(self.path)
            self.assertNotIn("fixture", str(error.exception))
        for failure in (TimeoutError("fixture"), HTTPError("url", 403, "fixture", {}, None)):
            opener.return_value.open.side_effect = failure
            with self.assertRaises(ValueError) as error:
                github.api(self.path)
            self.assertNotIn("fixture", str(error.exception))

    @patch("github_read.build_opener", side_effect=AssertionError)
    @patch("github_read.subprocess.check_output", side_effect=AssertionError)
    def test_ci_requires_token_and_relative_path(self, cli, opener):
        for path in ["https://example.org", "//example.org", "repos/test\n"]:
            with self.assertRaises(ValueError):
                github.api(path)
        del os.environ["GH_TOKEN"]
        with self.assertRaises(ValueError):
            github.api(self.path)

    @patch("github_read.subprocess.check_output", return_value=b"[]")
    def test_existing_local_gh_login(self, cli):
        os.environ.clear()
        self.assertEqual(github.api(self.path), [])
        cli.assert_called_once_with(["gh", "api", "--hostname", "github.com", self.path])
