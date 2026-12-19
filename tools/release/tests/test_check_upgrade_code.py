import base64
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_upgrade_code as upgrade


def release(identity, tag="v0.9.2-rc.3", draft=False):
    return {"id": identity, "tag_name": tag, "draft": draft, "assets": []}


class UpgradeCodeTest(unittest.TestCase):
    def test_exact_literal_version(self):
        self.assertEqual(upgrade.version_code("versionCode = 179"), 179)
        for source in ("versionCode = 0", "versionCode = 2147483648", "versionCode = x",
                       "versionCode = 179\nversionCode = 180", ""):
            with self.subTest(source=source), self.assertRaises(ValueError):
                upgrade.version_code(source)

    def test_public_candidate_tags_only(self):
        self.assertTrue(upgrade.update_candidate(release(1)))
        self.assertFalse(upgrade.update_candidate(release(2, draft=True)))
        self.assertFalse(upgrade.update_candidate(release(3, tag="experimental")))
        alpine = release(4, tag="zapret2-alpine-123456abcdef")
        self.assertFalse(upgrade.update_candidate(alpine))
        alpine["assets"] = [{"name": "example-release-signed.apk"}]
        self.assertTrue(upgrade.update_candidate(alpine))

    def test_maximum_code_on_later_page(self):
        first = [release(1, tag="v0.9.1")] + [release(i, draft=True) for i in range(2, 101)]
        last = [release(101)]
        def fetch(path):
            if path.endswith("page=1"):
                return first
            if path.endswith("page=2"):
                return last
            code = 178 if path.endswith("v0.9.2-rc.3") else 175
            return {"content": base64.b64encode(f"versionCode = {code}".encode()).decode()}
        with patch.object(upgrade, "api", side_effect=fetch) as mock:
            self.assertEqual(upgrade.latest_published_alpha("dpsmpx/DPpass"), (178, "v0.9.2-rc.3"))
            self.assertEqual(mock.call_count, 4)

    def test_duplicate_page_is_not_silently_accepted(self):
        batch = [release(i, draft=True) for i in range(100)]
        with patch.object(upgrade, "api", return_value=batch), self.assertRaises(ValueError):
            list(upgrade.published_releases("dpsmpx/DPpass"))

    def test_incomplete_and_invalid_inventory_fails_closed(self):
        batch = [release(i, draft=True) for i in range(100)]
        with patch.object(upgrade, "RELEASE_PAGE_LIMIT", 1), patch.object(upgrade, "api", return_value=batch):
            with self.assertRaises(ValueError):
                list(upgrade.published_releases("dpsmpx/DPpass"))
        for raw in ({}, [release(1, draft=True)]):
            with patch.object(upgrade, "api", return_value=raw), self.assertRaises(ValueError):
                upgrade.latest_published_alpha("dpsmpx/DPpass")
