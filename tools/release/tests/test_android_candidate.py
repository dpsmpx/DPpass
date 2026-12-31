import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import android_candidate as rc


class CandidateTest(unittest.TestCase):
    def setUp(self):
        self.data = {**rc.POLICY, "version": "0.9.2-rc.6", "versionCode": 181}
        self.candidate = rc.parse(json.dumps(self.data))

    def test_checked_in_sources(self):
        candidate = rc.verify_sources()
        self.assertEqual(candidate, rc.load())
        self.assertEqual("refs/heads/release/dppass-v0.9.2-rc6", self.candidate.ref)

    def test_next_version_needs_no_python_changes(self):
        following = rc.parse(json.dumps({**self.data, "version": "0.9.2-rc.7", "versionCode": 182}))
        self.assertEqual(following.ref, "refs/heads/release/dppass-v0.9.2-rc7")
        following.verify_gradle('versionCode = 182\nversionName = "0.9.2-rc.7"')

    def test_rejects_reuse_or_inconsistent_version(self):
        for version, code in (("0.9.2-rc.5", 180), ("0.9.2-rc.6", 180), ("0.9.2-rc.6", 181.0),
                              ("0.9.2", 181), ("0.9.2-rc.06", 181), ("0.9.2-rc.7", 181)):
            with self.subTest(version=version, code=code), self.assertRaises(ValueError):
                rc.parse(json.dumps({**self.data, "version": version, "versionCode": code}))

    def test_policy_is_not_selectable_by_input(self):
        for field, value in (("abi", "x86_64"), ("applicationId", "other"), ("publication", "stable"),
                             ("channel", "stable"), ("variant", "personalvpn"), ("signingPolicy", "other"),
                             ("platform", "windows"), ("archiveVersions", [True, 2, 3, 4, 5, 6]),
                             ("configVersion", 12), ("native", []), ("repository", "foreign")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rc.parse(json.dumps({**self.data, field: value}))

    def test_duplicate_or_missing_fields(self):
        for key in self.data:
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    rc.parse(json.dumps({k: v for k, v in self.data.items() if k != key}))
                with self.assertRaises(ValueError):
                    rc.parse('{"' + key + '":null,' + json.dumps(self.data)[1:])

    def test_requires_previous_rc_even_if_unpublished(self):
        def previous(code=180, version="0.9.2-rc.5"):
            text = f'versionCode = {code}\nversionName = "{version}"'
            return dict(type="file", encoding="base64", content=base64.b64encode(text.encode()).decode())

        def fetch(path):
            self.assertEqual(path, "contents/app/build.gradle.kts?ref=refs/heads/release/dppass-v0.9.2-rc5")
            return previous()
        self.candidate.verify_previous(fetch)
        for item in ({}, previous(181), previous(179), previous(version="0.9.2-rc.4"),
                     dict(previous(), content="!"), dict(previous(), type="symlink")):
            with self.assertRaises(ValueError):
                self.candidate.verify_previous(lambda _: item)

    def test_new_branch_only(self):
        sha = "a" * 40
        event = dict(created=True, deleted=False, forced=False, before="0" * 40, after=sha, ref=self.candidate.ref)
        self.candidate.verify_creation(event, sha)
        for key, value in (("created", False), ("deleted", True), ("forced", True),
                           ("before", sha), ("after", "b" * 40), ("ref", "refs/heads/main")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.candidate.verify_creation({**event, key: value}, sha)

    def test_ref_must_not_move(self):
        sha = "f" * 40
        entry = {"ref": self.candidate.ref, "object": {"type": "commit", "sha": sha}}
        self.candidate.verify_head(lambda _: entry, sha)
        for field, value in (("type", "tag"), ("sha", "e" * 40)):
            with self.assertRaises(ValueError):
                self.candidate.verify_head(lambda _: {**entry, "object": {**entry["object"], field: value}}, sha)

    def test_workflow_drift(self):
        candidate = rc.load()
        source = (rc.ROOT / ".github/workflows/alpine-android.yml").read_text(encoding="utf-8")
        for marker in (candidate.ref, "args=(--skip-build --abis arm64-v8a)",
                       "--mode prerelease --out build/unified-update", "DPPASS_ALLOW_EQUAL_UPGRADE:",
                       f"        if: github.ref == '{candidate.ref}'",
                       f"    if: github.ref != '{candidate.ref}' &&"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                rc.verify_workflow(candidate, source.replace(marker, "changed", 1))

    def test_format_drift(self):
        config = "const val CURRENT_VERSION: Int = 11"
        archive = "\n".join(f"private const val VERSION_WITH_X = {n}" for n in range(1, 7))
        rc.verify_formats(config, archive)
        with self.assertRaises(ValueError):
            rc.verify_formats(config.replace("11", "12"), archive)
        with self.assertRaises(ValueError):
            rc.verify_formats(config, archive.replace(" = 5", " = 7"))
