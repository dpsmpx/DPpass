import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_rc_ci as ci


class RcTest(unittest.TestCase):
    def test_only_exact_candidate_version_on_its_branch(self):
        gradle = 'versionCode = 178\nversionName = "0.9.2-rc.3"'
        ci.verify_version("refs/heads/release/dppass-v0.9.2-rc3", gradle)
        for ref, source in [(ci.REF, gradle.replace("178", "177")),
                            (ci.REF, gradle.replace("-rc.3", "")),
                            (ci.REF, gradle + "\nversionCode = 179"),
                            ("refs/heads/release/dppass-v0.9.2-rc2", gradle),
                            ("refs/heads/main", gradle)]:
            with self.assertRaises(ValueError):
                ci.verify_version(ref, source)

    def setUp(self):
        self.pr = dict(state="open", base=dict(ref="main", sha="base"),
                       head=dict(ref=ci.BRANCH, repo=dict(full_name=ci.REPO), sha="head"), merge_commit_sha="merge")
        self.merge = dict(commit=dict(tree=dict(sha="tree")), parents=[dict(sha="base"), dict(sha="head")])
        self.runs = [dict(id=i, path=path, head_branch=ci.BRANCH, head_sha="head", event="pull_request",
                          head_repository=dict(full_name=ci.REPO), pull_requests=[dict(number=200, base=dict(sha="base"))],
                          conclusion="success", status="completed") for i, path in enumerate(sorted(ci.REQUIRED))]
        self.jobs = [dict(name=name, conclusion="success") for name in ci.JOBS]

    def fetch(self, path):
        if path == "pulls/200":
            return self.pr
        if path == "commits/merge":
            return self.merge
        if path == "actions/runs?event=pull_request&head_sha=head&per_page=100":
            return dict(total_count=len(self.runs), workflow_runs=self.runs)
        self.assertEqual(path, f"actions/runs/{sorted(ci.REQUIRED).index(ci.FULL)}/jobs?per_page=100")
        return dict(jobs=self.jobs)

    def test_requires_exact_source_and_green_jobs(self):
        ci.verify("head", "tree", self.fetch)
        with self.assertRaises(ValueError):
            ci.verify("head", "changed", self.fetch)
        self.jobs[0]["conclusion"] = "skipped"
        with self.assertRaises(ValueError):
            ci.verify("head", "tree", self.fetch)

    def test_rejects_stale_unrelated_or_missing_run(self):
        for key, value in (("head_sha", "other"), ("event", "push"), ("pull_requests", []),
                           ("head_branch", "fork"), ("head_repository", dict(full_name="another/repo"))):
            with self.subTest(key=key):
                original = self.runs[0][key]
                self.runs[0][key] = value
                with self.assertRaises(ValueError):
                    ci.verify("head", "tree", self.fetch)
                self.runs[0][key] = original
        self.runs.pop()
        with self.assertRaises(ValueError):
            ci.verify("head", "tree", self.fetch)

    def test_latest_run_must_pass(self):
        self.runs.append({**self.runs[0], "id": 999, "conclusion": "failure"})
        with self.assertRaises(ValueError):
            ci.verify("head", "tree", self.fetch)
