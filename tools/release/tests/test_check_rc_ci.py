import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_rc_ci as ci


class RcTest(unittest.TestCase):
    def test_only_exact_candidate_version_on_its_branch(self):
        gradle = 'versionCode = 179\nversionName = "0.9.2-rc.4"'
        ci.verify_version("refs/heads/release/dppass-v0.9.2-rc4", gradle)
        for ref, source in [(ci.REF, gradle.replace("179", "178")),
                            (ci.REF, gradle.replace("-rc.4", "")),
                            (ci.REF, gradle + "\nversionCode = 180"),
                            ("refs/heads/release/dppass-v0.9.2-rc3", gradle),
                            ("refs/heads/main", gradle)]:
            with self.assertRaises(ValueError):
                ci.verify_version(ref, source)

    def setUp(self):
        self.pr = dict(state="open", draft=False, base=dict(ref="main", sha="base", repo=dict(full_name=ci.REPO)),
                       head=dict(ref=ci.BRANCH, repo=dict(full_name=ci.REPO), sha="head"), merge_commit_sha="merge")
        self.merge = dict(commit=dict(tree=dict(sha="tree")), parents=[dict(sha="base"), dict(sha="head")])
        self.runs = [dict(id=i, path=path, head_branch=ci.BRANCH, head_sha="head", event="pull_request",
                          head_repository=dict(full_name=ci.REPO), pull_requests=[dict(number=200, base=dict(sha="base"), head=dict(sha="head"))],
                          conclusion="success", status="completed") for i, path in enumerate(sorted(ci.REQUIRED))]
        self.jobs = [dict(name=name, conclusion="success", status="completed") for name in ci.JOBS]

    def fetch(self, path):
        if path == "pulls/200":
            return self.pr
        if path == "commits/merge":
            return self.merge
        if path == "actions/runs?event=pull_request&head_sha=head&per_page=100":
            return dict(total_count=len(self.runs), workflow_runs=self.runs)
        self.assertEqual(path, f"actions/runs/{sorted(ci.REQUIRED).index(ci.FULL)}/jobs?per_page=100")
        return dict(total_count=len(self.jobs), jobs=self.jobs)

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

    def test_rejects_draft_and_wrong_base_repo(self):
        self.pr["draft"] = True
        with self.assertRaises(ValueError):
            ci.verify("head", "tree", self.fetch)
        self.pr["draft"] = False
        self.pr["base"]["repo"]["full_name"] = "another/repo"
        with self.assertRaises(ValueError):
            ci.verify("head", "tree", self.fetch)

    def test_rejects_wrong_pr_head_and_base_in_run(self):
        for side in ("base", "head"):
            with self.subTest(side=side):
                entry = self.runs[0]["pull_requests"][0][side]
                original = entry["sha"]
                entry["sha"] = "other"
                with self.assertRaises(ValueError):
                    ci.verify("head", "tree", self.fetch)
                entry["sha"] = original

    def test_rejects_partial_and_duplicate_job_list(self):
        def partial(path):
            result = self.fetch(path)
            if path.endswith("/jobs?per_page=100"):
                return {**result, "total_count": len(self.jobs) + 1}
            return result
        with self.assertRaises(ValueError):
            ci.verify("head", "tree", partial)
        self.jobs.append(dict(self.jobs[0]))
        with self.assertRaises(ValueError):
            ci.verify("head", "tree", self.fetch)

    def test_rejects_nonterminal_job_and_wrong_parents(self):
        self.jobs[0]["status"] = "in_progress"
        with self.assertRaises(ValueError):
            ci.verify("head", "tree", self.fetch)
        self.jobs[0]["status"] = "completed"
        self.merge["parents"].reverse()
        with self.assertRaises(ValueError):
            ci.verify("head", "tree", self.fetch)
