import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_rc_ci as ci


class RcTest(unittest.TestCase):
    def test_only_exact_candidate_version_on_its_branch(self):
        candidate = ci.CANDIDATE
        gradle = f'versionCode = {candidate.code}\nversionName = "{candidate.version}"'
        ci.verify_version(candidate.ref, gradle)
        for ref, source in [(ci.REF, gradle.replace(str(candidate.code), str(candidate.code - 1))),
                            (ci.REF, gradle.replace(candidate.version, "0.9.2")),
                            (ci.REF, gradle + "\nversionCode = 181"),
                            (ci.REF, gradle + "\nversionName = other"),
                            ("refs/heads/release/dppass-v0.9.2-rc5", gradle),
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


class CleanCheckoutTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.git("init", "--quiet")
        self.wrapper = self.root / "gradle-wrapper.properties"
        self.wrapper.write_text("distributionUrl=https://services.gradle.org/distributions/example.zip\n")
        (self.root / ".gitignore").write_text("build/\n")
        self.git("add", ".")
        self.git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-qm", "fixture")
        self.sha = self.git("rev-parse", "HEAD")

    def git(self, *args):
        import subprocess
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def test_ignored_build_output_preserves_tree(self):
        (self.root / "build").mkdir()
        (self.root / "build" / "output").write_text("generated")
        self.assertEqual(ci.clean_checkout(self.sha, self.root), self.git("rev-parse", "HEAD^{tree}"))

    def test_wrapper_rewrite_rejected_and_preserved(self):
        self.wrapper.write_text(self.wrapper.read_text().replace("services.", "downloads."))
        with self.assertRaises(ValueError):
            ci.clean_checkout(self.sha, self.root)
        self.assertIn("downloads.", self.wrapper.read_text())

    def test_staged_deletion(self):
        self.git("rm", "-q", self.wrapper.name)
        with self.assertRaises(ValueError):
            ci.clean_checkout(self.sha, self.root)

    def test_untracked_even_if_hidden_by_user_config(self):
        self.git("config", "status.showUntrackedFiles", "no")
        (self.root / "private-name").write_text("private-content")
        with self.assertRaisesRegex(ValueError, "^dirty release checkout$"):
            ci.clean_checkout(self.sha, self.root)

    def test_wrong_and_short_sha(self):
        for value in ("0" * 40, self.sha[:7], ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ci.clean_checkout(value, self.root)

    def test_bundle_exact_version(self):
        candidate = ci.CANDIDATE
        valid = f"{candidate.code}\n{candidate.version}\n".encode()
        ci.verify_bundle_version(valid)
        for value in (b"180\n0.9.2-rc.5\n", b"181\n0.9.2-rc.4\n", b"181\n0.9.2\n",
                      valid + b"extra\n", valid.rstrip(), b""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ci.verify_bundle_version(value)
