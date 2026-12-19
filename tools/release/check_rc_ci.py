"""Allow only an RC test build from the exact integration PR tested by Actions."""
import json
import os
import re
import subprocess
from pathlib import Path

from android_candidate import load, require, verify_sources
from github_read import api as read_api

REPO = "dpsmpx/DPpass"
BRANCH = "integration/dppass-debt-release-20261208"
CANDIDATE = load()
REF = CANDIDATE.ref
FULL = ".github/workflows/zapret2-auto-regression.yml"
REQUIRED = {FULL} | {f".github/workflows/{name}.yml" for name in (
    "android-portable-model", "byedpi-quality", "desktop-subscription", "device-resources",
    "dpts-workspace", "expiry-reminders", "storage-recovery", "storage-regression", "subscription-fetch",
)}
JOBS = {"full-hostcheck", "go-regression", "portable-windows", "v2fly-android-candidates"}


def api(path):
    return read_api(f"repos/{REPO}/{path}")


def verify(sha, tree, fetch=api):
    pr = fetch("pulls/200")
    require(pr["state"] == "open" and pr["draft"] is False and pr["base"]["ref"] == "main" and
            pr["base"]["repo"]["full_name"] == REPO and
            pr["head"]["repo"]["full_name"] == REPO and pr["head"]["ref"] == BRANCH and
            pr["head"]["sha"] == sha, "unexpected PR source")
    merge = fetch(f"commits/{pr['merge_commit_sha']}")
    require(merge["commit"]["tree"]["sha"] == tree and
            [p["sha"] for p in merge["parents"]] == [pr["base"]["sha"], sha], "PR merge differs from candidate")
    runs = fetch(f"actions/runs?event=pull_request&head_sha={sha}&per_page=100")
    require(runs["total_count"] == len(runs["workflow_runs"]), "incomplete workflow list")
    latest = {}
    for run in sorted(runs["workflow_runs"], key=lambda r: r["id"]):
        if (run["event"] == "pull_request" and run["head_sha"] == sha and run["head_branch"] == BRANCH and
                run["head_repository"]["full_name"] == REPO and
                any(p["number"] == 200 and p["base"]["sha"] == pr["base"]["sha"] and
                    p["head"]["sha"] == sha for p in run["pull_requests"])):
            latest[run["path"]] = run
    require(REQUIRED <= latest.keys(), "missing required PR checks")
    for path, run in latest.items():
        require(run["status"] == "completed" and run["conclusion"] == "success", f"not green: {path}")
    report = fetch(f"actions/runs/{latest[FULL]['id']}/jobs?per_page=100")
    jobs = report["jobs"]
    require(report["total_count"] == len(jobs), "incomplete regression job list")
    for name in JOBS:
        matched = [j for j in jobs if j["name"] == name]
        require(len(matched) == 1 and matched[0]["status"] == "completed" and
                matched[0]["conclusion"] == "success", f"missing or failed regression job: {name}")


def verify_version(ref, gradle):
    require(ref == REF, "unexpected signing branch")
    CANDIDATE.verify_gradle(gradle)


def clean_checkout(expected, root=Path(".")):
    """Reject source drift without printing paths or local file contents."""
    require(re.fullmatch(r"[a-f0-9]{40}", expected), "invalid source SHA")
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
    require(git("rev-parse", "HEAD") == expected, "checkout moved")
    require(not git("status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none"),
            "dirty release checkout")
    return git("rev-parse", "HEAD^{tree}")


def verify_bundle_version(data):
    require(data == f"{CANDIDATE.code}\n{CANDIDATE.version}\n".encode(), "unexpected RC bundle version")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", type=Path)
    args = parser.parse_args()
    sha = os.environ["GITHUB_SHA"]
    require(os.environ["GITHUB_REPOSITORY"] == REPO and os.environ["GITHUB_EVENT_NAME"] == "push",
            "unexpected signing source")
    tree = clean_checkout(sha)
    verify_version(os.environ["GITHUB_REF"], Path("app/build.gradle.kts").read_text(encoding="utf-8"))
    require(verify_sources() == CANDIDATE, "candidate changed")
    CANDIDATE.verify_creation(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8")), sha)
    CANDIDATE.verify_previous(api)
    if args.bundle:
        verify_bundle_version((args.bundle / "UPDATE_VERSION.txt").read_bytes())
    verify(sha, tree)
    CANDIDATE.verify_head(api, sha)
    print(f"Verified {CANDIDATE.version} clean source and PR checks for {sha}, tree {tree}")
