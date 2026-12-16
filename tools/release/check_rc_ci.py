"""Allow only an RC test build from the exact integration PR tested by Actions."""
import os
import re
import subprocess
from pathlib import Path

from github_read import api as read_api

REPO = "dpsmpx/DPpass"
BRANCH = "integration/dppass-debt-release-20261208"
REF = "refs/heads/release/dppass-v0.9.2-rc4"
FULL = ".github/workflows/zapret2-auto-regression.yml"
REQUIRED = {FULL} | {f".github/workflows/{name}.yml" for name in (
    "android-portable-model", "byedpi-quality", "desktop-subscription", "device-resources",
    "dpts-workspace", "expiry-reminders", "storage-recovery", "storage-regression", "subscription-fetch",
)}
JOBS = {"full-hostcheck", "go-regression", "portable-windows", "v2fly-android-candidates"}


def api(path):
    return read_api(f"repos/{REPO}/{path}")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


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
    require(re.findall(r'^\s*versionCode\s*=\s*(\d+)\s*$', gradle, re.M) == ["179"] and
            re.findall(r'^\s*versionName\s*=\s*"([^"]+)"\s*$', gradle, re.M) == ["0.9.2-rc.4"],
            "unexpected RC4 version")


if __name__ == "__main__":
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(os.environ["GITHUB_REPOSITORY"] == REPO and os.environ["GITHUB_EVENT_NAME"] == "push" and
            os.environ["GITHUB_SHA"] == sha, "unexpected signing source")
    verify_version(os.environ["GITHUB_REF"], Path("app/build.gradle.kts").read_text(encoding="utf-8"))
    verify(sha, subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip())
    print(f"Verified RC4 source and PR checks for {sha}")
