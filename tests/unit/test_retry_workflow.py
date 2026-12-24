# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""retry-missing-runners.yml reruns install smoke jobs that never got a runner, and never hides a real failure.

Its inline script is run here with GitHub API responses.
"""

import json
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
RETRY = (WORKFLOWS / "retry-missing-runners.yml").read_text(encoding="utf-8")
SCRIPT = textwrap.dedent(RETRY.split("          script: |\n", 1)[1])
PASSED = {"name": "Wheel on ubuntu-latest / Python 3.11", "conclusion": "success", "runner_id": 7, "steps": [{}]}
SKIPPED = {"name": "Standalone binaries", "conclusion": "skipped", "runner_id": None, "steps": []}
NO_RUNNER = {"name": "Wheel on macos-latest / Python 3.11", "conclusion": "cancelled", "runner_id": 0, "steps": []}
FAILED = {"name": "Wheel on macos-latest / Python 3.14", "conclusion": "failure", "runner_id": 8, "steps": [{}]}
STOPPED = {"name": "Wheel on macos-latest / Python 3.14", "conclusion": "cancelled", "runner_id": 9, "steps": [{}]}
HARNESS = """
const jobs = JSON.parse(process.argv[1]), calls = {rerun: []};
const actions = {
  listWorkflowRuns: async query => { calls.query = query; return {data: {workflow_runs:
    Object.keys(jobs).map(id => ({id: Number(id), html_url: `run ${id}`}))}}; },
  listJobsForWorkflowRun: async ({run_id}) => ({data: {jobs: jobs[run_id]}}),
  reRunWorkflowFailedJobs: async ({run_id}) => { calls.rerun.push(run_id); },
};
const AsyncFunction = (async () => {}).constructor;
new AsyncFunction('github', 'context', 'core', process.argv[2])(
  {rest: {actions}}, {repo: {owner: 'o', repo: 'r'}}, {notice: () => {}}).then(() => console.log(JSON.stringify(calls)));
"""


def _run(jobs):
    result = subprocess.run(["node", "-e", HARNESS, json.dumps(jobs), SCRIPT], capture_output=True, text=True, check=True, timeout=30)
    return json.loads(result.stdout)


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed for Actions script tests")
def test_only_a_run_whose_every_unsuccessful_job_never_started_is_rerun():
    calls = _run({
        1: [PASSED, NO_RUNNER, SKIPPED],
        2: [PASSED, NO_RUNNER, FAILED],
        3: [NO_RUNNER, STOPPED],
        4: [PASSED, SKIPPED],
        5: [NO_RUNNER, NO_RUNNER],
    })
    assert calls["rerun"] == [1, 5]
    query = calls["query"]
    assert (query["workflow_id"], query["event"], query["status"]) == ("install-smoke.yml", "push", "failure")
    assert re.fullmatch(r">=\d{4}-\d\d-\d\dT[\d:.]+Z", query["created"])


def test_the_retry_runs_no_repository_code_and_can_only_write_to_actions():
    assert (WORKFLOWS / "install-smoke.yml").is_file()
    assert re.findall(r"^\s*-?\s*uses: (\S+)", RETRY, re.MULTILINE) == [
        "actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3"]
    assert "run:" not in RETRY and "${{" not in RETRY
    assert re.findall(r"^\s+([a-z-]+): (read|write)$", RETRY, re.MULTILINE) == [("contents", "read"), ("actions", "write")]
    assert re.findall(r"^  (\w+):$", RETRY.split("\npermissions:")[0], re.MULTILINE) == ["schedule"]
