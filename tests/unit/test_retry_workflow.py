# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""retry-missing-runners.yml reruns install smoke and release jobs that never got a runner, and never hides a real failure.

Its inline script is run here with GitHub API responses.
"""

import json
import re
import shutil
import subprocess
import textwrap
from datetime import datetime, timedelta, timezone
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
RELEASE = 100  # the newest release run
HARNESS = """
const jobs = JSON.parse(process.argv[1]), ended = JSON.parse(process.argv[3]), release = JSON.parse(process.argv[4]), calls = {rerun: [], queries: [], waits: []};
const {method, headers, after} = JSON.parse(process.argv[5]);  // the call refused once, and the jobs after the wait
const failed = (id, event) => ({id: Number(id), event, conclusion: 'failure', html_url: `run ${id}`, run_attempt: 1, created_at: new Date().toISOString()});
const actions = {
  listWorkflowRuns: async query => { calls.queries.push(query); return {data: {workflow_runs:
    query.workflow_id === 'publish-docker.yml' ? (release ? [{...failed(100, 'release'), ...release}] : [])
      : Object.keys(jobs).filter(id => id !== '100').map(id => failed(id, 'push'))}}; },
  listJobsForWorkflowRun: async ({run_id}) => ({data: {jobs: jobs[run_id]}}),
  reRunWorkflowFailedJobs: async ({run_id}) => { calls.rerun.push(run_id); },
};
if (method) {
  const answer = actions[method];
  actions[method] = async () => {
    actions[method] = answer;
    throw Object.assign(new Error('refused'), {status: 403, response: {headers}});
  };
}
globalThis.setTimeout = (done, ms) => { calls.waits.push(ms); Object.assign(jobs, after); done(); };
const AsyncFunction = (async () => {}).constructor;
new AsyncFunction('github', 'context', 'core', process.argv[2])(
  {rest: {actions}}, {repo: {owner: 'o', repo: 'r'}, payload: ended ? {workflow_run: ended} : {}}, {notice: () => {}, info: () => {}}).then(() => console.log(JSON.stringify(calls)));
"""


def _run(jobs, ended=None, release=None, refused=None):
    result = subprocess.run(["node", "-e", HARNESS, json.dumps(jobs), SCRIPT, json.dumps(ended), json.dumps(release), json.dumps(refused or {})], capture_output=True, text=True, check=True, timeout=30)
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
    newest_release, query = calls["queries"]
    assert (newest_release["workflow_id"], newest_release["event"], newest_release["per_page"]) == ("publish-docker.yml", "release", 1)
    assert (query["workflow_id"], query["event"], query["status"]) == ("install-smoke.yml", "push", "failure")
    assert re.fullmatch(r">=\d{4}-\d\d-\d\dT[\d:.]+Z", query["created"])


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed for Actions script tests")
@pytest.mark.parametrize(("attempt", "hours", "jobs", "rerun"), [
    (1, 0, [PASSED, NO_RUNNER], True),
    (39, 23, [PASSED, NO_RUNNER], True),
    (40, 0, [PASSED, NO_RUNNER], False),
    (2, 25, [PASSED, NO_RUNNER], False),
    (1, 0, [NO_RUNNER, FAILED], False),
])
def test_a_run_that_just_ended_is_rerun_within_the_limits(attempt, hours, jobs, rerun):
    created = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    ended = {"id": 7, "event": "push", "conclusion": "failure", "html_url": "run 7", "run_attempt": attempt, "created_at": created}
    assert _run({7: jobs, 8: [NO_RUNNER]}, ended)["rerun"] == ([7] if rerun else [])  # never another run


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed for Actions script tests")
@pytest.mark.parametrize(("run_id", "event", "jobs", "rerun"), [
    (RELEASE, "release", [PASSED, NO_RUNNER, SKIPPED], True),
    (RELEASE, "release", [NO_RUNNER, FAILED, SKIPPED], False),
    (99, "release", [PASSED, NO_RUNNER, SKIPPED], False),  # an older release
    (98, "workflow_dispatch", [PASSED, NO_RUNNER, SKIPPED], False),
])
def test_only_the_newest_release_is_rerun_when_it_got_no_runner(run_id, event, jobs, rerun):
    ended = {"id": run_id, "event": event, "conclusion": "failure", "html_url": "a release", "run_attempt": 1,
             "created_at": datetime.now(timezone.utc).isoformat()}
    assert _run({run_id: jobs}, ended, {})["rerun"] == ([run_id] if rerun else [])


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed for Actions script tests")
@pytest.mark.parametrize(("release", "rerun"), [
    ({}, [RELEASE, 1]),
    ({"conclusion": "success"}, [1]),
    ({"conclusion": None}, [1]),  # still running
    ({"created_at": "2026-12-01T00:00:00Z"}, [1]),
])
def test_the_schedule_also_picks_up_the_newest_release(release, rerun):
    assert _run({1: [PASSED, NO_RUNNER], RELEASE: [PASSED, NO_RUNNER, SKIPPED]}, None, release)["rerun"] == rerun


def _limit(seconds):
    return {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(datetime.now(timezone.utc).timestamp()) + seconds)}


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed for Actions script tests")
@pytest.mark.parametrize("method", ["listWorkflowRuns", "listJobsForWorkflowRun", "reRunWorkflowFailedJobs"])
def test_a_used_up_request_limit_is_waited_out(method):
    calls = _run({1: [PASSED, NO_RUNNER]}, refused={"method": method, "headers": _limit(1500)})
    assert calls["rerun"] == [1]
    [wait] = calls["waits"]
    assert 1_440_000 < wait <= 1_505_000  # until the reset and 5 seconds more, less the time Node took to start


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed for Actions script tests")
def test_a_reset_that_has_passed_is_not_retried_at_once():
    calls = _run({1: [NO_RUNNER]}, refused={"method": "listWorkflowRuns", "headers": _limit(-60)})
    assert (calls["waits"], calls["rerun"]) == ([5000], [1])


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed for Actions script tests")
@pytest.mark.parametrize("job", [{**NO_RUNNER, "conclusion": None}, FAILED, PASSED])
def test_the_jobs_are_read_again_after_the_wait(job):
    """Somebody reran them during the wait: they are running, really failed or passed."""
    refused = {"method": "reRunWorkflowFailedJobs", "headers": _limit(60), "after": {"1": [PASSED, job]}}
    calls = _run({1: [PASSED, NO_RUNNER]}, refused=refused)
    assert (len(calls["waits"]), calls["rerun"]) == (1, [])


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed for Actions script tests")
@pytest.mark.parametrize("headers", [{}, {"x-ratelimit-remaining": "4999", "x-ratelimit-reset": "1"}])
def test_any_other_refusal_fails_the_retry(headers):
    with pytest.raises(subprocess.CalledProcessError) as failure:
        _run({1: [NO_RUNNER]}, refused={"method": "listWorkflowRuns", "headers": headers})
    assert "refused" in failure.value.stderr


def test_the_retry_has_time_to_wait_for_the_request_limit():
    assert int(re.search(r"^    timeout-minutes: (\d+)", RETRY, re.MULTILINE)[1]) > 60  # the limit is per hour


def test_the_retry_starts_when_an_install_or_release_run_ends():
    names = ", ".join(re.search(r"^name: (.+)$", (WORKFLOWS / file).read_text(encoding="utf-8"), re.MULTILINE)[1]
                      for file in ("install-smoke.yml", "publish-docker.yml"))
    # No `branches:` filter: the branch of a release run is its tag.
    assert f"  workflow_run:\n    workflows: [{names}]\n    types: [completed]\n  schedule:\n" in RETRY
    assert ("    if: github.event_name == 'schedule' || (github.event.workflow_run.event != 'pull_request' && "
            "github.event.workflow_run.conclusion == 'failure')\n") in RETRY


def test_the_retry_runs_no_repository_code_and_can_only_write_to_actions():
    assert re.findall(r"^\s*-?\s*uses: (\S+)@[0-9a-f]{40} ", RETRY, re.MULTILINE) == ["actions/github-script"]
    assert RETRY.count("uses:") == 1
    assert not re.search(r"^\s*-?\s*run:", RETRY, re.MULTILINE) and "${{" not in RETRY
    assert re.findall(r"^\s+([a-z-]+): (read|write)$", RETRY, re.MULTILINE) == [("contents", "read"), ("actions", "write")]
    assert re.findall(r"^  (\w+):$", RETRY.split("\npermissions:")[0], re.MULTILINE) == ["workflow_run", "schedule"]
