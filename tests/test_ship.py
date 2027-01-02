"""scripts/ship.sh merges only a ready pull request into main whose checks all passed (fake gh)."""

import json
import os
import subprocess
from pathlib import Path

import pytest

SHIP = Path(__file__).resolve().parent.parent / "scripts/ship.sh"
GREEN = [{"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}]


def ship(tmp_path, *args, children="", **over):
    pr = {"state": "OPEN", "isDraft": False, "baseRefName": "main", "headRefOid": "abc123"}
    pr |= {"headRefName": "topic"}
    pr |= {"statusCheckRollup": GREEN} | over
    (tmp_path / "pr.json").write_text(json.dumps(pr))
    gh = tmp_path / "gh"
    gh.write_text(
        '#!/bin/bash\necho "$*" >> "$LOG"\n[ "$2" != view ] || cat "$(dirname "$LOG")/pr.json"\n'
        '[ "$2" != list ] || echo "$CHILDREN"\n'
    )
    gh.chmod(0o755)
    log = tmp_path / "log"
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "LOG": str(log)}
    env["CHILDREN"] = children
    env["SHIP_QUEUED"] = "1"  # a ship-queue installed on this machine stays out of these tests
    r = subprocess.run([SHIP, *(args or ("7",))], env=env, capture_output=True, text=True)
    calls = log.read_text().splitlines() if log.exists() else []
    return r, [c for c in calls if c.startswith("pr merge")]


def test_a_green_pull_request_is_squash_merged_at_the_checked_commit(tmp_path):
    r, merges = ship(tmp_path)
    assert r.returncode == 0, r.stderr
    assert merges == ["pr merge 7 --squash --delete-branch --match-head-commit abc123"]


@pytest.mark.parametrize(
    "over",
    [
        {"state": "MERGED"},
        {"isDraft": True},
        {"baseRefName": "feature"},
        {"statusCheckRollup": []},
        {"statusCheckRollup": [*GREEN, {"name": "lint", "conclusion": "FAILURE"}]},
        {"statusCheckRollup": [{"name": "a", "status": "IN_PROGRESS", "conclusion": ""}]},
        {"statusCheckRollup": [{"name": "a", "status": "COMPLETED", "conclusion": "SKIPPED"}]},
        {"statusCheckRollup": [{"context": "ci/x", "state": "PENDING"}]},
    ],
)
def test_anything_else_is_refused(tmp_path, over):
    r, merges = ship(tmp_path, **over)
    assert r.returncode == 1 and not merges


def test_a_stacked_pull_request_is_pointed_at_main_before_its_base_branch_goes(tmp_path):
    r, _ = ship(tmp_path, children="8")
    assert r.returncode == 0 and "#8 was stacked" in r.stdout
    calls = (tmp_path / "log").read_text().splitlines()
    merge = next(i for i, c in enumerate(calls) if c.startswith("pr merge"))
    assert calls.index("pr edit 8 --base main") < merge


def test_bad_arguments_never_reach_github(tmp_path):
    r, merges = ship(tmp_path, "7; rm")
    assert r.returncode == 1 and not merges
    assert subprocess.run([SHIP], capture_output=True).returncode == 2


def test_it_takes_its_turn_in_the_machines_ship_queue_when_there_is_one(tmp_path):
    stub = tmp_path / "ship-queue"
    stub.write_text('#!/bin/sh\necho "ship-queue $*"\n')
    stub.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "SHIP_QUEUED"}
    env["PATH"] = f"{tmp_path}:{env['PATH']}"
    r = subprocess.run([SHIP, "7", "8"], env=env, capture_output=True, text=True)
    assert r.stdout == f"ship-queue --dir {SHIP.parent} --pr 7 --pr 8 -- {SHIP} 7 8\n", r.stderr
