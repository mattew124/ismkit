"""scripts/ship.sh merges only a ready pull request into main whose checks all passed (fake gh)."""

import json
import os
import subprocess
from pathlib import Path

import pytest

SHIP = Path(__file__).resolve().parent.parent / "scripts/ship.sh"
GREEN = [{"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}]


def ship(tmp_path, *args, **over):
    pr = {"state": "OPEN", "isDraft": False, "baseRefName": "main", "headRefOid": "abc123"}
    pr |= {"statusCheckRollup": GREEN} | over
    (tmp_path / "pr.json").write_text(json.dumps(pr))
    gh = tmp_path / "gh"
    gh.write_text(
        '#!/bin/bash\necho "$*" >> "$LOG"\n[ "$2" != view ] || cat "$(dirname "$LOG")/pr.json"\n'
    )
    gh.chmod(0o755)
    log = tmp_path / "log"
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "LOG": str(log)}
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


def test_bad_arguments_never_reach_github(tmp_path):
    r, merges = ship(tmp_path, "7; rm")
    assert r.returncode == 1 and not merges
    assert subprocess.run([SHIP], capture_output=True).returncode == 2
