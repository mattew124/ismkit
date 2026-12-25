#!/usr/bin/env bash
# Squash-merge pull requests, in the order given: scripts/ship.sh PR [PR...]   (make ship PR=<n>)
#
# Merges only when the pull request is open, ready, into main and every check on it finished successfully. A check that
# is still running, was skipped by a failure or never reported counts as not green, and so does having no checks at all.
# The merge names the commit that was checked, so a push made since is refused.
set -euo pipefail
die() { echo "ship: $*" >&2; exit 1; }
[ "$#" -gt 0 ] || { echo "usage: ship.sh PR [PR...]" >&2; exit 2; }
for pr in "$@"; do [[ "$pr" =~ ^[0-9]+$ ]] || die "not a pull request number: $pr"; done
for pr in "$@"; do
    json="$(gh pr view "$pr" --json state,isDraft,baseRefName,headRefOid,statusCheckRollup)" || die "could not read #$pr"
    read -r state draft base head < <(jq -r '"\(.state) \(.isDraft) \(.baseRefName) \(.headRefOid)"' <<<"$json")
    [ "$state" = OPEN ] || die "#$pr is not open ($state)"
    [ "$draft" = false ] || die "#$pr is a draft; mark it ready first: gh pr ready $pr"
    [ "$base" = main ] || die "#$pr goes into $base, not main"
    [ "$(jq '.statusCheckRollup | length' <<<"$json")" -gt 0 ] || die "#$pr has no checks yet"
    red="$(jq -r '.statusCheckRollup[] | select((.conclusion // .state) as $c | ["SUCCESS", "NEUTRAL"] | index($c) | not)
                  | "\(.name // .context) (\(if (.conclusion // "") != "" then .conclusion else .status // .state end))"' <<<"$json" | paste -sd, -)"
    [ -z "$red" ] || die "#$pr is not green: $red"
    gh pr merge "$pr" --squash --delete-branch --match-head-commit "$head" || die "#$pr did not merge"
    echo "Merged #$pr"
done
