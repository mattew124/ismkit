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
# One merge at a time across checkouts, where the machine has a queue for it.
if [ -z "${SHIP_QUEUED:-}" ] && command -v ship-queue >/dev/null 2>&1; then
    queued=()
    for pr in "$@"; do queued+=(--pr "$pr"); done
    exec ship-queue --dir "$(dirname "$0")" "${queued[@]}" -- "$0" "$@"
fi
for pr in "$@"; do
    json="$(gh pr view "$pr" --json state,isDraft,baseRefName,headRefName,headRefOid,statusCheckRollup)" || die "could not read #$pr"
    read -r state draft base head < <(jq -r '"\(.state) \(.isDraft) \(.baseRefName) \(.headRefOid)"' <<<"$json")
    [ "$state" = OPEN ] || die "#$pr is not open ($state)"
    [ "$draft" = false ] || die "#$pr is a draft; mark it ready first: gh pr ready $pr"
    [ "$base" = main ] || die "#$pr goes into $base, not main"
    [ "$(jq '.statusCheckRollup | length' <<<"$json")" -gt 0 ] || die "#$pr has no checks yet"
    red="$(jq -r '.statusCheckRollup[] | select((.conclusion // .state) as $c | ["SUCCESS", "NEUTRAL"] | index($c) | not)
                  | "\(.name // .context) (\(if (.conclusion // "") != "" then .conclusion else .status // .state end))"' <<<"$json" | paste -sd, -)"
    [ -z "$red" ] || die "#$pr is not green: $red"
    # Deleting a branch closes the pull requests stacked on it, so point those at main first.
    branch="$(jq -r .headRefName <<<"$json")"
    for child in $(gh pr list --base "$branch" --state open --json number --jq '.[].number'); do
        gh pr edit "$child" --base main >/dev/null || die "could not point #$child, stacked on #$pr, at main"
        echo "#$child was stacked on this one and now goes into main; merge main into it before shipping it"
    done
    gh pr merge "$pr" --squash --delete-branch --match-head-commit "$head" || die "#$pr did not merge"
    echo "Merged #$pr"
done
