#!/usr/bin/env bash
# Scan for secrets with the pinned gitleaks: a local binary of that version if there is one, else its container.
#   scripts/gitleaks.sh staged     what is about to be committed (the pre-commit hook)
#   scripts/gitleaks.sh history    every commit on this branch (make check, CI)
# Fails when it cannot scan: a hook that silently skips protects nothing.
set -euo pipefail
version=8.30.1
image="ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f" # v8.30.1
root="$(git rev-parse --show-toplevel)"
case "${1:-}" in
    staged) args=(git --staged) ;;
    history) args=(git) ;;
    *) echo "usage: gitleaks.sh staged|history" >&2; exit 2 ;;
esac
common=(--redact --no-banner --config "$root/.gitleaks.toml")
if command -v gitleaks >/dev/null 2>&1 && [ "$(gitleaks version 2>/dev/null)" = "$version" ]; then
    exec gitleaks "${args[@]}" "${common[@]}" "$root"
fi
command -v docker >/dev/null 2>&1 || {
    echo "gitleaks: need gitleaks $version or docker to scan for secrets" >&2; exit 1; }
# A linked worktree's git data lives in the main checkout, so mount that too.
common_dir="$(cd "$(git rev-parse --git-common-dir)" && pwd)"
exec docker run --rm --network none --user "$(id -u):$(id -g)" \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e 'GIT_CONFIG_VALUE_0=*' \
    -v "$root:$root:ro" -v "$common_dir:$common_dir:ro" "$image" "${args[@]}" "${common[@]}" "$root"
