#!/usr/bin/env bash
# Negative test for the secret-scan allowlist (issue #174).
#
# .gitleaks.toml allowlists the historical classical test key by commit only.
# Gitleaks 8.30.1 ORs the criteria of a multi-criteria allowlist
# (checkCommitOrPathAllowed computes commitAllowed || pathAllowed), so a
# `paths` entry there would also hide any new secret committed at .age/identity
# in any later commit. This script proves the allowlist cannot do that:
#
#   1. Positive control: a clean clone of the repository passes the scan (the
#      historical key in commit 472c088 is allowlisted).
#   2. Negative fixture: a new commit placing a secret at .age/identity
#      (force-added past .gitignore) must fail the scan.
#
# Usage: scripts/check-secret-scan.sh [path-to-gitleaks]
# The binary defaults to `gitleaks` on PATH; CI passes the pinned ./gitleaks
# it installed itself. Everything runs in a throwaway local clone, so the
# working tree is never touched.
set -euo pipefail

gitleaks_arg="${1:-gitleaks}"
if ! gitleaks_path=$(command -v "$gitleaks_arg"); then
  echo "gitleaks binary not found: $gitleaks_arg" >&2
  exit 2
fi
# Resolve before the clone and cd below: CI passes `./gitleaks`, a path
# relative to the repository root, which would not exist inside the clone.
case "$gitleaks_path" in
  /*) gitleaks_arg="$gitleaks_path" ;;
  *) gitleaks_arg="$(cd "$(dirname "$gitleaks_path")" && pwd)/$(basename "$gitleaks_path")" ;;
esac

repo_root=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Local clone: full history, hardlinked, no network.
git clone --quiet "$repo_root" "$tmp/repo"
cd "$tmp/repo"

scan() { "$gitleaks_arg" detect --source . --config .gitleaks.toml --exit-code 1; }

echo "== positive control: clean history must pass =="
if scan >/dev/null 2>&1; then
  echo "ok: the historical key in 472c088 is allowlisted; clean scan passes"
else
  echo "FAIL: the clean-history scan failed; the allowlist no longer covers commit 472c088" >&2
  exit 1
fi

echo "== negative fixture: a new secret at .age/identity must fail =="
# Reuse the already-public historical key value (SECURITY.md, "Known
# historical exposure"): the point is that the same secret in a commit outside
# the allowlisted one must still be reported, which is exactly the OR-scoped
# allowlist bug of issue #174. Writing it here leaks nothing new.
historical_key=$(git show 472c088fd01854a901ac98928ee5d00bedb10ffb:.age/identity)
mkdir -p .age
printf '%s\n' "$historical_key" > .age/identity
git add -f .age/identity
git -c user.name=agesh-ci -c user.email=ci@localhost -c commit.gpgsign=false \
  commit --quiet -m "fixture: secret at .age/identity outside the allowlisted commit"

if "$gitleaks_arg" detect --source . --config .gitleaks.toml --exit-code 1 \
    --report-format json --report-path "$tmp/report.json" >"$tmp/scan.out" 2>&1; then
  echo "FAIL: the scan passed with a new secret at .age/identity;" >&2
  echo "      the allowlist is hiding it (issue #174 regression)" >&2
  exit 1
fi
# The terminal report only prints a summary, so check the JSON report for the
# flagged file; this also proves the failure is the fixture, not an unrelated
# scan error.
if grep -q '"File": ".age/identity"' "$tmp/report.json"; then
  echo "ok: the scan fails on the new secret at .age/identity"
else
  echo "FAIL: the scan failed, but not on .age/identity; inspect the report:" >&2
  cat "$tmp/report.json" "$tmp/scan.out" >&2
  exit 1
fi
