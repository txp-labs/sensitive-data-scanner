#!/usr/bin/env bash
# Scans a pull request's commits for secrets, with the rules of the base commit.
# Usage: secret-scan-pr.sh <base sha> <head sha>   (from the repository root)
#
# gitleaks and git take their instructions from files in the folder they run
# in: .gitleaks.toml, .gitleaksignore and .gitattributes (a file marked
# "-diff" is never read). Run in the pull request's own checkout, a pull
# request could excuse its own secret. So the scan runs in a second working
# tree holding the base commit, and an inline "gitleaks:allow" is not obeyed.
# An exception therefore counts only once it has merged by itself.
set -euo pipefail
base="$1"
head="$2"

# A commit that is missing would leave a range with nothing in it to scan.
git rev-parse --quiet --verify "${base}^{commit}" >/dev/null || { echo "::error::Base commit ${base} is not here."; exit 1; }
git rev-parse --quiet --verify "${head}^{commit}" >/dev/null || { echo "::error::Head commit ${head} is not here."; exit 1; }

tmp="$(mktemp -d)"
trap 'git worktree remove --force "$tmp/base" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
git worktree add --quiet --detach "$tmp/base" "$base"

config="$tmp/base/.gitleaks.toml"
if [ -f "$config" ]; then
  echo "Rules: .gitleaks.toml at the base commit ${base}"
else
  config="$tmp/stock.toml"
  printf '[extend]\nuseDefault = true\n' > "$config"
  echo "Rules: gitleaks' own (no .gitleaks.toml at the base commit)"
fi

echo "Scanning: ${base}..${head}"
cd "$tmp/base"
gitleaks git . --config "$config" --log-opts="${base}..${head}" \
  --ignore-gitleaks-allow --redact --no-banner --verbose
