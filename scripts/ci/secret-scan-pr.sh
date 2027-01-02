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

# Plain "git log -p" shows nothing for a merge commit, and nothing for a file
# that a zero byte makes binary. --remerge-diff (git 2.36 or later) shows what
# was added in a merge by hand, and --text shows every file. git has no such
# view of a merge with more than two parents, so that is refused.
#
# gitleaks runs twice. It opens an archive only when git calls the file
# binary, which --text prevents, so neither run alone finds everything.
if [ -n "$(git rev-list --min-parents=3 "${base}..${head}")" ]; then
  echo "::error::A merge with more than two parents can't be scanned. Merge one branch at a time."
  exit 1
fi
range=(--remerge-diff "${base}..${head}")

echo "Scanning: ${base}..${head}"
cd "$tmp/base"
# gitleaks reports "no leaks found" when git fails, so try git by itself first.
git log -p --text "${range[@]}" >/dev/null || { echo "::error::git could not read the commits."; exit 1; }
found=0
for text in "" "--text "; do
  gitleaks git . --config "$config" --log-opts="${text}${range[*]}" --max-archive-depth 2 \
    --ignore-gitleaks-allow --redact --no-banner --verbose || found=1
done
exit "$found"
