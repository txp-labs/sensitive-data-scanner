#!/usr/bin/env bash
# Scans every commit of every branch and tag for secrets, with the rules of
# the checked-out commit. Run from the repository root.
# The git options, and why gitleaks runs twice, are explained in secret-scan-pr.sh.
set -euo pipefail
range=(--remerge-diff --all)

# gitleaks reports "no leaks found" when git fails or has nothing to read.
git log -p --text "${range[@]}" >/dev/null || { echo "::error::Not scanned: git could not read the history."; exit 1; }
[ -n "$(git rev-list --all -1)" ] || { echo "::error::Not scanned: there are no commits here."; exit 1; }

many="$(git rev-list --all --min-parents=3)"
if [ -n "$many" ]; then
  echo "::warning::Merges with more than two parents, whose own changes can't be scanned: ${many//$'\n'/ }"
fi

found=0
for text in "" "--text "; do
  gitleaks git . --log-opts="${text}${range[*]}" --max-archive-depth 2 \
    --ignore-gitleaks-allow --redact --no-banner || found=1
done
exit "$found"
