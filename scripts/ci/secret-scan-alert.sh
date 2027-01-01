#!/usr/bin/env bash
# Opens an issue when a push to main changes what the secret scan lets through.
# Reads BEFORE, AFTER, BRANCH, ACTOR and ASSIGNEE from the environment, and
# GH_TOKEN and GH_REPO for gh.
set -euo pipefail
files=(.gitleaks.toml .gitleaksignore ':(glob)**/.gitattributes')
limit=60000

if [ "$BEFORE" = "0000000000000000000000000000000000000000" ]; then
  diff="$(git show --format= "$AFTER" -- "${files[@]}")"
else
  diff="$(git diff "$BEFORE" "$AFTER" -- "${files[@]}")"
fi
if [ -z "$diff" ]; then
  echo "No change to ${files[*]}"
  exit 0
fi

body="$(mktemp)"
{
  echo "The files that decide what the secret scan reads and excuses changed on \`${BRANCH}\` at ${AFTER}, pushed by ${ACTOR}."
  echo
  echo "Every pull request from now on is scanned with them. Check that each new entry"
  echo "matches only the false positive it names. If one is too wide, or nobody asked"
  echo "for it, revert the commit."
  echo
  if [ "${#diff}" -gt "$limit" ]; then
    echo "**The change is too long to show whole.** Read all of it with:"
    echo "\`git diff ${BEFORE} ${AFTER} -- .gitleaks.toml .gitleaksignore ':(glob)**/.gitattributes'\`"
    echo
  fi
  echo '````diff'
  # Cut by the shell, not by "head": with pipefail, head closing a long pipe
  # would end the script before the issue is opened.
  printf '%s\n' "${diff:0:limit}"
  echo '````'
} > "$body"
gh issue create --title "Secret scan rules changed on ${BRANCH} (${AFTER:0:7})" \
  --body-file "$body" --assignee "$ASSIGNEE"
