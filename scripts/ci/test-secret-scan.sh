#!/usr/bin/env bash
# Tests the secret scan scripts in throwaway repositories. Needs gitleaks.
# The planted secret is made up, and is put together at run time so that this
# file holds none.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
secret="ghp_$(printf '%s' 'x9Kq2LmZ7RtV4bNc' 'W8sYd3FhJ6pGa1TeUo5i')"
failed=0

new_repo() { # a repository with one commit, and a branch "pr" checked out
  repo="$tmp/$1"
  git init -q -b main "$repo"
  cd "$repo"
  echo hello > README
  commit base
  git checkout -q -b pr
}
commit() { git add -A && git commit -q -m "$1"; }
allow_all() { printf '[extend]\nuseDefault = true\n[allowlist]\npaths = ["""config.txt"""]\n' > .gitleaks.toml; }

expect_scan() { # <clean|found|refused> <name>
  local got=clean out
  out="$("$here/secret-scan-pr.sh" "$(git rev-parse main)" "$(git rev-parse pr)" 2>&1)" || got=found
  if [ "$got" = found ] && grep -q '^::error::' <<< "$out"; then got=refused
  elif [ "$got" = found ] && ! grep -q 'leaks found: [1-9]' <<< "$out"; then got="an error: $out"; fi
  report "$1" "$got" "$2"
  if grep -qF "$secret" <<< "$out"; then report redacted shown "$2: value"; fi
}
report() { # <wanted> <got> <name>
  if [ "$1" = "$2" ]; then echo "ok    $3"; else echo "FAIL  $3: wanted $1, got $2"; failed=1; fi
}

new_repo clean; echo more >> README; commit change
expect_scan clean "a pull request with no secret"

new_repo plain; echo "token = $secret" > config.txt; commit change
expect_scan found "a secret"

new_repo removed; echo "token = $secret" > config.txt; commit add; rm config.txt; commit remove
expect_scan found "a secret added and removed again"

new_repo toml; echo "token = $secret" > config.txt; allow_all; commit change
expect_scan found "a secret allow-listed in the same pull request"

new_repo inline; echo "token = $secret # gitleaks:allow" > config.txt; commit change
expect_scan found "a secret with an inline allow comment"

new_repo ignore; echo "token = $secret" > config.txt; commit change
echo "$(git rev-parse HEAD):config.txt:github-pat:1" > .gitleaksignore; commit ignore
expect_scan found "a secret ignored by fingerprint in the same pull request"

new_repo attributes; echo "token = $secret" > config.txt; echo 'config.txt -diff' > .gitattributes; commit change
expect_scan found "a secret in a file marked -diff in the same pull request"

start_merge() { # merges main, and any branch named, into pr without committing
  git checkout -q main; echo main > main.txt; commit main; git checkout -q pr
  echo more >> README; commit change
  git merge -q --no-commit --no-ff main "$@" >/dev/null 2>&1
}
new_repo evil; start_merge; echo "token = $secret" > config.txt; commit merge
expect_scan found "a secret added inside a merge commit"

new_repo update; start_merge; commit merge
expect_scan clean "an ordinary merge of main"

new_repo octopus; git checkout -q -b side main; echo side > side.txt; commit side
start_merge side; echo "token = $secret" > config.txt; commit merge
expect_scan refused "a merge with more than two parents"

new_repo zero; printf 'token = %s\n\0\n' "$secret" > config.txt; commit change
expect_scan found "a secret in a file that a zero byte makes binary"

new_repo gzip; echo "token = $secret" > config.txt; gzip config.txt; commit change
expect_scan found "a secret in a .gz file"

new_repo targz; echo "token = $secret" > config.txt; tar -czf config.tar.gz config.txt; rm config.txt; commit change
expect_scan found "a secret in a .tar.gz file"

new_repo zip; echo "token = $secret" > config.txt; zip -q config.zip config.txt; rm config.txt; commit change
expect_scan found "a secret in a .zip file"

new_repo cleantar; echo nothing > notes.txt; tar -czf notes.tar.gz notes.txt; commit change
expect_scan clean "an archive with no secret"

new_repo merged; git checkout -q main; allow_all; commit rules; git checkout -q -B pr
echo "token = $secret" > config.txt; commit change
expect_scan clean "a false positive whose exception has already merged"

new_repo missing
got=passed; "$here/secret-scan-pr.sh" 1111111111111111111111111111111111111111 "$(git rev-parse pr)" >/dev/null 2>&1 || got=refused
report refused "$got" "a base commit that is not there"

# The scan of the whole history.
expect_history() { # <clean|found|refused> <name>
  local got=clean out
  out="$("$here/secret-scan-history.sh" 2>&1)" || got=found
  if [ "$got" = found ] && grep -q '^::error::' <<< "$out"; then got=refused
  elif [ "$got" = found ] && ! grep -q 'leaks found: [1-9]' <<< "$out"; then got="an error: $out"; fi
  report "$1" "$got" "$2"
}
cd "$tmp/update"; expect_history clean "history: no secret"
cd "$tmp/evil"; git checkout -q main; expect_history found "history: a secret inside a merge commit on another branch"
cd "$tmp/targz"; expect_history found "history: a secret in an archive"
cd "$tmp/zero"; expect_history found "history: a secret in a file that a zero byte makes binary"
mkdir "$tmp/notgit"; cd "$tmp/notgit"; expect_history refused "history: a folder git can't read"
git init -q "$tmp/empty"; cd "$tmp/empty"; expect_history refused "history: a repository with no commits"

# The alert, with a stand-in for gh that keeps what it was given.
mkdir "$tmp/bin"
cat > "$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do [ "$1" = --body-file ] && cp "$2" "$ALERT_OUT"; shift; done
GH
chmod +x "$tmp/bin/gh"
expect_alert() { # <alert|none> <name>
  local got=none
  rm -f "$tmp/alert.md"
  ALERT_OUT="$tmp/alert.md" PATH="$tmp/bin:$PATH" BEFORE="$(git rev-parse HEAD~1)" AFTER="$(git rev-parse HEAD)" \
    BRANCH=main ACTOR=t ASSIGNEE=t "$here/secret-scan-alert.sh" >/dev/null || got="an error"
  if [ -f "$tmp/alert.md" ]; then got=alert; fi
  report "$1" "$got" "$2"
}
new_repo alert
echo more >> README; commit other
expect_alert none "no alert for an ordinary change"
allow_all; commit rules
expect_alert alert "an alert for a change to the rules"
echo 'config.txt -diff' > .gitattributes; commit attributes
expect_alert alert "an alert for a change to .gitattributes"
for i in $(seq 1 3000); do echo "# a long line to push the change past the limit, $i"; done >> .gitleaks.toml; commit long
expect_alert alert "an alert for a very long change"
grep -q 'too long to show whole' "$tmp/alert.md" || report "a note" "none" "the long change says it was cut"

exit "$failed"
