"""Check that every commit in a range carries its author's sign-off line.

    python3 scripts/check_signoff.py <base> <head>

A commit passes when a `Signed-off-by: Name <email>` trailer has the email
address of its author. Merge commits are skipped. See CONTRIBUTING.md and DCO.
"""

from __future__ import annotations

import re
import subprocess
import sys

SIGNOFF = re.compile(r"^\s*\S.*<([^<>\s]+)>\s*$")


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, encoding="utf-8", errors="replace"
    ).stdout


def unsigned(base: str, head: str) -> list[str]:
    """The commits in base..head without their author's sign-off, oldest first."""
    missing = []
    commits = _git("rev-list", "--reverse", "--no-merges", "--end-of-options", f"{base}..{head}")
    for sha in commits.split():
        email = _git("show", "-s", "--format=%ae", sha).strip().lower()
        trailers = _git("show", "-s", "--format=%(trailers:key=Signed-off-by,valueonly)", sha)
        signed = {m[1].lower() for line in trailers.splitlines() if (m := SIGNOFF.match(line))}
        if email not in signed:
            missing.append(sha)
    return missing


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    missing = unsigned(*argv)
    if not missing:
        print("Every commit is signed off by its author.")
        return 0
    print("These commits have no Signed-off-by line with their author's email address:")
    for sha in missing:
        print(f"  {sha}")
    print("To add it: git rebase --signoff origin/main && git push --force-with-lease")
    print("See 'Sign off your commits' in CONTRIBUTING.md.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
