"""The sign-off check (scripts/check_signoff.py) on made-up commits."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_signoff.py"


def git(repo: Path, *args: str) -> str:
    who = ["-c", "user.name=Ana Example", "-c", "user.email=ana@example.com"]
    off = ["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"]
    done = subprocess.run(  # noqa: S603 - fixed arguments, no shell
        ["git", *who, *off, *args],  # noqa: S607 - git from the PATH
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


def commit(repo: Path, message: str) -> str:
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def check(repo: Path, base: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - this interpreter, a fixed script
        [sys.executable, str(SCRIPT), base, "HEAD"],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q", "-b", "main")
    commit(tmp_path, "base, which is never checked")
    return tmp_path


@pytest.mark.parametrize(
    "message",
    [
        "fix: a thing\n\nSigned-off-by: Ana Example <ana@example.com>",
        "fix: a thing\n\nSigned-off-by: Ana Example <Ana@Example.com>",
        "fix: a thing\n\nSigned-off-by: Bo <bo@example.com>\n"
        "Signed-off-by: Ana Example <ana@example.com>",
    ],
)
def test_signed_off_by_the_author_passes(repo: Path, message: str) -> None:
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, message)
    assert check(repo, base).returncode == 0


@pytest.mark.parametrize(
    "message",
    [
        "fix: no line",
        "fix: someone else\n\nSigned-off-by: Bo <bo@example.com>",
        "fix: no name\n\nSigned-off-by: <ana@example.com>",
        "fix: in the text\n\nSigned-off-by: Ana Example <ana@example.com>\n\nMore text.",
    ],
)
def test_a_commit_without_the_authors_line_fails_and_is_named(repo: Path, message: str) -> None:
    base = git(repo, "rev-parse", "HEAD")
    bad = commit(repo, message)
    commit(repo, "fix: signed\n\nSigned-off-by: Ana Example <ana@example.com>")
    done = check(repo, base)
    assert done.returncode == 1
    assert done.stdout.count(bad) == 1


def test_a_merge_commit_needs_no_line(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "topic")
    commit(repo, "fix: signed\n\nSigned-off-by: Ana Example <ana@example.com>")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge topic", "topic")
    assert check(repo, base).returncode == 0
