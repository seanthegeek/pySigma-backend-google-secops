"""Tests for utils/compare_conversions.py, the before/after comparison script."""

import logging
import os
import pathlib
import shutil
import subprocess
import sys
import types
from collections.abc import Iterator

import pytest

from utils import compare_conversions as cc

REPO = pathlib.Path(__file__).resolve().parent.parent
RULE = REPO / "tests" / "files" / "sigma_rule.yml"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("sigma.backends.secops", True),
        ("sigma.backends.secops.secops", True),
        ("sigma.pipelines.secops", True),
        ("sigma.pipelines.secops.transformations", True),
        ("sigma.backends.secops_other", False),
        ("sigma.pipelines.secopsx.y", False),
        ("sigma.backends", False),
        ("sigma.pipelines", False),
        ("sigma.conversion.base", False),
    ],
)
def test_in_package_matches_only_this_package(name: str, expected: bool) -> None:
    assert cc.in_package(name) is expected


def test_registered_path_finds_the_resolved_spelling(tmp_path: pathlib.Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    worktree = link / "base"
    porcelain = f"worktree /repo\nHEAD abc\n\nworktree {real / 'base'}\nHEAD def\ndetached\n"

    assert cc.registered_path(porcelain, worktree) == str(real / "base")


def test_registered_path_finds_the_unresolved_spelling(tmp_path: pathlib.Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    worktree = tmp_path / "link" / "base"
    porcelain = f"worktree {worktree}\nHEAD def\ndetached"

    assert cc.registered_path(porcelain, worktree) == str(worktree)


def test_registered_path_ignores_the_path_inside_another_line(tmp_path: pathlib.Path) -> None:
    worktree = tmp_path / "base"
    porcelain = f"worktree /repo\nHEAD abc\nlocked moved from worktree {worktree}\n"

    assert cc.registered_path(porcelain, worktree) is None


def test_registered_path_ignores_paths_that_only_share_a_prefix(tmp_path: pathlib.Path) -> None:
    worktree = tmp_path / "base"
    porcelain = f"worktree {worktree}-other\nHEAD def\n"

    assert cc.registered_path(porcelain, worktree) is None


def test_check_loaded_from_rejects_a_module_from_another_tree(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stray = types.ModuleType("sigma.pipelines.secops.stray")
    stray.__file__ = str(tmp_path / "elsewhere" / "stray.py")
    monkeypatch.setitem(sys.modules, "sigma.pipelines.secops.stray", stray)

    with pytest.raises(SystemExit, match=r"sigma\.pipelines\.secops\.stray was loaded from"):
        cc.check_loaded_from(REPO)


def test_check_loaded_from_accepts_this_checkout() -> None:
    import sigma.backends.secops  # noqa: F401 - loads the package under test
    import sigma.pipelines.secops  # noqa: F401

    assert cc.check_loaded_from(REPO) == str(REPO / "sigma" / "backends" / "secops")


def _fake_git(results: dict[str, subprocess.CompletedProcess[str]]):  # noqa: ANN202 - test helper
    """Return a stand-in for subprocess.run that answers ``git worktree`` subcommands from ``results``.

    Any other command fails the test, so no real git runs while it is in place.
    """

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert "worktree" in command, f"unexpected command in a remove_worktree test: {command}"
        return results[command[command.index("worktree") + 1]]

    return run


def test_remove_worktree_warns_with_the_recorded_path(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    worktree = tmp_path / "link" / "base"
    monkeypatch.setattr(cc, "git_local_variables", lambda: frozenset({"GIT_DIR"}))
    monkeypatch.setattr(
        cc.subprocess,
        "run",
        _fake_git(
            {
                "remove": subprocess.CompletedProcess([], 128, "", "fatal: refused"),
                "list": subprocess.CompletedProcess([], 0, f"worktree {real / 'base'}\nHEAD abc\n", ""),
            }
        ),
    )

    with caplog.at_level(logging.WARNING):
        cc.remove_worktree(tmp_path, worktree)

    assert caplog.messages == [
        "Could not remove the temporary worktree: fatal: refused\n"
        f"Remove it with: git -C {tmp_path} worktree remove --force --force {real / 'base'}"
    ]


def test_remove_worktree_is_quiet_when_nothing_was_registered(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(cc, "git_local_variables", lambda: frozenset({"GIT_DIR"}))
    monkeypatch.setattr(
        cc.subprocess,
        "run",
        _fake_git(
            {
                "remove": subprocess.CompletedProcess([], 128, "", "fatal: not a working tree"),
                "list": subprocess.CompletedProcess([], 0, "worktree /repo\nHEAD abc\n", ""),
            }
        ),
    )

    with caplog.at_level(logging.WARNING):
        cc.remove_worktree(tmp_path, tmp_path / "base")

    assert caplog.messages == []


def test_remove_worktree_warns_when_listing_fails(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(cc, "git_local_variables", lambda: frozenset({"GIT_DIR"}))
    monkeypatch.setattr(
        cc.subprocess,
        "run",
        _fake_git(
            {
                "remove": subprocess.CompletedProcess([], 128, "", "fatal: refused"),
                "list": subprocess.CompletedProcess([], 128, "", "fatal: broken"),
            }
        ),
    )

    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)

    with caplog.at_level(logging.WARNING):
        cc.remove_worktree(tmp_path, tmp_path / "link" / "base")

    assert caplog.messages == [
        "Could not remove the temporary worktree: fatal: refused\n"
        f"Remove it with: git -C {tmp_path} worktree remove --force --force {real / 'base'}"
    ]


def test_remove_worktree_quotes_paths_for_the_shell(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    repo = tmp_path / "my repo"
    worktree = tmp_path / "temp dir" / "base"
    monkeypatch.setattr(cc, "git_local_variables", lambda: frozenset({"GIT_DIR"}))
    monkeypatch.setattr(
        cc.subprocess,
        "run",
        _fake_git(
            {
                "remove": subprocess.CompletedProcess([], 128, "", "fatal: refused"),
                "list": subprocess.CompletedProcess([], 0, f"worktree {worktree}\nHEAD abc\n", ""),
            }
        ),
    )

    with caplog.at_level(logging.WARNING):
        cc.remove_worktree(repo, worktree)

    assert caplog.messages == [
        "Could not remove the temporary worktree: fatal: refused\n"
        f"Remove it with: git -C '{repo}' worktree remove --force --force '{worktree}'"
    ]


@pytest.fixture
def fresh_variable_list() -> Iterator[None]:
    """Clear the cached ``git rev-parse --local-env-vars`` result before and after a test."""
    cc.git_local_variables.cache_clear()
    yield
    cc.git_local_variables.cache_clear()


def test_git_environment_drops_the_variables_git_lists(
    monkeypatch: pytest.MonkeyPatch, fresh_variable_list: None
) -> None:
    # Real git runs here (`git rev-parse --local-env-vars`), so remove every inherited GIT_*
    # variable (for example from a git hook) and keep the host's config out of it.
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("GIT_DIR", "GIT_IMPLICIT_WORK_TREE", "GIT_CONFIG_PARAMETERS", "GIT_SHALLOW_FILE", "GIT_COMMON_DIR"):
        monkeypatch.setenv(name, "set-by-a-hook")
    monkeypatch.setenv("GIT_EDITOR", "kept")
    monkeypatch.setenv("UNRELATED", "kept")

    env = cc.git_environment()

    assert (
        not {"GIT_DIR", "GIT_IMPLICIT_WORK_TREE", "GIT_CONFIG_PARAMETERS", "GIT_SHALLOW_FILE", "GIT_COMMON_DIR"}
        & env.keys()
    )
    assert (env["GIT_EDITOR"], env["UNRELATED"]) == ("kept", "kept")


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (
            subprocess.CalledProcessError(128, ["git"], stderr="fatal: simulated\n"),
            "could not run `git rev-parse --local-env-vars`: fatal: simulated",
        ),
        (
            FileNotFoundError(2, "No such file or directory", "git"),
            "could not run git: [Errno 2] No such file or directory: 'git'",
        ),
    ],
)
def test_main_reports_when_git_cannot_list_its_variables(
    error: Exception,
    message: str,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail() -> frozenset[str]:
        raise error

    rules = tmp_path / "rules"
    rules.mkdir()
    shutil.copy2(RULE, rules / RULE.name)
    monkeypatch.setattr(cc, "git_local_variables", fail)
    monkeypatch.setattr(sys, "argv", ["compare_conversions.py", str(rules)])

    with pytest.raises(SystemExit) as exit_info:
        cc.main()

    assert exit_info.value.code == 2
    assert capsys.readouterr().err.splitlines()[-1] == f"compare_conversions.py: error: {message}"


def test_registered_path_finds_a_worktree_on_the_last_line(tmp_path: pathlib.Path) -> None:
    worktree = tmp_path / "base"

    assert cc.registered_path(f"worktree /repo\nHEAD abc\n\nworktree {worktree}", worktree) == str(worktree)


def _hermetic_environment(**extra: str) -> dict[str, str]:
    """An environment in which git ignores the host: no GIT_* variables and no global or system config."""
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}, **extra)
    return env


def _git(repo: pathlib.Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=repo,
        env=_hermetic_environment(),
        check=True,
        capture_output=True,
    )


def _make_repo(path: pathlib.Path) -> pathlib.Path:
    path.mkdir()
    _git(path, "init", "--quiet", "--template=", "--initial-branch=main")
    return path


@pytest.fixture
def scratch_repo(tmp_path: pathlib.Path) -> pathlib.Path:
    """A git repository with a commit that has no package, then one with this checkout's package and script."""
    repo = _make_repo(tmp_path / "repo")
    (repo / "README.md").write_text("empty\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "--quiet", "-m", "no package yet")
    _git(repo, "tag", "no-package")
    shutil.copytree(REPO / "sigma", repo / "sigma", ignore=shutil.ignore_patterns("__pycache__"))
    (repo / "utils").mkdir()
    shutil.copy2(REPO / "utils" / "compare_conversions.py", repo / "utils" / "compare_conversions.py")
    _git(repo, "add", ".")
    _git(repo, "commit", "--quiet", "-m", "package")
    return repo


@pytest.fixture
def rules(tmp_path: pathlib.Path) -> pathlib.Path:
    directory = tmp_path / "rules"
    directory.mkdir()
    shutil.copy2(RULE, directory / RULE.name)
    return directory


def _compare(repo: pathlib.Path, rules: pathlib.Path, base: str, **env: str) -> subprocess.CompletedProcess[str]:
    script = repo / "utils" / "compare_conversions.py"
    return subprocess.run(
        [sys.executable, str(script), str(rules), "--base", base],
        env=_hermetic_environment(**env),
        capture_output=True,
        text=True,
        check=False,
    )


def _worktrees(repo: pathlib.Path) -> int:
    listing = subprocess.run(
        ["git", "worktree", "list", "--porcelain"],
        cwd=repo,
        env=_hermetic_environment(),
        capture_output=True,
        text=True,
        check=True,
    )
    return listing.stdout.count("worktree ")


def test_end_to_end_exit_statuses_and_cleanup(scratch_repo: pathlib.Path, rules: pathlib.Path) -> None:
    unchanged = _compare(scratch_repo, rules, "HEAD")
    assert (unchanged.returncode, unchanged.stdout) == (0, "All 2 conversions match HEAD.\n")
    assert _worktrees(scratch_repo) == 1

    template = scratch_repo / "sigma" / "pipelines" / "secops" / "yara_l_sections.py"
    template.write_text(template.read_text(encoding="utf-8").replace('f"  {name}:\\n"', 'f"  {name}: \\n"'), "utf-8")
    changed = _compare(scratch_repo, rules, "HEAD")
    assert (changed.returncode, changed.stdout) == (
        1,
        f"differs: {RULE.name}:yara_l\n1 of 2 conversions differ from HEAD.\n",
    )
    assert _worktrees(scratch_repo) == 1

    failed = _compare(scratch_repo, rules, "no-package")
    assert (failed.returncode, failed.stdout) == (3, "")
    assert "The conversion with no-package failed" in failed.stderr
    assert _worktrees(scratch_repo) == 1


def test_end_to_end_ignores_git_hooks(scratch_repo: pathlib.Path, rules: pathlib.Path, tmp_path: pathlib.Path) -> None:
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    hook = hooks / "post-checkout"
    hook.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    config = tmp_path / "gitconfig"
    config.write_text(f"[core]\n\thooksPath = {hooks}\n", encoding="utf-8")

    result = _compare(scratch_repo, rules, "HEAD", GIT_CONFIG_GLOBAL=str(config))

    assert (result.returncode, result.stdout) == (0, "All 2 conversions match HEAD.\n")


def test_end_to_end_ignores_git_dir_from_the_environment(
    scratch_repo: pathlib.Path, rules: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    """A run started from a git hook inherits GIT_DIR; the script must still act on its own repository."""
    other = _make_repo(tmp_path / "other")

    result = _compare(scratch_repo, rules, "HEAD", GIT_DIR=str(other / ".git"))

    assert (result.returncode, result.stdout) == (0, "All 2 conversions match HEAD.\n")
    assert _worktrees(other) == 1
    assert not (other / ".git" / "worktrees").exists()
