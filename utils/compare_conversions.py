"""Check that a change doesn't alter the queries this backend generates.

Converts every Sigma rule under a directory twice, in both output formats: once with
the code of a base git revision (default ``origin/main``) and once with the code in
your working directory, uncommitted changes included. Then it compares the results
and lists every rule whose output differs.

    git fetch origin
    uvx --python 3.14 --from poetry==2.5.2 poetry run python utils/compare_conversions.py path/to/sigma/rules

Use the SigmaHQ rule set (https://github.com/SigmaHQ/sigma, the ``rules/`` directory).
Exit status: 0 when every result matches, 1 when any differ, 2 on a usage or setup error, and
3 when a conversion run failed, so nothing could be compared. ``--report FILE`` saves
both sets of results, and the environment each was made in, as JSON.

How it keeps the comparison fair:

- The base revision is checked out into a temporary git worktree, so your own
  checkout is never switched or modified. Its git commands run without hooks and
  without the environment variables that tie git to a particular repository.
  The worktree is removed afterwards, also on Ctrl-C, SIGTERM or SIGHUP. If removing
  it fails, the script prints the command that removes it,
  ``git -C <repo> worktree remove --force --force <path>``; after a SIGKILL, find the
  leftover with ``git worktree list``.
- Both conversions run in child processes of the same Python, with the same
  installed dependencies, each loading the package from its own tree. A child
  refuses to run if any of the package's modules came from anywhere else, and
  records the Python and pySigma versions it actually used.
- The script sets PYTHONHASHSEED for the children itself, as a precaution against any
  output that depends on string hashing. (The order of ``metadata.event_type``
  alternatives used to, until
  https://github.com/seanthegeek/pySigma-backend-google-secops/issues/3 was fixed.)

The script supports Linux and macOS. It disables git hooks with a path to the null
device and prints POSIX shell quoting, and CI runs it on Linux only.

Both conversions use the dependencies installed in the current environment, so a
change to dependency versions is not compared by this script.
"""

import argparse
import functools
import json
import logging
import os
import pathlib
import shlex
import signal
import subprocess
import sys
import tempfile
from types import FrameType
from typing import TypedDict

logger = logging.getLogger(__name__)

HASH_SEED = "0"
OUTPUT_FORMATS = ("default", "yara_l")
PACKAGE_PREFIXES = ("sigma.backends.secops", "sigma.pipelines.secops")

EXIT_MATCH = 0
EXIT_DIFFERENT = 1
EXIT_USAGE = 2  # argparse's own exit status for usage errors
EXIT_FAILED = 3
EXIT_INTERRUPTED = 130


class ConversionRun(TypedDict):
    """What a child process reports: the environment it ran in, and its results."""

    environment: dict[str, str]
    results: dict[str, list[str] | str]


def in_package(module_name: str) -> bool:
    """Whether ``module_name`` is part of this package (not merely a name with the same prefix)."""
    return any(module_name == prefix or module_name.startswith(prefix + ".") for prefix in PACKAGE_PREFIXES)


def check_loaded_from(code_root: pathlib.Path) -> str:
    """Make sure every loaded module of this package comes from ``code_root``; return the backend's location."""
    root = code_root.resolve()
    for name, module in list(sys.modules.items()):
        if not in_package(name):
            continue
        location = getattr(module, "__file__", None)
        if location is None or root not in pathlib.Path(location).resolve().parents:
            raise SystemExit(f"{name} was loaded from {location}, not from {code_root}")
    return str(pathlib.Path(sys.modules["sigma.backends.secops"].__file__ or "").resolve().parent)


def convert_tree(code_root: pathlib.Path, rules_dir: pathlib.Path) -> ConversionRun:
    """Convert every ``*.yml`` rule file under ``rules_dir`` with the package in ``code_root``.

    Runs inside a child process whose PYTHONPATH starts with ``code_root``. Returns the
    environment the conversions ran in and the results, keyed by
    ``"<path relative to rules_dir>:<format>"``. A result is the list of generated
    queries, or a string starting with ``"ERROR "`` when reading or converting failed.
    """
    import importlib.metadata
    import platform

    from sigma.backends.secops import SecOpsBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.secops import secops_udm_pipeline

    check_loaded_from(code_root)
    results: dict[str, list[str] | str] = {}
    for path in sorted(p for p in rules_dir.rglob("*.yml") if p.is_file()):
        name = path.relative_to(rules_dir).as_posix()
        for output_format in OUTPUT_FORMATS:
            # A new backend and a freshly parsed rule for every conversion, because the
            # pipeline changes the rule objects it converts.
            # pySigma annotates Backend.__new__'s **kwargs as dict[str, Any], so pyright rejects a valid pipeline.
            backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())  # pyright: ignore[reportArgumentType]
            try:
                text = path.read_text(encoding="utf-8")
                results[f"{name}:{output_format}"] = list(
                    backend.convert(SigmaCollection.from_yaml(text), output_format)
                )
            except Exception as error:  # noqa: BLE001 - deliberate: record every failure and keep going
                results[f"{name}:{output_format}"] = f"ERROR {type(error).__name__}: {error}"
    environment = {
        "python": platform.python_version(),
        "pysigma": importlib.metadata.version("pysigma"),
        # Checked again after converting, so modules imported during conversion count too.
        "package_loaded_from": check_loaded_from(code_root),
    }
    return {"environment": environment, "results": results}


def run_child(code_root: pathlib.Path, rules_dir: pathlib.Path, output: pathlib.Path) -> ConversionRun:
    """Convert the rules with the package in ``code_root`` in a fresh Python process."""
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = HASH_SEED
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(code_root), env.get("PYTHONPATH")]))
    command = [sys.executable, __file__, "--child", str(code_root), str(rules_dir), str(output)]
    subprocess.run(command, env=env, check=True)
    return json.loads(output.read_text(encoding="utf-8"))


def remove_worktree(repo: pathlib.Path, worktree: pathlib.Path) -> None:
    """Remove the temporary worktree, saying how to do it by hand if git refuses.

    Two ``--force`` options also remove a worktree that git still has locked as
    "initializing", which happens when a signal arrives during ``git worktree add``.
    """
    result = subprocess.run(
        git_command("worktree", "remove", "--force", "--force", str(worktree)),
        cwd=repo,
        env=git_environment(),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 0:
        return
    # A worktree that was never registered (the add failed early) needs no removal. git
    # records the path with symlinks resolved (on macOS the temporary directory is under a
    # symlink), so look for both spellings. If even listing fails, warn anyway: a spurious
    # warning is better than a silent leftover, and this runs during cleanup, so it must
    # not raise.
    listing = subprocess.run(
        git_command("worktree", "list", "--porcelain"),
        cwd=repo,
        env=git_environment(),
        capture_output=True,
        text=True,
        check=False,
    )
    if listing.returncode == 0:
        path = registered_path(listing.stdout, worktree)
        if path is None:
            return
    else:
        path = os.path.realpath(worktree)
    logger.warning(
        "Could not remove the temporary worktree: %s\nRemove it with: git -C %s worktree remove --force --force %s",
        result.stderr.strip(),
        shlex.quote(str(repo)),
        shlex.quote(path),
    )


def registered_path(porcelain: str, worktree: pathlib.Path) -> str | None:
    """Return the spelling of ``worktree`` that ``git worktree list --porcelain`` shows, or None.

    git records the path with symlinks resolved, which differs from the path the script
    created when the temporary directory is under a symlink (as on macOS). The removal
    command printed for the user only works with the recorded spelling.
    """
    listed = "\n" + porcelain + "\n"
    for path in (os.path.realpath(worktree), str(worktree)):
        if f"\nworktree {path}\n" in listed:
            return path
    return None


@functools.cache
def git_local_variables() -> frozenset[str]:
    """The environment variables that tie git to one particular repository.

    git exports some of them to hooks, so a run started from a hook would otherwise act on
    that repository. githooks(5) says a hook that runs git elsewhere should clear these
    variables, using the list ``git rev-parse --local-env-vars`` prints as its example, so the
    list comes from git itself. Besides repository locations, it includes variables that carry
    configuration, such as ``GIT_CONFIG_PARAMETERS`` from a ``git -c`` invocation.
    """
    output = subprocess.run(["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True, check=True).stdout
    return frozenset(output.split())


def git_command(*args: str) -> list[str]:
    """Build a git command that runs no hooks: the temporary worktree is internal to this script."""
    return ["git", "-c", f"core.hooksPath={os.devnull}", *args]


def git_environment() -> dict[str, str]:
    """The current environment without the variables that tie git to a particular repository."""
    local = git_local_variables()
    return {name: value for name, value in os.environ.items() if name not in local}


def git(*args: str, cwd: pathlib.Path) -> str:
    """Run a git command in ``cwd`` and return its standard output."""
    return subprocess.run(
        git_command(*args), cwd=cwd, env=git_environment(), check=True, capture_output=True, text=True
    ).stdout.strip()


def raise_on_signal(signum: int, frame: FrameType | None) -> None:
    """Turn SIGTERM and SIGHUP into an exception, so the worktree cleanup still runs."""
    raise SystemExit(128 + signum)


def main() -> int:
    if len(sys.argv) == 5 and sys.argv[1] == "--child":
        code_root, rules_dir, output = (pathlib.Path(arg) for arg in sys.argv[2:])
        try:
            run = convert_tree(code_root, rules_dir)
        except KeyboardInterrupt:  # Ctrl-C reaches the child too; the parent reports it
            return EXIT_INTERRUPTED
        output.write_text(json.dumps(run, sort_keys=True), encoding="utf-8")
        return EXIT_MATCH

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = argparse.ArgumentParser(description="Check that a change doesn't alter the generated queries.")
    parser.add_argument("rules_dir", type=pathlib.Path, help="directory of Sigma rules (searched recursively)")
    parser.add_argument("--base", default="origin/main", help="git revision to compare against (default: origin/main)")
    parser.add_argument("--report", type=pathlib.Path, help="also save both sets of results to this JSON file")
    args = parser.parse_args()

    rules_dir = args.rules_dir.resolve()
    if not rules_dir.is_dir():
        parser.error(f"{args.rules_dir} is not a directory")
    if not any(p.is_file() for p in rules_dir.rglob("*.yml")):
        parser.error(f"no *.yml files found under {args.rules_dir}")
    if args.report is not None and (args.report.is_dir() or not args.report.parent.is_dir()):
        parser.error(f"{args.report} must be a file name in an existing directory")

    repo = pathlib.Path(__file__).resolve().parent.parent
    try:
        git_local_variables()
    except subprocess.CalledProcessError as error:
        parser.error(f"could not run `git rev-parse --local-env-vars`: {error.stderr.strip() or error}")
    except OSError as error:
        parser.error(f"could not run git: {error}")
    try:
        git("rev-parse", "--git-dir", cwd=repo)
    except subprocess.CalledProcessError:
        parser.error(f"{repo} is not a git repository")
    try:
        base_commit = git("rev-parse", "--verify", "--quiet", f"{args.base}^{{commit}}", cwd=repo)
    except subprocess.CalledProcessError:
        parser.error(f"{args.base!r} is not a git revision here; run `git fetch origin`, or pass --base")

    signal.signal(signal.SIGTERM, raise_on_signal)
    if hasattr(signal, "SIGHUP"):  # not available on Windows
        signal.signal(signal.SIGHUP, raise_on_signal)

    with tempfile.TemporaryDirectory() as scratch_name:
        scratch = pathlib.Path(scratch_name)
        base_tree = scratch / "base"
        running = args.base
        try:
            # Inside the try, so a signal during `worktree add` still reaches the cleanup below.
            try:
                git("worktree", "add", "--quiet", "--detach", str(base_tree), base_commit, cwd=repo)
            except subprocess.CalledProcessError as error:
                logger.error("Could not check out %s: %s", args.base, error.stderr.strip())
                return EXIT_FAILED
            logger.info("Converting with %s (%s)...", args.base, base_commit[:12])
            base = run_child(base_tree, rules_dir, scratch / "base.json")
            running = "the working directory"
            logger.info("Converting with the working directory...")
            head = run_child(repo, rules_dir, scratch / "head.json")
        except subprocess.CalledProcessError as error:
            logger.error(
                "The conversion with %s failed (exit status %s), so nothing was compared.", running, error.returncode
            )
            return EXIT_FAILED
        except KeyboardInterrupt:
            logger.error("Interrupted.")
            return EXIT_INTERRUPTED
        finally:
            # No `git worktree prune`: it would also drop the user's own worktrees whose
            # directories happen to be missing, for example on an unmounted drive.
            remove_worktree(repo, base_tree)

    if args.report is not None:
        report = {
            "base": {"revision": args.base, "commit": base_commit, **base},
            "working_directory": head,
        }
        args.report.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    base_results = base["results"]
    head_results = head["results"]
    keys = base_results.keys() | head_results.keys()
    changed = sorted(key for key in keys if base_results.get(key) != head_results.get(key))
    for key in changed:
        print(f"differs: {key}")
    if changed:
        print(f"{len(changed)} of {len(keys)} conversions differ from {args.base}.")
        return EXIT_DIFFERENT
    print(f"All {len(keys)} conversions match {args.base}.")
    return EXIT_MATCH


if __name__ == "__main__":
    sys.exit(main())
