# Installation

The package needs Python 3.11 to 3.15 and pySigma 2.4.1 or newer. pip installs pySigma for you.

## Installing into a new environment

A new virtual environment is the safest choice. All pySigma packages in one environment, such as backends and
pipelines, share a single pySigma, and some still need an older one. To install into an environment you already have,
read [Installing into an existing environment](#installing-into-an-existing-environment) first.

First check that `python3 --version` (on Windows, `py --version`) shows 3.11 to 3.15. If it doesn't, use a supported
interpreter in the first command below, for example `python3.12` (on Windows, `py -3.12`).

```bash
python3 -m venv secops-env
source secops-env/bin/activate      # fish: activate.fish; csh: activate.csh
pip install --upgrade sigma-cli pysigma-backend-google-secops
```

On Windows, create the environment with `py -m venv secops-env` and activate it with `secops-env\Scripts\activate`.
PowerShell may first need `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` to allow the
activation script to run.

Activate the environment again in each new terminal before running `sigma` or your own Python scripts.

To use the backend only from Python, `pip install pysigma-backend-google-secops` in the new environment is enough.

## Upgrading

In the activated environment:

```bash
pip install --upgrade sigma-cli pysigma-backend-google-secops
```

If you use the backend only from Python, leave out `sigma-cli`.

## Don't use sigma-cli's plugin commands

Install and upgrade this package with pip, not with sigma-cli's plugin commands. pySigma's plugin directory still
points `secops` at the old AttackIQ package, so `sigma plugin install secops` replaces this package with an old release
of that one. With pySigma 2.x, sigma-cli then fails with an `ImportError` on every command, including
`sigma plugin uninstall`. `sigma plugin upgrade` doesn't update this package either.

If `sigma plugin install secops` has already been run, restore this package with:

```bash
pip uninstall pysigma-backend-secops
pip install --force-reinstall --no-deps pysigma-backend-google-secops
```

## Installing into an existing environment

The install command below upgrades the environment's sigma-cli and pySigma, or adds them, which can break other pySigma
packages installed there, such as backends and pipelines. First save the list of installed packages, so you can
undo the install:

```bash
pip freeze > before.txt
```

If the environment has AttackIQ's `pysigma-backend-secops`, uninstall it next. The two packages contain the same
files, so uninstalling the old one after installing this one deletes this package's files too. This package's
backend is still selected with `-t secops` in sigma-cli.

```bash
pip uninstall pysigma-backend-secops
```

Then install, and check the result:

```bash
pip install --upgrade sigma-cli pysigma-backend-google-secops
pip check
```

pip may print a dependency-conflict error during the install; the install still completes. If `pip check` lists
another pySigma package, such as a backend or pipeline, the installed version of that package doesn't work with the
pySigma this package needs. Undo the install, and use a new environment for this package instead, as in
[Installing into a new environment](#installing-into-a-new-environment).

To undo, uninstall this package (and sigma-cli, if `before.txt` doesn't list it), then reinstall the saved versions.
This also brings back AttackIQ's package if you had it. Dependencies the install added stay installed, which is
harmless.

```bash
pip uninstall pysigma-backend-google-secops
pip install -r before.txt
```

If you installed without saving `before.txt`, set up a new environment for your other pySigma packages instead of
repairing this one. Install them there together with sigma-cli, if you use it, so pip picks versions that work with
them, and use that environment for them from now on. For example:

```bash
python3 -m venv other-env
source other-env/bin/activate      # fish: activate.fish; csh: activate.csh
pip install sigma-cli pysigma-backend-elasticsearch
```

On Windows, create and activate the environment as described in
[Installing into a new environment](#installing-into-a-new-environment).

If you uninstalled AttackIQ's package after installing this one, restore this package's files with:

```bash
pip install --force-reinstall --no-deps pysigma-backend-google-secops
```
