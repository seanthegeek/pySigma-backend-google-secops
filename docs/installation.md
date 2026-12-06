# Installing into an existing environment

The install command upgrades the environment's sigma-cli and pySigma, or adds them, which can break other pySigma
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
[Quick Start](https://github.com/seanthegeek/pySigma-backend-google-secops#-quick-start).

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

On Windows, create and activate the environment as described in [Quick Start](https://github.com/seanthegeek/pySigma-backend-google-secops#-quick-start).

If you uninstalled AttackIQ's package after installing this one, restore this package's files with:

```bash
pip install --force-reinstall --no-deps pysigma-backend-google-secops
```
