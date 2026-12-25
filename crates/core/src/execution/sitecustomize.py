"""Has Python import a package from a scratch checkout.

An editable install (`pip install -e .`, `uv sync`) points at the directory
it was made in, the user's working tree. Python runs this file at its start,
after it has read what the installed packages say about where they are, and
before any test. Here each such path is changed to the same one in the
checkout: AUTOREVIEW_REPO in AUTOREVIEW_CHECKOUT. A module that the checkout
doesn't have stays missing.
"""

import os
import sys


def _in_checkout(path):
    """`path`, or the same path in the checkout if it is a source path."""
    if not isinstance(path, str) or not os.path.isabs(path):
        return path
    # The environment itself can be in the repository.
    if "site-packages" in path or any(_below(path, prefix) for prefix in (sys.prefix, sys.base_prefix)):
        return path
    for name in ("AUTOREVIEW_REPO", "AUTOREVIEW_REPO_AS_NAMED"):
        repo = os.environ[name]
        for spelling in (os.path.normpath(path), os.path.realpath(path)):
            if _below(spelling, repo):
                rest = os.path.relpath(spelling, repo)
                return os.path.normpath(os.path.join(os.environ["AUTOREVIEW_CHECKOUT"], rest))
    return path


def _below(path, directory):
    return path == directory or path.startswith(os.path.join(directory, ""))


def _change(paths):
    """Changes a dictionary of modules and their paths in place."""
    for name, path in list(paths.items()):
        paths[name] = [_in_checkout(part) for part in path] if isinstance(path, list) else _in_checkout(path)


def _named_in_pth_files():
    """The paths in the `.pth` files. Python leaves out the ones that don't
    exist, and the sandbox hides the user's repository."""
    found = []
    for directory in list(sys.path):
        if not directory.endswith(("site-packages", "dist-packages")) or not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if name.endswith(".pth"):
                with open(os.path.join(directory, name), encoding="utf-8", errors="replace") as file:
                    text = file.read()
                for line in map(str.strip, text.splitlines()):
                    if line and not line.startswith(("#", "import ", "import\t")):
                        found.append(os.path.normpath(os.path.join(directory, line)))
    return found


def _use_checkout():
    # PYTHONPATH, and an editable install that is a path in a `.pth` file.
    paths = [_in_checkout(path) for path in sys.path]
    for path in _named_in_pth_files():
        moved = _in_checkout(path)
        if moved != path and moved not in paths and os.path.isdir(moved):
            paths.append(moved)
    sys.path[:] = paths
    tables = []
    for name, module in list(sys.modules.items()):
        # setuptools, for a package that is not in `src`.
        if name.startswith("__editable__"):
            tables += [getattr(module, "MAPPING", None), getattr(module, "NAMESPACES", None)]
    for finder in sys.meta_path:
        # The `editables` library (hatchling, PDM), and scikit-build-core.
        tables += [getattr(finder, "_redirections", None), getattr(finder, "known_source_files", None)]
    for table in tables:
        if isinstance(table, dict):
            _change(table)


def _run_the_other_sitecustomize():
    """The one that Python would have run without this one, if any."""
    own = sys.modules.pop("sitecustomize", None)
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path[:] = [path for path in sys.path if path != here]
    try:
        import sitecustomize  # noqa: F401
    except ImportError as error:
        if error.name != "sitecustomize":
            raise
        sys.modules["sitecustomize"] = own


if "AUTOREVIEW_REPO" in os.environ and "AUTOREVIEW_CHECKOUT" in os.environ:
    _use_checkout()
_run_the_other_sitecustomize()
