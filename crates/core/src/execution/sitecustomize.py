"""Has Python import a package from a scratch checkout.

An editable install (`pip install -e .`, `uv sync`) points at the directory
it was made in, the user's working tree. Python runs this file at its start,
after it has read what the installed packages say about where they are, and
before any test. Here each such path is changed to the same one in the
checkout. A module that the checkout doesn't have stays missing.
"""

import os
import sys


def _paths_in(name):
    """The paths in a file beside this one, each with a zero byte after it."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name), "rb") as file:
        return list(filter(None, os.fsdecode(file.read()).split("\0")))


def _below(path, directory):
    return path == directory or path.startswith(os.path.join(directory, ""))


def _in_checkout(path):
    """`path`, or the same path in the checkout if it is a source path."""
    if not isinstance(path, str) or not os.path.isabs(path) or _below(path, CHECKOUT):
        return path
    library = os.path.dirname(os.path.abspath(os.__file__))
    spellings = (os.path.normpath(path), os.path.realpath(path))
    for spelling in spellings:
        for root in ROOTS:
            if not _below(spelling, root):
                continue
            rest = os.path.relpath(spelling, root)
            # The environment can be in the repository, or around it.
            installed = {"site-packages", "dist-packages"}.intersection(rest.split(os.sep))
            if installed or _below(spelling, library) and not _below(root, library):
                return path
            moved = os.path.normpath(os.path.join(CHECKOUT, rest))
            # A checkout has an empty directory for a submodule.
            missing = not os.path.exists(moved) or os.path.isdir(moved) and not os.listdir(moved)
            kept = any(_below(any_spelling, directory) for any_spelling in spellings for directory in KEPT)
            # setuptools makes some builds of links to the sources.
            return path if missing and kept and "__editable__" not in rest else moved
    return path


def _change(paths):
    """Changes a dictionary of modules and their paths in place."""
    for name, path in list(paths.items()):
        if isinstance(path, (list, set)):
            paths[name] = type(path)(map(_in_checkout, path))
        else:
            paths[name] = _in_checkout(path)


def _lines_of_pth_files(directory):
    lines = []
    try:
        for name in sorted(os.listdir(directory)):
            if name.endswith(".pth"):
                lines += _lines(os.path.join(directory, name))
    except OSError:
        pass
    return lines


def _lines(path):
    # Python also goes on without a file that it can't read.
    try:
        with open(path, encoding="utf-8", errors="replace") as file:
            return file.read().splitlines()
    except OSError:
        return []


def _named_in_pth_files():
    """The paths in the `.pth` files. Python leaves out the ones that don't
    exist, and the sandbox hides the user's repository."""
    found = []
    for directory in list(sys.path):
        if directory.endswith(("site-packages", "dist-packages")):
            for line in map(str.strip, _lines_of_pth_files(directory)):
                if line and not line.startswith(("#", "import ", "import\t")):
                    found.append(os.path.normpath(os.path.join(directory, line)))
    return found


class _Metadata:
    """Finds what a package of the working tree says about itself, such as its
    version, and no module. A legacy install has that beside the sources."""

    def __init__(self, paths):
        self.paths = paths

    def find_spec(self, name, path=None, target=None):
        return None

    def find_distributions(self, context=None):
        try:
            from importlib.metadata import DistributionFinder, MetadataPathFinder
        except ImportError:  # Python 3.7
            return []
        if "path" in vars(context or DistributionFinder.Context()):
            return []
        name = getattr(context, "name", None)
        return MetadataPathFinder.find_distributions(DistributionFinder.Context(name=name, path=self.paths))


def _use_checkout():
    # PYTHONPATH, and an editable install that is a path in a `.pth` file.
    paths = [_in_checkout(path) for path in sys.path]
    left = [old for old, new in zip(sys.path, paths) if old != new]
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
        for table in ("_redirections", "known_source_files", "submodule_search_locations"):
            tables.append(getattr(finder, table, None))
    for table in tables:
        if isinstance(table, dict):
            _change(table)
    _change_loaded_modules()
    if left:
        sys.meta_path.append(_Metadata(left))


def _change_loaded_modules():
    """A line of a `.pth` file can load a module: setuptools does so for a
    namespace package, which then has a path in the working tree."""
    for name, module in list(sys.modules.items()):
        file, path = getattr(module, "__file__", None), getattr(module, "__path__", None)
        if _in_checkout(file) != file:
            del sys.modules[name]
        elif isinstance(path, list):
            module.__path__ = list(map(_in_checkout, path))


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


if "AUTOREVIEW_CHECKOUT" in os.environ:
    CHECKOUT = os.environ["AUTOREVIEW_CHECKOUT"]
    # The longest first: a worktree can be in the main one.
    ROOTS = sorted(_paths_in("roots"), key=len, reverse=True)
    KEPT = _paths_in("kept")
    _use_checkout()
_run_the_other_sitecustomize()
