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
        return list(map(os.path.normpath, filter(None, os.fsdecode(file.read()).split("\0"))))


def _below(path, directory):
    return path == directory or path.startswith(os.path.join(directory, ""))


def _in_checkout(path):
    """`path`, or the same path in the checkout if it is a source path."""
    if not isinstance(path, str) or not os.path.isabs(path) or _below(path, CHECKOUT):
        return path
    library = os.path.dirname(os.path.abspath(os.__file__))
    for spelling in (os.path.normpath(path), os.path.realpath(path)):
        for root in ROOTS:
            if not _below(spelling, root):
                continue
            rest = os.path.relpath(spelling, root)
            # The environment can be in the repository, or around it.
            installed = {"site-packages", "dist-packages"}.intersection(rest.split(os.sep))
            if installed or _below(spelling, library) and not _below(root, library):
                return path
            moved = os.path.normpath(os.path.join(CHECKOUT, rest))
            nearest = moved
            while not os.path.lexists(nearest):
                nearest = os.path.dirname(nearest)
            if os.path.isdir(nearest) and not os.listdir(nearest):
                break  # A submodule, which a checkout has no files of.
            if os.path.exists(moved):
                return moved
            # A link in a commit can lead out of the repository.
            if _is_tracked(rest) and not os.path.islink(moved):
                return moved
            break
    return path


def _is_tracked(path):
    """Whether a commit has the file or directory. If not, such as a clone or
    a submodule, it is not part of what is reviewed."""
    if not TRACKED:
        TRACKED.update(_paths_in("tracked"))
    return path in TRACKED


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


def _named_in_pth_files(directory):
    """The paths in the `.pth` files of a directory of `sys.path`."""
    found = []
    if str(directory).endswith(("site-packages", "dist-packages")):
        for line in map(str.strip, _lines_of_pth_files(directory)):
            if line and not line.startswith(("#", "import ", "import\t")):
                found.append(os.path.normpath(os.path.join(directory, line)))
    return found


def _with_hidden(paths):
    """`paths` with those that Python left out because the sandbox hides the
    user's repository, each in its place: after the directory that names it."""
    found = []
    for directory in paths:
        found.append(directory)
        for path in _named_in_pth_files(directory):
            moved = _in_checkout(path)
            if moved != path and moved not in paths and moved not in found and os.path.isdir(moved):
                found.append(moved)
    return found


def _has_module(path):
    return os.path.lexists(path) or os.path.lexists(path + ".py")


class _Removed:
    """Finds a module as if the working tree, which is last in `sys.path`,
    didn't have what a commit has and this checkout doesn't."""

    def __init__(self, changed):
        # Each with a slash at its end.
        self.changed = {os.path.join(old, ""): os.path.join(new, "") for old, new in changed}

    def _is_removed(self, directory, name):
        path = os.path.join(str(directory), "")
        if not path.startswith(tuple(self.changed)):
            return False
        old = next(old for old in self.changed if path.startswith(old))
        found = self.changed[old] + path[len(old):] + name
        # The cheap questions first: this runs for each import.
        if not _has_module(path + name) or _has_module(found):
            return False
        found = os.path.relpath(found, CHECKOUT)
        return _is_tracked(found) or _is_tracked(found + ".py")

    def find_spec(self, name, path=None, target=None):
        last = name.rpartition(".")[2]
        entries = list(sys.path if path is None else path)
        left = [entry for entry in entries if not self._is_removed(entry, last)]
        if left == entries:
            return None
        for finder in sys.meta_path:
            if finder is not self and hasattr(finder, "find_spec"):
                spec = finder.find_spec(name, left, target)
                if spec is not None:
                    return spec
        raise ModuleNotFoundError("No module named " + repr(name), name=name)


def _use_checkout():
    # PYTHONPATH, and an editable install that is a path in a `.pth` file.
    paths = [_in_checkout(path) for path in sys.path]
    changed = [(old, new) for old, new in zip(sys.path, paths) if old != new]
    # The working tree stays, but last: it has what no commit has, such as
    # the files of submodules, and what a package says about itself.
    sys.path[:] = _with_hidden(paths) + [old for old, _ in changed]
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
    if changed:
        sys.meta_path.insert(0, _Removed(changed))


def _change_loaded_modules():
    """A line of a `.pth` file can load a module: setuptools does so for a
    namespace package, which then has a path in the working tree."""
    for name, module in list(sys.modules.items()):
        file, path = getattr(module, "__file__", None), getattr(module, "__path__", None)
        if _in_checkout(file) != file:
            del sys.modules[name]
            parent, _, child = name.rpartition(".")
            if parent in sys.modules:
                vars(sys.modules[parent]).pop(child, None)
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
    TRACKED = set()
    _use_checkout()
_run_the_other_sitecustomize()
