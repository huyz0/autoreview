"""Has Python import a package from a scratch checkout.

An editable install (`pip install -e .`, `uv sync`) points at the directory
it was made in, the user's working tree. Python runs this file at its start,
after it has read what the installed packages say about where they are, and
before any test. Here each such path is changed to the same one in the
checkout. A module that the checkout doesn't have stays missing.
"""

import itertools
import os
import pkgutil
import sys
from importlib.machinery import (
    BYTECODE_SUFFIXES,
    EXTENSION_SUFFIXES,
    SOURCE_SUFFIXES,
    ExtensionFileLoader,
    FileFinder,
    SourceFileLoader,
    SourcelessFileLoader,
)

SUFFIXES = EXTENSION_SUFFIXES + SOURCE_SUFFIXES + BYTECODE_SUFFIXES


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
        for root, _ in ROOTS:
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


def _is_tracked(path, commits="tracked"):
    """Whether a commit has the file or directory: any commit, or the one
    that is checked out in a worktree."""
    if commits not in TRACKED:
        TRACKED[commits] = frozenset(_paths_in(commits))
    return path in TRACKED[commits]


def _change(places):
    """Changes a dictionary of modules and where they are in place. A module
    that is not there any more is left out, or it would fail to load instead
    of being missing."""
    for name, place in list(places.items()):
        if isinstance(place, (list, set)):
            new = type(place)(_with_checkout(place, name))
            missing = place and not new
        elif isinstance(place, str):
            new = _place(place)
            missing = _is_code(new) and not os.path.exists(new)
        else:
            continue
        if missing:
            del places[name]
        else:
            places[name] = new


def _with_checkout(directories, package):
    """The directories of a package: those of the checkout, each before the one of the working tree if that
    has something that no commit has. `_Rest` then finds only that."""
    found = []
    for directory in directories:
        moved = _in_checkout(directory)
        if moved == directory or os.path.isdir(moved):
            found.append(moved)
        if moved != directory and _adds(directory, moved):
            found.append(directory)
            KEPT.append((os.path.normpath(directory), package))
    return found


def _place(place):
    """Where a module comes from that an install has at `place`: a file, or a
    path without `.py` or `/__init__.py`."""
    origin = place if _is_code(place) else _file_of(place)
    path = _without_suffix(place)
    found = _in_checkout(path)
    if found == path:
        found = os.path.join(_in_checkout(os.path.dirname(path)), os.path.basename(path))
    if found == path:
        return place
    if origin is None and _file_of(found) is None:
        return _in_checkout(place)
    if origin is not None and _is_new(origin) and not _hides(found, _is_init(origin)):
        return place
    if place == path:
        return found
    return _file_of(found) or found + place[len(path):]


def _is_init(file):
    return os.path.basename(file).startswith("__init__.")


def _without_suffix(place):
    if not _is_code(place):
        return place
    if _is_init(place):
        return os.path.dirname(place)
    return os.path.join(os.path.dirname(place), os.path.basename(place).partition(".")[0])


def _file_of(path):
    """The file that Python loads for the module at `path`, if any."""
    for stem in (os.path.join(path, "__init__"), path):
        for suffix in SUFFIXES:
            if os.path.isfile(stem + suffix):
                return stem + suffix
    return None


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


def _hides(path, is_package):
    """Whether what the checkout has at `path`, without a suffix, comes before
    a module of that name in the working tree. As in Python, a directory
    without `__init__.py` doesn't, except that a package which only the working
    tree has an `__init__.py` for is still the one of the checkout."""
    return _file_of(path) is not None or is_package and any(map(_is_code, _files_below(path)))


def _is_code(path):
    return path.endswith(tuple(SUFFIXES)) and os.path.basename(os.path.dirname(path)) != "__pycache__"


def _files_below(directory):
    for parent, _, names in os.walk(directory):
        yield from map(os.path.join, itertools.repeat(parent), names)


def _children(directory):
    try:
        return [os.path.join(directory, name) for name in os.listdir(directory)]
    except OSError:
        return []


def _is_new(path):
    """Whether what is checked out in the worktree of a module's file doesn't
    have it. The module can be in a directory that is a link, or be a link
    itself, which is new if git doesn't have the link."""
    path = os.path.normpath(path)
    module = _without_suffix(path)
    linked = os.path.join(os.path.realpath(os.path.dirname(module)), os.path.basename(module))
    spellings = [path, linked + path[len(module):]]
    if os.path.islink(module) and (_is_in_git(module) or _is_in_git(linked)):
        spellings.append(os.path.realpath(path))
    return not any(map(_is_in_git, spellings))


def _is_in_git(path):
    for root, commit in ROOTS:
        if _below(path, root):
            return path == root or _is_tracked(os.path.relpath(path, root), commit)
    return False


def _adds(directory, checkout):
    """Whether a directory of the working tree has a module that no commit
    has, which is what it is needed for beside the one of the checkout."""
    for path in _children(directory):
        found = os.path.join(checkout, os.path.basename(path))
        package = os.path.join(path, "__init__.py")
        if _is_code(path):
            if not _hides(_without_suffix(found), False) and _is_new(path):
                return True
        elif os.path.exists(package):
            if not _hides(found, True) and _is_new(package):
                return True
        elif os.path.isdir(path) and not os.path.islink(path) and _adds(path, found):
            return True
    return False


class _Rest(FileFinder):
    """Finds the modules in a directory of the working tree that no commit
    has. All others have to come from the checkout."""

    def __init__(self, path, checkout, packages):
        loaders = [(ExtensionFileLoader, EXTENSION_SUFFIXES), (SourceFileLoader, SOURCE_SUFFIXES), (SourcelessFileLoader, BYTECODE_SUFFIXES)]
        super().__init__(path, *loaders)
        self.checkout = checkout
        self.packages = packages

    def find_spec(self, fullname, target=None):
        spec = super().find_spec(fullname, target)
        # The directory can also be the one of a package by another name.
        if spec is None or fullname.rpartition(".")[0] not in self.packages:
            return spec
        return self.without_committed(spec, fullname)

    def without_committed(self, spec, fullname):
        found = os.path.join(self.checkout, fullname.rpartition(".")[2])
        if spec.loader is None:  # A directory without `__init__.py`.
            needed = any(_is_own_link(path) or _adds(path, found) for path in spec.submodule_search_locations)
        else:
            is_package = spec.submodule_search_locations is not None
            needed = not _hides(found, is_package) and _is_new(spec.origin)
        return spec if needed else None


def _modules_of(finder, prefix=""):
    """For `pkgutil`, which looks for itself what is in a directory."""
    for name, is_package in pkgutil.iter_importer_modules.dispatch(FileFinder)(finder, prefix):
        name_here = name[len(prefix):]
        spec = FileFinder.find_spec(finder, name_here)
        if spec is not None and finder.without_committed(spec, name_here) is not None:
            yield name, is_package


def _packages_at(path):
    """The names of the packages for which the checkout's directory comes
    before `path`. There are none if Python got to `path` in another way: from
    a directory above the repository, or through a link that git doesn't have,
    such as one in the environment. That stays the working tree."""
    found = set()
    for kept, package in KEPT:
        if _below(path, kept):
            parts = [part for part in os.path.relpath(path, kept).split(os.sep) if part != "."]
            if not _has_own_link(os.path.realpath(kept), parts):
                found.add(".".join(filter(None, [package, *parts])))
    return found


def _has_own_link(directory, parts):
    for part in parts:
        directory = os.path.join(directory, part)
        if _is_own_link(directory):
            return True
        directory = os.path.realpath(directory)
    return False


def _is_own_link(path):
    """Whether `path` is a link that git doesn't have."""
    return os.path.islink(path) and not _is_in_git(os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)))


def _finder_for(path):
    checkout = _in_checkout(path)
    packages = _packages_at(os.path.normpath(path)) if checkout != path and os.path.isdir(path) else None
    if not packages:
        raise ImportError("not a directory of the working tree", path=path)
    return _Rest(path, checkout, packages)


def _use_checkout():
    # PYTHONPATH, and an editable install that is a path in a `.pth` file.
    paths = [_in_checkout(path) for path in sys.path]
    working_tree = [old for old, new in zip(sys.path, paths) if old != new]
    # The working tree stays, but last: it has what no commit has, such as
    # the files of submodules, and what a package says about itself.
    sys.path[:] = _with_hidden(paths) + working_tree
    KEPT.extend((os.path.normpath(path), "") for path in working_tree)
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
    pkgutil.iter_importer_modules.register(_Rest, _modules_of)
    sys.path_hooks.insert(0, _finder_for)
    sys.path_importer_cache.clear()


def _change_loaded_modules():
    """A line of a `.pth` file can load a module: setuptools does so for a
    namespace package, which then has a path in the working tree."""
    for name, module in list(sys.modules.items()):
        file, path = getattr(module, "__file__", None), getattr(module, "__path__", None)
        found = _with_checkout(path, name) if isinstance(path, list) else None
        if _in_checkout(file) != file or path and found == []:
            del sys.modules[name]
            parent, _, child = name.rpartition(".")
            if parent in sys.modules:
                vars(sys.modules[parent]).pop(child, None)
        elif found is not None:
            module.__path__ = found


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
    ROOTS = [(root, "head" + str(at)) for at, root in enumerate(_paths_in("roots"))]
    ROOTS.sort(key=lambda root: len(root[0]), reverse=True)
    TRACKED = {}
    # The directories of the working tree that stay behind those of the
    # checkout, and the package that each belongs to: none on `sys.path`.
    KEPT = []
    _use_checkout()
_run_the_other_sitecustomize()
