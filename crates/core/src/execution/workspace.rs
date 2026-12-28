//! Puts a generated test into a scratch checkout and takes it out again.
//! The checkouts are throwaway copies, never the user's working tree, but
//! each target still gets a clean tree so one test can't affect the next.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::Metadata;
use std::io::{Seek as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use super::command::{check_relative_path, TestLanguage};
use super::runner::run_test;
use super::packages::is_plain_dir;
use super::sandbox::{self, Mount};
use super::watch::Limits;

/// How a generated test enters the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaceMode {
    /// A new file. Refused if the file already exists.
    Create,
    /// Appended to an existing file, for tests that must live next to
    /// private code (a Rust `#[cfg(test)]` module).
    Append,
}

/// Makes `command`, git or one that runs git, work in a scratch checkout
/// whatever repository autoreview was started for: a git hook sets these,
/// and `git reset` would then reset the user's own repository. The user's
/// settings can also name programs by a path in the checkout (`.githooks`),
/// which would be reviewed code, so git starts none of these. Files keep
/// the line endings they were committed with, also with `core.autocrlf`. How
/// the user likes patches written and read must not decide about a fix either.
pub fn elsewhere(mut command: Command) -> Command {
    for name in [
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        // Another meaning for the paths that git is given.
        "GIT_LITERAL_PATHSPECS",
        "GIT_GLOB_PATHSPECS",
        "GIT_NOGLOB_PATHSPECS",
        "GIT_ICASE_PATHSPECS",
    ] {
        command.env_remove(name);
    }
    command.env("GIT_CONFIG_PARAMETERS", checkout_settings(std::env::var_os("GIT_CONFIG_PARAMETERS")));
    command
}

/// `settings` as `git -c` hands them on, with more after them. git reads
/// these last, so they win over all others.
fn checkout_settings(settings: Option<OsString>) -> OsString {
    let mut settings = settings.unwrap_or_default();
    if !settings.is_empty() {
        settings.push(" ");
    }
    settings.push("'core.hooksPath=/dev/null' 'core.fsmonitor=false' 'core.autocrlf=false' 'core.quotePath=false' 'diff.noprefix=false' 'apply.whitespace=nowarn'");
    settings
}

/// A submodule that a commit names.
pub struct Submodule {
    /// Relative to the checkout.
    pub path: PathBuf,
    pub commit: String,
    /// Whether the checkout has it, not only an empty directory. Never
    /// behind a link.
    pub present: bool,
}

/// Whether each part of `path` below `checkout` is a directory and no link.
/// A hostile commit can name the same path as a link and as a directory with
/// a submodule: git leaves the link, which can lead to any repository of the
/// user.
pub fn is_directory_in(checkout: &Path, path: &Path) -> bool {
    let mut place = checkout.to_path_buf();
    path.components().all(|part| {
        place.push(part);
        matches!(part, Component::Normal(_)) && place.symlink_metadata().is_ok_and(|meta| meta.is_dir())
    })
}

/// The submodules of the commit in `checkout`, without those inside them.
pub fn submodules(checkout: &Path) -> anyhow::Result<Vec<Submodule>> {
    let mut git = elsewhere(Command::new("git"));
    // Named, as git would else look for a repository around a broken one.
    let listed = finish(git.args(["--git-dir=.git", "ls-tree", "-r", "-z", "HEAD"]).current_dir(checkout))?;
    let entries = listed.split(|byte| *byte == 0).filter_map(|entry| entry.strip_prefix(b"160000 commit "));
    let parsed = entries.filter_map(|entry| {
        let tab = entry.iter().position(|byte| *byte == b'\t')?;
        let path = path_from(&entry[tab + 1..]);
        let own = checkout.join(&path).join(".git").symlink_metadata();
        let present = is_directory_in(checkout, &path) && own.is_ok_and(|meta| !meta.is_symlink());
        Some(Submodule { commit: String::from_utf8_lossy(&entry[..tab]).into_owned(), path, present })
    });
    Ok(parsed.collect())
}

/// Also those inside them. An outer one comes before its inner ones.
pub fn all_submodules(checkout: &Path) -> anyhow::Result<Vec<Submodule>> {
    let mut all = submodules(checkout)?;
    let mut done = 0;
    while let Some(outer) = all.get(done) {
        if outer.present {
            let outer = outer.path.clone();
            match submodules(&checkout.join(&outer)) {
                Ok(inner) => all.extend(inner.into_iter().map(|inner| Submodule { path: outer.join(&inner.path), ..inner })),
                // A user's own can be broken, such as one that was moved.
                Err(_) => all[done].present = false,
            }
        }
        done += 1;
    }
    Ok(all)
}

/// The copies that tests ran in so far, by checkout and whether npm packages
/// were added. Deleted when dropped.
#[derive(Default)]
pub struct Copies(Mutex<HashMap<(PathBuf, bool), CheckoutCopy>>);

impl Copies {
    /// The copy of `checkout` for the next test run, brought up to date.
    ///
    /// Runs share a copy, and only what changed in the checkout is copied
    /// again, because build tools count on what earlier builds wrote:
    /// Cargo doesn't repeat a build script just because its output is gone
    /// or is back to an older version. `build_state` is where such a tool
    /// keeps its records, which are of no use for a new copy.
    ///
    /// With `packages`, a directory to copy over it, the copy is another
    /// one. `mounts` are for directories that it then has.
    pub fn refresh(&self, checkout: &Path, build_state: &Path, packages: Option<&Path>, mounts: &[Mount]) -> anyhow::Result<PathBuf> {
        let key = (checkout.to_path_buf(), packages.is_some());
        let mut copies = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(mut copy) = copies.remove(&key) {
            // A test can leave the copy in a state that nothing can be
            // copied over, such as a directory in place of a file.
            let Err(err) = copy.update(checkout).and_then(|()| copy.check_places(checkout, mounts)) else {
                let path = copy.path.clone();
                copies.insert(key, copy);
                return Ok(path);
            };
            eprintln!("  [warn] tests go on in a new copy, without earlier builds: {err:#}");
            forget_build(build_state)?;
        }
        let copy = CheckoutCopy::new(checkout, packages)?;
        copy.check_places(checkout, mounts)?;
        let path = copy.path.clone();
        copies.insert(key, copy);
        Ok(path)
    }

    /// Has the next refresh take back what tests did in the copy, as
    /// `git reset` and `git clean` do in a checkout that tests ran in:
    /// files of the checkout are restored, and of the others only ignored
    /// ones stay.
    pub fn reset(&self, checkout: &Path, build_state: &Path) -> anyhow::Result<()> {
        let mut copies = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // No JavaScript tool counts on earlier builds, so a new copy will do.
        copies.remove(&(checkout.to_path_buf(), true));
        let key = (checkout.to_path_buf(), false);
        let Some(copy) = copies.get_mut(&key) else { return Ok(()) };
        // The update first: what is gone from the checkout by now, such as a
        // placed test, goes even when it is ignored.
        if let Err(err) = copy.update(checkout).and_then(|()| copy.compare(checkout)) {
            // Such as a directory that can't be entered.
            eprintln!("  [warn] tests go on in a new copy, without earlier builds: {err:#}");
            copies.remove(&key);
            forget_build(build_state)?;
        }
        Ok(())
    }

    /// Deletes the copies of `checkout`, and with them what builds count on.
    pub fn discard(&self, checkout: &Path, build_state: &Path) -> anyhow::Result<()> {
        let mut copies = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        copies.retain(|(of, _), _| of != checkout);
        forget_build(build_state)
    }

    /// Deletes all copies. The cache has to go too, for what builds count on.
    pub fn clear(&self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }

    #[cfg(test)]
    pub fn path_of(&self, checkout: &Path) -> PathBuf {
        self.0.lock().unwrap()[&(checkout.to_path_buf(), false)].path.clone()
    }

    /// Puts a directory where the next update deletes `src/lib.rs`.
    #[cfg(test)]
    pub fn break_copy_of(&self, checkout: &Path) {
        let file = self.path_of(checkout).join("src/lib.rs");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
    }
}

const INDEX_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 10 } else { 120 });

/// Brings the copy `$2` up to date with the checkout, the current
/// directory, using the lists in `$1`.
const UPDATE: &str = r#"
xargs -0 -r -a "$1/old" sh -c 'cd "$0" && exec rm -f -- "$@"' "$2" &&
{ xargs -0 -r -a "$1/old-dirs" sh -c 'cd "$0" && exec rmdir -- "$@"' "$2" 2>/dev/null || true; } &&
xargs -0 -r -a "$1/new-dirs" sh -c 'cd "$0" && exec mkdir -p -- "$@"' "$2" &&
xargs -0 -r -a "$1/new" cp -a --parents --remove-destination -t "$2" --
"#;

/// A copy of a checkout. Once a test has run there, only sandboxed
/// commands may write to it: the test may have put links in it.
struct CheckoutCopy {
    path: PathBuf,
    /// When the copy was made, as file times have it.
    made: (i64, i64),
    /// The checkout when it was last copied, or what `compare` found.
    listing: HashSet<Entry>,
}

impl CheckoutCopy {
    /// `added` is a directory to copy over it.
    fn new(checkout: &Path, added: Option<&Path>) -> anyhow::Result<Self> {
        // Not `TempDir`, which can't delete all that a test can leave.
        let path = tempfile::tempdir()?.keep().canonicalize()?;
        let mut copy = Self { path, made: (0, 0), listing: listing(checkout)? };
        // File times are kept: build tools compare them with what they
        // built in an earlier run.
        finish(Command::new("cp").args(["-a", "-T", "--"]).arg(checkout).arg(&copy.path))?;
        if let Some(added) = added {
            finish(Command::new("cp").args(["-a", "-T", "--"]).arg(added).arg(&copy.path))?;
        }
        copy.made = FileState::of(&tempfile::tempfile()?.metadata()?).changed;
        // Only `git diff-index` minds an old index.
        let _ = copy.refresh_index(checkout);
        Ok(copy)
    }

    /// Has the copy's git index hold the copied files' own times and inode
    /// numbers, or `git diff-index` calls all of them changed. The config
    /// is the checkout's: a test may have changed the copy's.
    fn refresh_index(&self, checkout: &Path) -> anyhow::Result<()> {
        let checkout = &checkout.canonicalize()?;
        self.refresh_index_of(checkout, Path::new(""))?;
        let submodules = all_submodules(checkout)?.into_iter().filter(|submodule| submodule.present);
        submodules.map(|submodule| submodule.path).try_for_each(|path| self.refresh_index_of(checkout, &path))
    }

    /// `repository` is the checkout itself or a submodule, relative to it.
    fn refresh_index_of(&self, checkout: &Path, repository: &Path) -> anyhow::Result<()> {
        let (original, tree) = (checkout.join(repository), self.path.join(repository));
        let mut command = elsewhere(sandbox::writing_only(&self.path, &[checkout]));
        command.arg("env").arg(argument("GIT_INDEX_FILE=", &tree.join(".git/index"))).arg("git");
        command.arg(argument("--git-dir=", &original.join(".git"))).arg(argument("--work-tree=", &tree));
        // All facts that git can compare, whatever the user's own setting: a
        // test's git may not see that.
        command.args(["-c", "core.checkStat=default", "-c", "core.trustctime=true"]);
        // Git LFS would want to write to the checkout, and git then gives up
        // on all files. This way only the files in LFS are left out.
        command.args(["-c", "filter.lfs.clean=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false"]);
        // Without git, or in a checkout that isn't a repository, there is
        // nothing to refresh.
        command.args(["update-index", "-q", "--refresh"]).current_dir(&self.path);
        // A test can leave a pipe that git waits on for ever.
        let run = run_test(command, TestLanguage::Go, INDEX_TIMEOUT, &Limits::default(), str::to_string)?;
        anyhow::ensure!(!run.outcome.was_stopped(), "git did not finish with its index");
        Ok(())
    }

    fn update(&mut self, checkout: &Path) -> anyhow::Result<()> {
        let listing = listing(checkout)?;
        let lists_dir = tempfile::tempdir()?;
        let (checkout, lists) = (&checkout.canonicalize()?, &lists_dir.path().canonicalize()?);
        let write = |name: &str, paths: Vec<&[u8]>| std::fs::write(lists.join(name), paths.join(&0));
        let (old_dirs, old) = paths(self.listing.difference(&listing));
        let (new_dirs, new) = paths(listing.difference(&self.listing));
        let new_index = new.iter().any(|path| path.ends_with(b"/.git/index"));
        write("old", old)?;
        write("old-dirs", old_dirs)?;
        write("new", new)?;
        write("new-dirs", new_dirs)?;
        let mut command = sandbox::writing_only(&self.path, &[checkout, lists]);
        command.args(["sh", "-c", UPDATE, "sh"]).arg(lists).arg(&self.path);
        finish(command.current_dir(checkout))?;
        if new_index {
            self.refresh_index(checkout)?;
        }
        self.listing = listing;
        Ok(())
    }

    /// Fails if a test has put a link on the way to where something will be
    /// mounted: bwrap follows links, and makes directories that are missing,
    /// out of the sandbox.
    fn check_places(&self, checkout: &Path, mounts: &[Mount]) -> anyhow::Result<()> {
        for mount in mounts {
            let place = self.path.join(mount.at.strip_prefix(checkout)?);
            anyhow::ensure!(is_plain_dir(&place), "a test replaced {}", mount.at.display());
        }
        Ok(())
    }

    /// Makes `listing` say what is in the copy, without the ignored files,
    /// so that the next update puts right all that differs. This only looks
    /// at the copy and runs no git there: a test could have changed its
    /// config.
    fn compare(&mut self, checkout: &Path) -> anyhow::Result<()> {
        let copied = listing(&self.path)?;
        let by_path: HashMap<_, _> = copied.iter().map(|entry| (&entry.path, entry)).collect();
        let current = listing(checkout)?;
        let (same, differ): (Vec<_>, Vec<_>) =
            current.into_iter().partition(|entry| by_path.get(&entry.path).is_some_and(|found| self.is_intact(checkout, entry, found)));
        // A build tool may have built the test's version, so the restored
        // file has to look new.
        let (_, stale) = paths(differ.iter());
        if !stale.is_empty() {
            finish(with_paths(Command::new("xargs").args(["-0", "touch", "-h", "-c", "--"]), &stale)?.current_dir(checkout))?;
        }
        let same: HashMap<_, _> = same.into_iter().map(|entry| (entry.path.clone(), entry)).collect();
        let known: HashSet<_> = differ.iter().map(|entry| &entry.path).chain(same.keys()).collect();
        let extra: Vec<_> = copied.iter().filter(|entry| !known.contains(&entry.path)).collect();
        let hidden = self.self_ignoring(&extra);
        let ignored = ignored(checkout, &extra)?;
        let changed: Vec<_> = copied
            .into_iter()
            .filter(|entry| !same.contains_key(&entry.path) && !ignored.contains(&entry.git_path()))
            .filter(|entry| !entry.path.ancestors().any(|dir| hidden.contains(dir)))
            .collect();
        self.listing = same.into_values().chain(changed).collect();
        Ok(())
    }

    /// Whether `found` in the copy is still what `entry` of `checkout` is.
    fn is_intact(&self, checkout: &Path, entry: &Entry, found: &Entry) -> bool {
        let (Some(original), Some(state)) = (&entry.state, &found.state) else {
            return entry.state == found.state;
        };
        if (original.modified, original.len, original.mode) != (state.modified, state.len, state.mode) {
            return false;
        }
        // A test can put back the time of a file it changed.
        let paths = [checkout.join(&entry.path), self.path.join(&entry.path)];
        let same = |[original, copied]: [Option<Vec<u8>>; 2]| original.is_some() && original == copied;
        state.changed < self.made
            || if state.is_file() {
                same(paths.map(|path| std::fs::read(path).ok()))
            } else {
                same(paths.map(|path| Some(std::fs::read_link(path).ok()?.into_os_string().into_encoded_bytes())))
            }
    }

    /// Those directories among `extra`, all of which are only in the copy,
    /// that hold a `.gitignore` for all of their files. Python tools such
    /// as uv and tox make those.
    fn self_ignoring(&self, extra: &[&Entry]) -> HashSet<PathBuf> {
        let ignores_all = |entry: &&&Entry| {
            entry.path.ends_with(".gitignore")
                // Not a link, which would be read outside the sandbox.
                && entry.state.as_ref().is_some_and(|state| state.is_file() && state.len < 4096)
                && std::fs::read_to_string(self.path.join(&entry.path))
                    .is_ok_and(|text| text.lines().any(|line| line.trim_end() == "*"))
        };
        extra.iter().filter(ignores_all).filter_map(|entry| entry.path.parent()).map(Path::to_path_buf).collect()
    }
}

/// Those of `entries`, which are not in `checkout`, that its ignore rules
/// cover, as `Entry::git_path` gives them.
fn ignored(checkout: &Path, entries: &[&Entry]) -> anyhow::Result<HashSet<Vec<u8>>> {
    let paths: Vec<_> = entries.iter().map(|entry| entry.git_path()).collect();
    if paths.is_empty() {
        return Ok(HashSet::new());
    }
    // git doesn't answer for a path inside a submodule. The innermost comes
    // first here, and the checkout itself last.
    let mut repositories = vec![(b"./".to_vec(), true)];
    repositories.extend(all_submodules(checkout)?.iter().map(|submodule| {
        let path = Path::new(".").join(&submodule.path).join("");
        (path.into_os_string().into_encoded_bytes(), submodule.present)
    }));
    let mut found = HashSet::new();
    let mut rest = paths;
    for (repository, present) in repositories.iter().rev() {
        let (inside, others) = rest.into_iter().partition::<Vec<_>, _>(|path| path.starts_with(repository));
        rest = others;
        // Its own directory is in the checkout and can't be ignored.
        let inside: Vec<_> = inside.iter().map(|path| &path[repository.len()..]).filter(|path| !path.is_empty()).collect();
        let inside: Vec<_> = inside.into_iter().filter(|path| *path != b".git/" && !path.starts_with(b".git/")).collect();
        if *present && !inside.is_empty() {
            let ignored = ignored_in(&checkout.join(path_from(repository)), &inside)?;
            found.extend(ignored.into_iter().filter(|path| !path.is_empty()).map(|path| [&repository[..], &path].concat()));
        }
    }
    Ok(found)
}

/// Those of `paths` that the ignore rules of `repository` cover.
pub(super) fn ignored_in(repository: &Path, paths: &[&[u8]]) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut git = elsewhere(Command::new("git"));
    git.args(["check-ignore", "--no-index", "-z", "--stdin"]).current_dir(repository);
    let output = with_paths(&mut git, paths)?.output()?;
    // 1 means that none is ignored.
    let error = String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(matches!(output.status.code(), Some(0 | 1)), "git check-ignore failed: {}", error.trim());
    Ok(output.stdout.split(|byte| *byte == 0).map(<[u8]>::to_vec).collect())
}

/// Gives `command` a list of paths, each ended by a zero byte, as its input.
fn with_paths<'a>(command: &'a mut Command, paths: &[impl AsRef<[u8]>]) -> anyhow::Result<&'a mut Command> {
    let mut list = tempfile::tempfile()?;
    for path in paths {
        list.write_all(path.as_ref())?;
        list.write_all(&[0])?;
    }
    list.rewind()?;
    Ok(command.stdin(list))
}

impl Drop for CheckoutCopy {
    fn drop(&mut self) {
        if let Err(err) = delete(&self.path) {
            eprintln!("  [warn] could not delete the tests' copy {}: {err}", self.path.display());
        }
    }
}

/// Deletes a copy. Its own path is not inside the sandbox, so it is a
/// directory whatever tests did, and links below it are not followed.
pub fn delete(dir: &Path) -> anyhow::Result<()> {
    // `rm` alone fails on a directory without permissions.
    let _ = Command::new("chmod").args(["-R", "u+rwX", "--"]).arg(dir).output();
    finish(Command::new("rm").args(["-rf", "--"]).arg(dir)).map(drop)
}

/// Deletes `build_state`, a path in the cache. Tests can write to the
/// cache and may have put a link there, so this runs in a sandbox.
fn forget_build(build_state: &Path) -> anyhow::Result<()> {
    let (Some(cache), Some(name)) = (build_state.parent(), build_state.file_name()) else { return Ok(()) };
    let cache = cache.canonicalize()?;
    let mut command = sandbox::writing_only(&cache, &[]);
    let script = "chmod -R u+rwX -- \"$1\" 2>/dev/null; exec rm -rf -- \"$1\"";
    finish(command.args(["sh", "-c", script, "sh"]).arg(cache.join(name))).map(drop)
}

/// Deletes all that is in the cache. Where tests ran without bubblewrap, a link
/// there leads to nothing that they could not write to themselves.
pub(super) fn empty_cache(cache: &Path, has_bubblewrap: bool) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(cache)? {
        let path = entry?.path();
        if has_bubblewrap { forget_build(&path)? } else { delete(&path)? }
    }
    Ok(())
}

/// One path of a checkout. A file that changes becomes another entry.
#[derive(PartialEq, Eq, Hash)]
struct Entry {
    /// Relative, and starting with `./` so that no command takes it for an
    /// option.
    path: PathBuf,
    /// `None` for a directory.
    state: Option<FileState>,
}

#[derive(PartialEq, Eq, Hash)]
struct FileState {
    modified: Option<SystemTime>,
    len: u64,
    /// The kind of file and its permissions.
    mode: u32,
    /// When anything about the file last changed. Not kept by a copy.
    changed: (i64, i64),
}

impl FileState {
    fn of(meta: &Metadata) -> Self {
        #[cfg(unix)]
        let (mode, changed) = {
            use std::os::unix::fs::MetadataExt as _;
            (meta.mode(), (meta.ctime(), meta.ctime_nsec()))
        };
        #[cfg(not(unix))]
        let (mode, changed) = (0, (0, 0));
        Self { modified: meta.modified().ok(), len: meta.len(), mode, changed }
    }

    /// A regular file.
    fn is_file(&self) -> bool {
        self.mode & 0o170_000 == 0o100_000
    }
}

impl Entry {
    /// The path as git's ignore rules want it: a directory ends in `/`.
    fn git_path(&self) -> Vec<u8> {
        let mut path = self.path.as_os_str().as_encoded_bytes().to_vec();
        if self.state.is_none() {
            path.push(b'/');
        }
        path
    }
}

fn listing(checkout: &Path) -> anyhow::Result<HashSet<Entry>> {
    let mut listing = HashSet::new();
    let mut dirs = vec![PathBuf::from(".")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(checkout.join(&dir))? {
            let entry = entry?;
            let path = dir.join(entry.file_name());
            // Does not follow a link.
            let meta = entry.metadata()?;
            if meta.is_dir() {
                dirs.push(path.clone());
            }
            let state = (!meta.is_dir()).then(|| FileState::of(&meta));
            listing.insert(Entry { path, state });
        }
    }
    Ok(listing)
}

/// The paths of `entries`: directories, the deepest first, and the rest.
fn paths<'a>(entries: impl Iterator<Item = &'a Entry>) -> (Vec<&'a [u8]>, Vec<&'a [u8]>) {
    let (mut dirs, mut files) = (Vec::new(), Vec::new());
    for entry in entries {
        let paths = if entry.state.is_none() { &mut dirs } else { &mut files };
        paths.push(entry.path.as_os_str().as_encoded_bytes());
    }
    dirs.sort_unstable_by(|a, b| b.cmp(a));
    (dirs, files)
}

/// A path that git printed.
pub(super) fn path_from(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    let path = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(bytes);
    #[cfg(not(unix))]
    let path = String::from_utf8_lossy(bytes).into_owned();
    path.into()
}

/// `path` with `start` in front, as one argument.
fn argument(start: &str, path: &Path) -> OsString {
    let mut text = OsString::from(start);
    text.push(path);
    text
}

/// Runs `command` and returns its output, or its error output as an error.
pub(super) fn finish(command: &mut Command) -> anyhow::Result<Vec<u8>> {
    let output = command.output()?;
    let program = command.get_program().to_string_lossy();
    let error = String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(output.status.success(), "{program} failed on a scratch checkout: {}", error.trim());
    Ok(output.stdout)
}

/// Restores the file to what it was when dropped.
pub struct PlacedTest {
    path: PathBuf,
    existed: bool,
    original: Vec<u8>,
}

impl PlacedTest {
    fn restore(&self) -> std::io::Result<()> {
        if self.existed {
            std::fs::write(&self.path, &self.original)
        } else {
            std::fs::remove_file(&self.path)
        }
    }
}

impl Drop for PlacedTest {
    fn drop(&mut self) {
        if let Err(err) = self.restore() {
            eprintln!(
                "  [warn] could not remove the generated test {}: {err}",
                self.path.display()
            );
        }
    }
}

/// Writes `code` at `file` (relative to `checkout`) and leaves it there,
/// for keeping a generated test as a regression test.
pub fn keep_test(
    checkout: &Path,
    file: &str,
    code: &str,
    mode: PlaceMode,
) -> anyhow::Result<PathBuf> {
    let placed = place_test(checkout, file, code, mode)?;
    let path = placed.path.clone();
    std::mem::forget(placed);
    Ok(path)
}

/// Writes `code` at `file` (relative to `checkout`).
pub fn place_test(
    checkout: &Path,
    file: &str,
    code: &str,
    mode: PlaceMode,
) -> anyhow::Result<PlacedTest> {
    check_relative_path(file)?;
    let path = checkout.join(file);
    // A symlink in the reviewed tree could point the write outside it.
    let mut ancestor = path.parent();
    while let Some(dir) = ancestor {
        if dir == checkout {
            break;
        }
        anyhow::ensure!(
            !dir.symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_symlink()),
            "'{file}' goes through a symbolic link"
        );
        ancestor = dir.parent();
    }
    let existing = match path.symlink_metadata() {
        Ok(meta) => {
            anyhow::ensure!(meta.is_file(), "'{file}' is not a regular file");
            Some(std::fs::read(&path)?)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    let contents = match (mode, &existing) {
        (PlaceMode::Create, Some(_)) => anyhow::bail!("'{file}' already exists; use append"),
        (PlaceMode::Create, None) => code.as_bytes().to_vec(),
        (PlaceMode::Append, None) => anyhow::bail!("'{file}' does not exist; use create"),
        (PlaceMode::Append, Some(bytes)) => {
            let mut joined = bytes.clone();
            if !joined.ends_with(b"\n") {
                joined.push(b'\n');
            }
            joined.push(b'\n');
            joined.extend_from_slice(code.as_bytes());
            joined
        }
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let placed = PlacedTest {
        path: path.clone(),
        existed: existing.is_some(),
        original: existing.unwrap_or_default(),
    };
    std::fs::write(&path, contents)?;
    Ok(placed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_works_elsewhere_than_in_the_repository_of_a_hook() {
        let git = elsewhere(Command::new("git"));
        for left_out in ["GIT_DIR", "GIT_LITERAL_PATHSPECS"] {
            assert!(git.get_envs().any(|(name, value)| name == left_out && value.is_none()), "{left_out}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn git_elsewhere_starts_no_program_from_the_checkout() {
        use std::os::unix::fs::PermissionsExt;
        let checkout = tempfile::tempdir().unwrap();
        let hook = checkout.path().join("hooks/post-index-change");
        std::fs::create_dir(checkout.path().join("hooks")).unwrap();
        std::fs::write(&hook, "#!/bin/sh\necho started >> started\n").unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = |mut git: Command, args: &[&str]| assert!(git.args(args).current_dir(checkout.path()).status().unwrap().success());
        // Always with something new: git runs the hook only if it writes the
        // index.
        let changes = std::cell::Cell::new(0);
        let add = |git: Command| {
            changes.set(changes.get() + 1);
            std::fs::write(checkout.path().join("file"), "x".repeat(changes.get())).unwrap();
            run(git, &["add", "-A"]);
        };
        run(Command::new("git"), &["init", "-q"]);
        let started = checkout.path().join("started");
        for (key, value) in [("core.hooksPath", "hooks"), ("core.fsmonitor", "hooks/post-index-change")] {
            run(Command::new("git"), &["config", key, value]);
            add(elsewhere(Command::new("git")));
            // From `git -c`, which started a hook that started autoreview.
            let mut git = Command::new("git");
            git.env("GIT_CONFIG_PARAMETERS", checkout_settings(Some(format!("'{key}'='{value}'").into())));
            add(git);
            assert!(!started.exists(), "{key}");
            add(Command::new("git"));
            std::fs::remove_file(&started).unwrap();
            run(Command::new("git"), &["config", "--unset", key]);
        }
    }

    #[test]
    fn created_file_is_removed_on_drop() {
        let checkout = tempfile::tempdir().unwrap();
        let placed = place_test(
            checkout.path(),
            "tests/repro.rs",
            "#[test] fn t() {}",
            PlaceMode::Create,
        )
        .unwrap();
        assert!(checkout.path().join("tests/repro.rs").is_file());
        drop(placed);
        assert!(!checkout.path().join("tests/repro.rs").exists());
    }

    #[test]
    fn a_kept_test_stays_in_the_tree() {
        let checkout = tempfile::tempdir().unwrap();
        let path = keep_test(
            checkout.path(),
            "clamp_test.go",
            "package clamp",
            PlaceMode::Create,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "package clamp");
        assert!(keep_test(
            checkout.path(),
            "clamp_test.go",
            "package clamp",
            PlaceMode::Create
        )
        .is_err());
    }

    #[test]
    fn appended_file_is_restored_on_drop() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir(checkout.path().join("src")).unwrap();
        std::fs::write(checkout.path().join("src/lib.rs"), "pub fn f() {}").unwrap();
        let placed = place_test(
            checkout.path(),
            "src/lib.rs",
            "#[cfg(test)] mod r {}",
            PlaceMode::Append,
        )
        .unwrap();
        let joined = std::fs::read_to_string(checkout.path().join("src/lib.rs")).unwrap();
        assert_eq!(joined, "pub fn f() {}\n\n#[cfg(test)] mod r {}");
        drop(placed);
        assert_eq!(
            std::fs::read_to_string(checkout.path().join("src/lib.rs")).unwrap(),
            "pub fn f() {}"
        );
    }

    #[test]
    fn create_refuses_to_overwrite() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::write(checkout.path().join("a_test.go"), "package a").unwrap();
        assert!(place_test(checkout.path(), "a_test.go", "x", PlaceMode::Create).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_write_through_a_symlink() {
        let checkout = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), checkout.path().join("link")).unwrap();
        assert!(place_test(checkout.path(), "link/x_test.go", "x", PlaceMode::Create).is_err());
        assert!(!outside.path().join("x_test.go").exists());
    }
}
