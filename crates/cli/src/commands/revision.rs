use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use autoreview_core::execution::python::worktrees;
use autoreview_core::execution::workspace::{elsewhere, is_directory_in, submodules};

pub(crate) fn repository_root(cwd: &Path) -> Option<PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(cwd)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(
        Path::new(
            std::str::from_utf8(&output.stdout)
                .ok()?
                .trim_end_matches(['\r', '\n']),
        )
        .components()
        .collect(),
    )
}

pub(super) fn resolve_commit(repo_root: &Path, reference: &str) -> anyhow::Result<String> {
    let output = Command::new("git")
        .args([
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{reference}^{{commit}}"),
        ])
        .current_dir(repo_root)
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "could not resolve Git ref '{reference}': {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub(super) fn compare_protobuf(
    repo: &Path,
    head_root: &Path,
    base: &str,
    head: &str,
    globs: &[String],
) -> anyhow::Result<Vec<autoreview_schema::AgentFinding>> {
    // Include both sides of renames so message identity survives a file move.
    let paths = git_path_value(
        repo,
        &[
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            &format!("{base}...{head}"),
            "--",
        ],
    )?;
    let changed: Vec<_> = paths
        .split('\0')
        .filter(|path| path.ends_with(".proto"))
        .map(str::to_owned)
        .collect();
    if changed.is_empty() {
        return Ok(Vec::new());
    }
    let snapshot = merge_base_snapshot(repo, base, head)?;
    autoreview_core::run_protobuf_policy(snapshot.path(), head_root, &changed, globs)
}

/// The files that differ between the merge base and `head`, with both names of
/// one that moved.
pub(super) fn changed_paths(repo: &Path, base: &str, head: &str) -> anyhow::Result<Vec<String>> {
    let paths = git_path_value(repo, &["diff", "--name-only", "--no-renames", "-z", &format!("{base}...{head}"), "--"])?;
    Ok(paths.split_terminator('\0').map(str::to_owned).collect())
}

pub(super) fn compare_postgres_required_columns(
    repo: &Path,
    head_root: &Path,
    base: &str,
    head: &str,
    paths: &[String],
    config: &autoreview_schema::artifact_config::PostgresRequiredColumns,
) -> anyhow::Result<Vec<autoreview_schema::AgentFinding>> {
    if config.migrations.is_empty() || !paths.iter().any(|path| path.ends_with(".sql")) {
        return Ok(Vec::new());
    }
    let snapshot = merge_base_snapshot(repo, base, head)?;
    autoreview_core::run_postgres_required_column_policy(snapshot.path(), head_root, paths, config)
}

pub(super) fn changed_workflow_paths(
    repo: &Path,
    base: &str,
    head: &str,
) -> anyhow::Result<Vec<String>> {
    let files = git_path_value(
        repo,
        &[
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            &format!("{base}...{head}"),
            "--",
            ".github/workflows/",
        ],
    )?;
    Ok(files
        .split_terminator('\0')
        .filter(|path| autoreview_core::is_workflow_path(path))
        .map(str::to_owned)
        .collect())
}

pub(super) fn compare_openapi(
    repo: &Path,
    head_root: &Path,
    base: &str,
    head: &str,
    patterns: &[String],
) -> anyhow::Result<autoreview_core::analyzers::openapi_contract::ContractComparison> {
    use autoreview_core::analyzers::openapi_contract::{
        compare_contract, contract_matcher, removed_contract, ContractComparison, RULE_ID,
    };

    let base = merge_base(repo, base, head)?;
    let matcher = contract_matcher(patterns)?;
    let list = |commit: &str| -> anyhow::Result<BTreeSet<String>> {
        let paths = git_path_value(
            repo,
            &["ls-tree", "--full-tree", "-r", "--name-only", "-z", commit],
        )?;
        Ok(paths
            .split_terminator('\0')
            .filter(|path| matcher.is_match(path))
            .map(str::to_owned)
            .collect())
    };
    let previous = list(&base)?;
    let current = list(head)?;
    let mut result = ContractComparison::default();
    if base == head || previous.is_empty() {
        return Ok(result);
    }
    let base_snapshot = checkout_snapshot(repo, &base)?;
    let renamed = git_path_value(
        repo,
        &[
            "diff",
            "--name-status",
            "--diff-filter=R",
            "--find-renames",
            "-z",
            &base,
            head,
            "--",
        ],
    )?;
    let renamed: Vec<_> = renamed.split_terminator('\0').collect();
    let (renames, remainder) = renamed.as_chunks::<3>();
    anyhow::ensure!(
        remainder.is_empty(),
        "git returned an incomplete OpenAPI rename record"
    );
    let renamed: BTreeMap<_, _> = renames
        .iter()
        .map(|[_, previous, current]| (*previous, *current))
        .collect();
    for path in previous {
        let target = renamed.get(path.as_str()).copied().unwrap_or(&path);
        if !current.contains(target) {
            result.findings.push(removed_contract(&path));
            continue;
        }
        match compare_contract(base_snapshot.path(), head_root, &path, target) {
            Ok(comparison) => {
                result.findings.extend(comparison.findings);
                result.coverage.extend(comparison.coverage);
            }
            Err(error) => result
                .coverage
                .push(autoreview_schema::AnalysisCoverageIssue {
                    analyzer: "oasdiff".into(),
                    reason: "contract_check_failed".into(),
                    scope: "file".into(),
                    path: Some(target.into()),
                    line: None,
                    rule: Some(RULE_ID.into()),
                    detail: format!(
                        "OpenAPI compatibility for {target} could not be checked: {error:#}"
                    ),
                }),
        }
    }
    Ok(result)
}

pub(super) fn compare_java_nullability(
    repo: &Path,
    head_root: &Path,
    base: &str,
    head: &str,
    paths: &[String],
) -> anyhow::Result<Vec<autoreview_schema::AgentFinding>> {
    if !paths.iter().any(|path| path.ends_with(".java")) {
        return Ok(Vec::new());
    }
    let snapshot = merge_base_snapshot(repo, base, head)?;
    Ok(autoreview_core::run_nullability_regressions(
        snapshot.path(),
        head_root,
        paths,
    ))
}

pub(super) fn merge_base_snapshot(
    repo: &Path,
    base: &str,
    head: &str,
) -> anyhow::Result<tempfile::TempDir> {
    let merge_base = merge_base(repo, base, head)?;
    checkout_snapshot(repo, &merge_base)
}

pub(super) fn merge_base(repo: &Path, base: &str, head: &str) -> anyhow::Result<String> {
    git_path_value(repo, &["merge-base", base, head])
}

/// External analyzers need a filesystem, and some need Git history. Share
/// the local object store but give the review its own HEAD, index and files.
pub(super) fn checkout_snapshot(repo_root: &Path, head: &str) -> anyhow::Result<tempfile::TempDir> {
    snapshot_of(|args| git_path_value(repo_root, args), "", head)
}

/// `git` answers questions about the repository that `head` is in, and
/// `config` is for all that git does in the checkout, now and later.
fn snapshot_of(git: impl Fn(&[&str]) -> anyhow::Result<String>, config: &str, head: &str) -> anyhow::Result<tempfile::TempDir> {
    let snapshot = tempfile::tempdir()?;
    let git_dir = snapshot.path().join(".git");
    let object_format = git(&["rev-parse", "--show-object-format"])?;
    let object_dir = git(&["rev-parse", "--path-format=absolute", "--git-path", "objects"])?;
    let shallow_file = git(&["rev-parse", "--path-format=absolute", "--git-path", "shallow"])?;

    let init = elsewhere(Command::new("git"))
        .current_dir(snapshot.path())
        .args([
            "init",
            "--quiet",
            "--template=",
            &format!("--object-format={object_format}"),
        ])
        .output()?;
    anyhow::ensure!(
        init.status.success(),
        "could not initialize review checkout: {}",
        String::from_utf8_lossy(&init.stderr).trim()
    );
    let made = std::fs::read_to_string(git_dir.join("config"))?;
    std::fs::write(git_dir.join("config"), made + config)?;
    std::fs::write(
        git_dir.join("objects/info/alternates"),
        format!("{object_dir}\n"),
    )?;
    match std::fs::copy(shallow_file, git_dir.join("shallow")) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let checkout = elsewhere(Command::new("git"))
        .current_dir(snapshot.path())
        .args([
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.longpaths=true",
            "-c",
        ])
        .arg(format!(
            "core.hooksPath={}",
            git_dir.join("disabled-hooks").display()
        ))
        .args(["checkout", "--detach", "--quiet", head, "--"])
        .output()?;
    anyhow::ensure!(
        checkout.status.success(),
        "could not check out review commit {head}: {}",
        String::from_utf8_lossy(&checkout.stderr).trim()
    );
    Ok(snapshot)
}

/// A checkout for running code, and the submodules that it lacks.
pub(super) struct Runnable {
    pub(super) checkout: tempfile::TempDir,
    pub(super) missing: Vec<PathBuf>,
}

impl Runnable {
    /// The submodules that are there, each with those inside it that are
    /// missing.
    fn submodules(&self) -> anyhow::Result<BTreeMap<PathBuf, Vec<&PathBuf>>> {
        let there = submodules(self.checkout.path())?.into_iter().filter(|submodule| submodule.present);
        Ok(there.map(|submodule| {
            let inside = self.missing.iter().filter(|path| path.starts_with(&submodule.path)).collect();
            (submodule.path, inside)
        }).collect())
    }
}

/// If either lacks a submodule that it should have, leaves only those that
/// both have with the same ones missing inside. A test would else take what
/// is only there before the change for an effect of the change, also if that
/// moved or replaced a submodule.
pub(super) fn keep_common_submodules(base: &Runnable, head: &Runnable) -> anyhow::Result<()> {
    if base.missing.is_empty() && head.missing.is_empty() {
        return Ok(());
    }
    let (before, after) = (base.submodules()?, head.submodules()?);
    for (checkout, own, other) in [(&base.checkout, &before, &after), (&head.checkout, &after, &before)] {
        for (path, _) in own.iter().filter(|(path, inside)| other.get(*path) != Some(*inside)) {
            std::fs::remove_dir_all(checkout.path().join(path))?;
            std::fs::create_dir(checkout.path().join(path))?;
        }
    }
    Ok(())
}

/// `checkout_snapshot` for running code of `repo`: also with the submodules
/// that the user has, each at the commit that `commit` names.
pub(super) fn checkout_to_run(repo: &Path, commit: &str) -> anyhow::Result<Runnable> {
    let checkout = checkout_snapshot(repo, commit)?;
    // `git worktree add` leaves submodules out, but another worktree can
    // have them.
    let mut sources = vec![repo.to_path_buf()];
    sources.extend(worktrees(repo));
    let missing = add_submodules(&sources, checkout.path())?;
    Ok(Runnable { checkout, missing })
}

/// Fills the empty directories that `checkout` has for submodules, from
/// those of `sources`. Returns those that none of them has, which stay
/// empty, as after `git clone`.
fn add_submodules(sources: &[PathBuf], checkout: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut missing = Vec::new();
    for submodule in submodules(checkout)? {
        let directory = checkout.join(&submodule.path);
        let places: Vec<_> = sources.iter().map(|source| source.join(&submodule.path)).collect();
        let mut usable = places.iter().filter(|_| is_directory_in(checkout, &submodule.path));
        let Some(snapshot) = usable.find_map(|place| submodule_at(place, &submodule.commit)) else {
            missing.push(submodule.path);
            continue;
        };
        let inner = add_submodules(&places, snapshot.path())?;
        missing.extend(inner.into_iter().map(|path| submodule.path.join(path)));
        std::fs::remove_dir(&directory)?;
        std::fs::rename(snapshot.path(), directory)?;
    }
    Ok(missing)
}

/// A checkout of `commit` of the submodule in `dir`, if it is there.
fn submodule_at(dir: &Path, commit: &str) -> Option<tempfile::TempDir> {
    // In a git hook, git would always answer for the repository of the hook.
    let git = |args: &[&str]| {
        let output = elsewhere(Command::new("git")).arg("--git-dir=.git").args(args).current_dir(dir).output()?;
        anyhow::ensure!(output.status.success(), "git {} failed", args.join(" "));
        Ok(String::from_utf8(output.stdout)?.trim_end_matches(['\r', '\n']).to_owned())
    };
    // Git LFS finds what the user has. It must not ask a server for the rest,
    // which the submodule itself could name.
    let config = "[lfs]\n\turl = file:///dev/null\n[core]\n\tautocrlf = false\n\tlongpaths = true\n";
    let snapshot = snapshot_of(git, config, commit).ok()?;
    // In a partial clone, files can be missing. The first checkout leaves
    // them out and succeeds, but a reset doesn't.
    let reset = ["--git-dir=.git", "--work-tree=.", "reset", "--quiet", "--hard", commit];
    let output = elsewhere(Command::new("git")).args(reset).current_dir(snapshot.path()).output().ok()?;
    output.status.success().then_some(snapshot)
}

/// What to tell about submodules that tests do without.
pub(super) fn missing_submodules(missing: &[PathBuf]) -> Option<String> {
    let names: Vec<_> = missing.iter().map(|path| path.display().to_string()).collect();
    let text = "Tests run without these submodules, as the commit that the code needs isn't here with all its files";
    (!names.is_empty()).then(|| format!("{text} (`git submodule update --init` may fetch it): {}", names.join(", ")))
}

pub(super) fn git_path_value(repo_root: &Path, args: &[&str]) -> anyhow::Result<String> {
    Ok(String::from_utf8(git_bytes(repo_root, args)?)?
        .trim_end_matches(['\r', '\n'])
        .to_owned())
}

/// Mode and object id of `path` at `commit`, if it is there.
pub(super) fn tree_entry(repo_root: &Path, commit: &str, path: &str) -> anyhow::Result<Option<(String, String)>> {
    // `--format` would need Git 2.36.
    let entry = git_path_value(repo_root, &["ls-tree", "--full-tree", commit, "--", path])?;
    let mut fields = entry.split_whitespace();
    Ok(match (fields.next(), fields.nth(1)) {
        (Some(mode), Some(object)) => Some((mode.to_owned(), object.to_owned())),
        _ => None,
    })
}

pub(super) fn git_bytes(repo_root: &Path, args: &[&str]) -> anyhow::Result<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo_root)
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let config = ["-c", "user.name=a", "-c", "user.email=a@b", "-c", "advice.addEmbeddedRepo=false"];
        git_bytes(dir, &[&config[..], args].concat()).unwrap();
    }

    fn commit(dir: &Path, file: &str, text: &str) -> String {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(file), text).unwrap();
        for args in [&["init", "-q"][..], &["add", "."], &["commit", "-qm", "x"]] {
            git(dir, args);
        }
        git_path_value(dir, &["rev-parse", "HEAD"]).unwrap()
    }

    #[test]
    fn code_runs_with_the_submodules_of_its_commit() {
        let scratch = tempfile::tempdir().unwrap();
        let (repo, linked) = (scratch.path().join("repo"), scratch.path().join("linked"));
        let submodule = repo.join("libs/a b");
        commit(&submodule.join("inner"), "inner.txt", "inner");
        commit(&submodule, "a.txt", "one");
        let first = commit(&repo, "own.txt", "own");
        commit(&submodule, "a.txt", "two");
        let second = commit(&repo, "own.txt", "changed");
        std::fs::write(submodule.join("a.txt"), "not committed").unwrap();
        git(&repo, &["worktree", "add", "-q", linked.to_str().unwrap()]);
        for reviewed in [&repo, &linked] {
            for (head, text) in [(&first, "one"), (&second, "two")] {
                let Runnable { checkout, missing } = checkout_to_run(reviewed, head).unwrap();
                let read = |file: &str| std::fs::read_to_string(checkout.path().join("libs/a b").join(file)).unwrap();
                assert_eq!((read("a.txt").as_str(), read("inner/inner.txt").as_str()), (text, "inner"));
                assert_eq!(git_path_value(checkout.path(), &["status", "--porcelain"]).unwrap(), "");
                assert!(missing.is_empty());
            }
        }
    }

    #[test]
    fn a_missing_submodule_leaves_those_that_both_commits_have() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = scratch.path().join("repo");
        for submodule in ["moved/inner", "moved", "same", "bumped"] {
            commit(&repo.join(submodule), "a.txt", submodule);
        }
        let base = commit(&repo, "own.txt", "own");
        // As after a checkout without an update of the submodules.
        std::fs::rename(repo.join("moved"), repo.join("new")).unwrap();
        commit(&repo.join("bumped"), "a.txt", "two");
        let head = commit(&repo, "own.txt", "changed");
        std::fs::create_dir(repo.join("moved")).unwrap();
        let filled = |remove: &[&str]| {
            for dir in remove {
                std::fs::remove_dir_all(repo.join(dir)).unwrap();
            }
            let runs = [&base, &head].map(|commit| checkout_to_run(&repo, commit).unwrap());
            keep_common_submodules(&runs[0], &runs[1]).unwrap();
            runs.map(|run| {
                assert_eq!(git_path_value(run.checkout.path(), &["status", "--porcelain"]).unwrap(), "");
                Vec::from_iter(run.submodules().unwrap().into_keys())
            })
        };
        let common = ["bumped", "same"].map(PathBuf::from);
        assert_eq!(filled(&[]), [common.clone(), common]);
        std::fs::rename(repo.join("new"), repo.join("moved/x")).unwrap();
        assert_eq!(filled(&["bumped"]), [vec![PathBuf::from("same")], vec![PathBuf::from("same")]]);
        // One inside `same`: missing for both, then only after the change.
        // `moved/x` is only there in the first case.
        let nested = |file: &str| {
            commit(&repo.join("same"), file, "");
            commit(&repo, "own.txt", file)
        };
        commit(&repo.join("same/deep"), "a.txt", "deep");
        let deep = nested("b.txt");
        std::fs::remove_dir_all(repo.join("same/deep")).unwrap();
        std::fs::create_dir(repo.join("same/deep")).unwrap();
        for (base, count) in [(&deep, 2), (&head, 0)] {
            let runs = [base, &deep].map(|commit| checkout_to_run(&repo, commit).unwrap());
            keep_common_submodules(&runs[0], &runs[1]).unwrap();
            assert_eq!(runs.map(|run| run.submodules().unwrap().len()), [count, count]);
        }
    }

    #[test]
    fn the_change_decides_which_submodules_there_are() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = scratch.path().join("repo");
        commit(&repo.join("old"), "a.txt", "old");
        let base = commit(&repo, "own.txt", "own");
        commit(&repo.join("new"), "a.txt", "new");
        git(&repo, &["rm", "-q", "--cached", "old"]);
        git(&repo, &["add", "new"]);
        git(&repo, &["commit", "-qm", "x"]);
        let head = git_path_value(&repo, &["rev-parse", "HEAD"]).unwrap();
        let runs = [&base, &head].map(|commit| checkout_to_run(&repo, commit).unwrap());
        keep_common_submodules(&runs[0], &runs[1]).unwrap();
        assert_eq!(runs.map(|run| Vec::from_iter(run.submodules().unwrap().into_keys())), [[PathBuf::from("old")], [PathBuf::from("new")]]);
    }

    #[test]
    fn a_submodule_that_is_not_there_stays_empty_and_is_named() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = scratch.path().join("repo");
        let submodule = repo.join("libs/a");
        commit(&submodule.join("inner"), "inner.txt", "inner");
        commit(&submodule, "a.txt", "one");
        let head = commit(&repo, "own.txt", "own");
        let missing = || {
            let run = checkout_to_run(&repo, &head).unwrap();
            assert!(run.checkout.path().join("own.txt").exists());
            for path in &run.missing {
                assert_eq!(std::fs::read_dir(run.checkout.path().join(path)).unwrap().count(), 0);
            }
            run.missing
        };
        std::fs::remove_dir_all(submodule.join("inner")).unwrap();
        assert_eq!(missing(), [Path::new("libs/a/inner")]);
        // A partial clone, which has the commit but not all of its files.
        let object = git_path_value(&submodule, &["rev-parse", "HEAD:a.txt"]).unwrap();
        std::fs::remove_file(submodule.join(".git/objects").join(&object[..2]).join(&object[2..])).unwrap();
        assert_eq!(missing(), [Path::new("libs/a")]);
        // Another repository, without the commit.
        std::fs::remove_dir_all(&submodule).unwrap();
        commit(&submodule, "a.txt", "other");
        assert_eq!(missing(), [Path::new("libs/a")]);
        std::fs::remove_dir_all(&submodule).unwrap();
        assert_eq!(missing(), [Path::new("libs/a")]);
        std::fs::create_dir(&submodule).unwrap();
        assert_eq!(missing(), [Path::new("libs/a")]);
        assert!(missing_submodules(&missing()).unwrap().ends_with(": libs/a"));
        assert_eq!(missing_submodules(&[]), None);
    }
}
