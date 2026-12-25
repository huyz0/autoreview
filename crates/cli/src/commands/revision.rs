use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use autoreview_core::execution::python::worktrees;
use autoreview_core::execution::workspace::elsewhere;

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
    let snapshot = tempfile::tempdir()?;
    let git_dir = snapshot.path().join(".git");
    let object_format = git_path_value(repo_root, &["rev-parse", "--show-object-format"])?;
    let object_dir = git_path_value(
        repo_root,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ],
    )?;
    let shallow_file = git_path_value(
        repo_root,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "shallow",
        ],
    )?;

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

/// `checkout_snapshot` for running code of `repo`: also with the submodules
/// that the user has, each at the commit that `commit` names.
pub(super) fn checkout_to_run(repo: &Path, commit: &str) -> anyhow::Result<tempfile::TempDir> {
    let snapshot = checkout_snapshot(repo, commit)?;
    // `git worktree add` leaves submodules out, but another worktree can
    // have them.
    let mut sources = vec![repo.to_path_buf()];
    sources.extend(worktrees(repo));
    add_submodules(&sources, snapshot.path())?;
    Ok(snapshot)
}

/// Fills the empty directories that `checkout` has for submodules, from
/// those of `sources`. One that none of them has stays empty, as after `git
/// clone`.
fn add_submodules(sources: &[PathBuf], checkout: &Path) -> anyhow::Result<()> {
    let listed = elsewhere(Command::new("git")).args(["ls-tree", "-r", "-z", "HEAD"]).current_dir(checkout).output()?;
    anyhow::ensure!(listed.status.success(), "git ls-tree failed: {}", String::from_utf8_lossy(&listed.stderr).trim());
    for entry in listed.stdout.split(|byte| *byte == 0) {
        let Some(entry) = entry.strip_prefix(b"160000 commit ") else { continue };
        let Some((commit, path)) = std::str::from_utf8(entry).ok().and_then(|entry| entry.split_once('\t')) else { continue };
        for submodule in sources.iter().map(|source| source.join(path)) {
            let Some(snapshot) = submodule_at(&submodule, commit) else { continue };
            add_submodules(&[submodule], snapshot.path())?;
            let place = checkout.join(path);
            std::fs::remove_dir(&place)?;
            std::fs::rename(snapshot.keep(), place)?;
            break;
        }
    }
    Ok(())
}

/// A checkout of `commit` of the submodule in `dir`, if it is there.
fn submodule_at(dir: &Path, commit: &str) -> Option<tempfile::TempDir> {
    // In an empty directory, git would find the repository around it.
    let is_submodule = dir.join(".git").exists();
    is_submodule.then(|| checkout_snapshot(dir, commit).ok()).flatten()
}

pub(super) fn git_path_value(repo_root: &Path, args: &[&str]) -> anyhow::Result<String> {
    Ok(String::from_utf8(git_bytes(repo_root, args)?)?
        .trim_end_matches(['\r', '\n'])
        .to_owned())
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

    fn commit(dir: &Path, file: &str, text: &str) -> String {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(file), text).unwrap();
        let author = ["-c", "user.name=a", "-c", "user.email=a@b", "-c", "advice.addEmbeddedRepo=false"];
        for args in [&["init", "-q"][..], &["add", "."], &["commit", "-qm", "x"]] {
            git_bytes(dir, &[&author[..], args].concat()).unwrap();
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
        git_bytes(&repo, &["worktree", "add", "-q", linked.to_str().unwrap()]).unwrap();
        for reviewed in [&repo, &linked] {
            for (head, text) in [(&first, "one"), (&second, "two")] {
                let checkout = checkout_to_run(reviewed, head).unwrap();
                let read = |file: &str| std::fs::read_to_string(checkout.path().join("libs/a b").join(file)).unwrap();
                assert_eq!((read("a.txt").as_str(), read("inner/inner.txt").as_str()), (text, "inner"));
                assert_eq!(git_path_value(checkout.path(), &["status", "--porcelain"]).unwrap(), "");
            }
        }
        // One that the user doesn't have stays empty.
        std::fs::remove_dir_all(&submodule).unwrap();
        std::fs::create_dir(&submodule).unwrap();
        let checkout = checkout_to_run(&repo, &second).unwrap();
        assert_eq!(std::fs::read_dir(checkout.path().join("libs/a b")).unwrap().count(), 0);
        assert!(checkout.path().join("own.txt").exists());
    }
}
