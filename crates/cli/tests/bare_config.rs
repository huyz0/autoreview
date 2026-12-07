use std::path::Path;
use std::process::Command as GitCommand;

use assert_cmd::Command;
use autoreview_test_support::init_repo;
use predicates::prelude::*;

const CONFIG: &str = ".autoreview/config.yaml";
const MATCH: &str = "triage:\n  sensitivePaths: [lib.rs]\n";
const MISS: &str = "triage:\n  sensitivePaths: [unrelated/**]\n";

fn git(repo: &Path, args: &[&str]) -> String {
    let output = GitCommand::new("git").args(args).current_dir(repo).output().unwrap();
    assert!(output.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap().trim_end().to_owned()
}

fn bare_repo(source: &Path, tip: &str) -> tempfile::TempDir {
    let bare = tempfile::tempdir().unwrap();
    git(bare.path(), &["init", "--quiet", "--bare", "-b", "main"]);
    let objects = git(source, &["rev-parse", "--path-format=absolute", "--git-path", "objects"]);
    std::fs::write(bare.path().join("objects/info/alternates"), format!("{objects}\n")).unwrap();
    git(bare.path(), &["update-ref", "refs/heads/main", tip]);
    bare
}

fn review(repo: &Path, base: &str, head: &str) -> Command {
    let mut command = Command::cargo_bin("autoreview").unwrap();
    command.current_dir(repo).args([
        "diff", "--base", base, "--head", head, "--static-only", "--tier", "quick",
    ]);
    command
}

#[test]
fn bare_config_uses_the_explicit_head_and_worktree_config_stays_local() {
    let source = init_repo(&[("lib.rs", "pub fn version() -> u32 { 1 }\n")]);
    let base = git(source.path(), &["rev-parse", "HEAD"]);
    source.commit(&[("lib.rs", "pub fn version() -> u32 { 2 }\n"), (CONFIG, MATCH)], "reviewed head");
    let head = git(source.path(), &["rev-parse", "HEAD"]);
    source.commit(&[(CONFIG, MISS)], "different default head");
    let other_head = git(source.path(), &["rev-parse", "HEAD"]);
    let bare = bare_repo(source.path(), &other_head);
    std::fs::create_dir_all(bare.path().join(".autoreview")).unwrap();
    std::fs::write(bare.path().join(CONFIG), MISS).unwrap();

    review(bare.path(), &base, &head)
        .assert().success().stdout(predicate::str::contains("sensitivePathHit"));
    assert!(!bare.path().join("lib.rs").exists());

    review(source.path(), &base, &head)
        .assert().success().stdout(predicate::str::contains("sensitivePathHit").not());
}

#[test]
fn bare_config_is_optional() {
    let source = init_repo(&[("lib.rs", "pub fn version() -> u32 { 1 }\n")]);
    let base = git(source.path(), &["rev-parse", "HEAD"]);
    source.commit(&[("lib.rs", "pub fn version() -> u32 { 2 }\n")], "change");
    let head = git(source.path(), &["rev-parse", "HEAD"]);
    let bare = bare_repo(source.path(), &head);
    review(bare.path(), &base, &head).assert().success();
}

#[test]
fn bare_config_reports_invalid_yaml_and_rejects_symlinks() {
    let source = init_repo(&[("lib.rs", "pub fn version() -> u32 { 1 }\n")]);
    let base = git(source.path(), &["rev-parse", "HEAD"]);
    source.commit(&[(CONFIG, "triage: [")], "invalid yaml");
    let invalid = git(source.path(), &["rev-parse", "HEAD"]);
    let blob = git(source.path(), &["rev-parse", &format!("HEAD:{CONFIG}")]);
    git(source.path(), &["update-index", "--cacheinfo", "120000", &blob, CONFIG]);
    git(source.path(), &["commit", "--quiet", "-m", "replace config with symlink"]);
    let symlink = git(source.path(), &["rev-parse", "HEAD"]);
    let bare = bare_repo(source.path(), &symlink);

    review(bare.path(), &base, &invalid)
        .assert().failure().stderr(predicate::str::contains(format!("parse {invalid}:{CONFIG}")));
    review(bare.path(), &base, &symlink)
        .assert().failure().stderr(predicate::str::contains("must be a regular file"));
}
