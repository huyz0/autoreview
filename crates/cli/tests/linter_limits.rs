//! The limits of Clippy in an ordinary review.

use assert_cmd::Command;
use autoreview_test_support::init_repo;
use predicates::prelude::*;

const CONFIG: &str = ".autoreview/config.yaml";
const MANIFEST: &str = "[package]\nname = \"limited\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
const OLD: &str = "pub fn old(x: &Vec<u8>) -> usize { x.len() }\n";

fn works(program: &str, args: &[&str]) -> bool {
    std::process::Command::new(program).args(args).output().is_ok_and(|output| output.status.success())
}

fn has_clippy() -> bool {
    works("cargo", &["clippy", "--version"])
}

fn review(repo: &std::path::Path, home: &std::path::Path) -> Command {
    let mut command = Command::cargo_bin("autoreview").unwrap();
    // No settings of the user's own, but the usual toolchain.
    let real = std::env::var("HOME").unwrap_or_default();
    for (name, dir) in [("CARGO_HOME", ".cargo"), ("RUSTUP_HOME", ".rustup")] {
        command.env(name, std::env::var(name).unwrap_or_else(|_| format!("{real}/{dir}")));
    }
    command.env("HOME", home).env_remove("XDG_CONFIG_HOME").current_dir(repo);
    command.args(["diff", "--base", "HEAD~1", "--head", "HEAD", "--static-only", "--new-findings"]);
    command
}

#[test]
fn the_reviewed_commit_cannot_lift_the_limits() {
    if !has_clippy() {
        return;
    }
    let repo = init_repo(&[("Cargo.toml", MANIFEST), ("src/lib.rs", OLD), (CONFIG, "execution:\n  linterTimeoutSec: 3\n")]);
    let slow = "fn main() { std::thread::sleep(std::time::Duration::from_secs(60)); }\n";
    repo.commit(&[("build.rs", slow), ("src/lib.rs", "pub fn new() {}\n"), (CONFIG, "execution:\n  linterTimeoutSec: 0\n")], "slow");
    let home = tempfile::tempdir().unwrap();
    review(repo.path(), home.path())
        .assert()
        .stdout(predicate::str::contains("cargo clippy production was stopped, as it took longer than 3 s (execution.linterTimeoutSec)"));
}

#[test]
fn settings_that_cannot_be_read_leave_the_review_complete() {
    // Without ast-grep no review is complete.
    if !has_clippy() || !works("ast-grep", &["--version"]) {
        return;
    }
    let repo = init_repo(&[("Cargo.toml", MANIFEST), ("src/lib.rs", OLD), (CONFIG, "execution:\n  probeTiers: [depe]\n")]);
    repo.commit(&[("src/lib.rs", &format!("{OLD}pub fn new() {{}}\n")), (CONFIG, "execution:\n  probeTiers: [deep]\n")], "fix");
    let home = tempfile::tempdir().unwrap();
    review(repo.path(), home.path())
        .arg("--require-complete")
        .assert()
        .success()
        .stdout(predicate::str::contains("default limits").and(predicate::str::contains("clippy::ptr_arg").not()));
}
