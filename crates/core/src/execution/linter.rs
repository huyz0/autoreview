//! Runs a linter that builds the reviewed code, which can start build scripts
//! and macros of it, within limits. An ordinary review does this without
//! `--execute`.

use std::io::{Read as _, Seek as _};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use autoreview_schema::ExecutionConfig;

use super::watch::Limits;

/// More than a linter reports of any project, and little enough to be read into
/// memory.
const MOST_OUTPUT: u64 = 512 << 20;
/// Read of what it says besides its results.
const MOST_MESSAGES: u64 = 1 << 20;

pub struct LinterRun {
    pub output: Output,
    /// Why it was stopped, such as "stopped, as it took longer than 1800 s". The
    /// output is what it printed until then.
    pub stopped: Option<String>,
}

/// Runs `command`, which writes to `dir`. It stays in autoreview's process
/// group, so that Ctrl-C ends it too. What it leaves behind goes on, such as the
/// server of a compiler cache, unless it is stopped.
pub fn run_linter(command: &mut Command, dir: &Path, config: &ExecutionConfig) -> std::io::Result<LinterRun> {
    let (mut stdout, mut stderr) = (tempfile::tempfile()?, tempfile::tempfile()?);
    let limits = Limits::for_linter(&config.limits, vec![dir.to_path_buf(), std::env::temp_dir()]);
    let timeout = Some(config.linter_timeout_sec).filter(|limit| *limit > 0);
    let started = Instant::now();
    let mut child = command.stdin(Stdio::null()).stdout(stdout.try_clone()?).stderr(stderr.try_clone()?).spawn()?;
    let mut watch = limits.watch(child.id());
    let (status, stopped) = loop {
        if let Some(status) = child.try_wait()? {
            break (status, None);
        }
        let stop = if timeout.is_some_and(|limit| started.elapsed() >= Duration::from_secs(limit)) {
            Some(format!("stopped, as it took longer than {} s (execution.linterTimeoutSec)", config.linter_timeout_sec))
        } else if stdout.metadata()?.len().max(stderr.metadata()?.len()) > MOST_OUTPUT {
            Some(format!("stopped, as it printed more than {} MB", MOST_OUTPUT >> 20))
        } else {
            watch.look().map(|stop| stop.to_string())
        };
        if stop.is_some() {
            watch.end();
            let _ = child.kill();
            break (child.wait()?, stop);
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let read = |file: &mut std::fs::File, most: u64| {
        let mut bytes = Vec::new();
        file.rewind()?;
        file.take(most).read_to_end(&mut bytes).map(|_| bytes)
    };
    let output = Output { status, stdout: read(&mut stdout, MOST_OUTPUT)?, stderr: read(&mut stderr, MOST_MESSAGES)? };
    Ok(LinterRun { output, stopped })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn run(script: &str, change: impl FnOnce(&mut ExecutionConfig)) -> LinterRun {
        let mut config = ExecutionConfig::default();
        change(&mut config);
        run_linter(Command::new("sh").args(["-c", script]), Path::new("."), &config).unwrap()
    }

    #[test]
    fn a_linter_is_stopped_with_all_it_started() {
        let started = Instant::now();
        // Unlike one of an earlier test run.
        let seconds = 200_000 + std::process::id();
        let slow = run(&format!("echo found; echo why >&2; sleep {seconds} & sleep {seconds}"), |config| config.linter_timeout_sec = 3);
        assert_eq!(slow.stopped.unwrap(), "stopped, as it took longer than 3 s (execution.linterTimeoutSec)");
        assert_eq!((slow.output.stdout.as_slice(), slow.output.stderr.as_slice()), (&b"found\n"[..], &b"why\n"[..]));
        assert!(!slow.output.status.success());
        let greedy = run("tail -c 400000000 /dev/zero | tail -c 400000000 | sleep 20", |config| config.limits.memory_mb = Some(200));
        assert_eq!(greedy.stopped.unwrap(), "stopped, as it used more than 200 MB of memory (execution.limits.memoryMb)");
        assert!(started.elapsed() < Duration::from_secs(15));
        let all = Command::new("ps").args(["-axo", "args="]).output().unwrap();
        assert!(!String::from_utf8_lossy(&all.stdout).contains(&seconds.to_string()));
    }

    #[test]
    fn a_linter_that_ends_is_left_alone() {
        // Its server goes on, and the output isn't waited for.
        let started = Instant::now();
        let run = run("sleep 5 & echo $!; echo warning >&2; exit 3", |config| {
            config.linter_timeout_sec = 0;
            (config.limits.memory_mb, config.limits.processes) = (Some(0), Some(0));
        });
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!((run.output.status.code(), run.stopped), (Some(3), None));
        assert_eq!(run.output.stderr, b"warning\n");
        let server = String::from_utf8(run.output.stdout).unwrap();
        assert!(Command::new("kill").args(["-0", server.trim()]).status().unwrap().success());
    }

    #[test]
    fn a_missing_linter_is_told_apart() {
        let error = run_linter(&mut Command::new("no-such-linter"), Path::new("."), &ExecutionConfig::default()).err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }
}
