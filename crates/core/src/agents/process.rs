//! Runs an agent CLI as a child process with the prompt on stdin and an
//! optional deadline. A prompt on stdin avoids the per-argument size limit
//! (128 KiB on Linux), which an inlined diff plus project context can pass.
//! The deadline kills a process that hangs, which `Command::output` would
//! wait on forever.

use std::io::{Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub struct ProcessOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Debug)]
pub struct DeadlineExceeded;

impl std::fmt::Display for DeadlineExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stopped at the review's wall-clock deadline")
    }
}

impl std::error::Error for DeadlineExceeded {}

fn drain<R: Read + Send + 'static>(source: Option<R>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut source) = source {
            let _ = source.read_to_end(&mut buffer);
        }
        buffer
    })
}

fn wait_until(child: &mut Child, deadline: Option<Instant>) -> anyhow::Result<ExitStatus> {
    let Some(deadline) = deadline else {
        return Ok(child.wait()?);
    };
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DeadlineExceeded.into());
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(50)));
    }
}

/// Spawns `command`, writes `stdin` to it, and collects its output. Fails
/// with `DeadlineExceeded` after killing the child if `deadline` passes.
pub fn run(
    command: &mut Command,
    stdin: &str,
    deadline: Option<Instant>,
) -> anyhow::Result<ProcessOutput> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(DeadlineExceeded.into());
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let input = stdin.to_owned();
    let mut pipe = child.stdin.take();
    let writer = std::thread::spawn(move || {
        if let Some(pipe) = pipe.as_mut() {
            // A child that exits without reading its input closes the pipe;
            // its exit status reports that, not this write.
            let _ = pipe.write_all(input.as_bytes());
        }
    });
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let status = wait_until(&mut child, deadline);
    let _ = writer.join();
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    Ok(ProcessOutput {
        status: status?,
        stdout,
        stderr,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn passes_large_input_on_stdin() {
        let input = "x".repeat(300_000);
        let output = run(Command::new("wc").arg("-c"), &input, None).unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "300000");
    }

    #[test]
    fn kills_a_process_that_outlives_the_deadline() {
        let started = Instant::now();
        let error = run(
            Command::new("sleep").arg("30"),
            "",
            Some(Instant::now() + Duration::from_millis(200)),
        )
        .err()
        .unwrap();
        assert!(error.downcast_ref::<DeadlineExceeded>().is_some());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn refuses_to_start_after_the_deadline() {
        let error = run(&mut Command::new("true"), "", Some(Instant::now()))
            .err()
            .unwrap();
        assert!(error.downcast_ref::<DeadlineExceeded>().is_some());
    }
}
