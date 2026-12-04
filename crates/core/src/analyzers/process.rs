use std::io::{Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub(super) fn run_bounded(
    command: &mut Command,
    input: Vec<u8>,
    timeout: Duration,
    limit: usize,
) -> Option<Vec<u8>> {
    if input.len() > limit {
        return None;
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let mut stdout = child.stdout.take()?;
    let (written_tx, written_rx) = mpsc::sync_channel(1);
    let (output_tx, output_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = written_tx.send(stdin.write_all(&input));
    });
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout
            .by_ref()
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .map(|_| bytes);
        let _ = output_tx.send(result);
    });
    let started = Instant::now();
    let status = wait_for_child(&mut child, started, timeout);
    let written = written_rx
        .recv_timeout(timeout.saturating_sub(started.elapsed()))
        .ok()?
        .is_ok();
    let output = output_rx
        .recv_timeout(timeout.saturating_sub(started.elapsed()))
        .ok()?
        .ok()?;
    if !written || !status?.success() || output.len() > limit {
        return None;
    }
    Some(output)
}

pub(super) fn wait_for_child(
    child: &mut Child,
    started: Instant,
    timeout: Duration,
) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(10))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}
