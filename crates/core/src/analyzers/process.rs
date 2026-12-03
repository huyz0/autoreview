use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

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
