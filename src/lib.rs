//! timeout — run a command with a time limit.
#![forbid(unsafe_code)]

use std::io;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Parse duration strings like "5", "5s", "500ms", "1m", "1h", "1.5".
pub fn parse_duration(s: &str) -> Option<Duration> {
    let (num, mult) = if let Some(p) = s.strip_suffix("ms") {
        (p, 0.001f64)
    } else if let Some(p) = s.strip_suffix('s') {
        (p, 1.0)
    } else if let Some(p) = s.strip_suffix('m') {
        (p, 60.0)
    } else if let Some(p) = s.strip_suffix('h') {
        (p, 3600.0)
    } else if let Some(p) = s.strip_suffix('d') {
        (p, 86400.0)
    } else {
        (s, 1.0)
    };
    num.parse::<f64>()
        .ok()
        .map(|v| Duration::from_secs_f64(v * mult))
}

/// Run command; kill after duration. Returns exit status or timeout marker.
pub fn run_timeout(cmd: &[String], dur: Duration) -> io::Result<RunResult> {
    if cmd.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command"));
    }
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    let start = Instant::now();
    loop {
        match child.try_wait()? {
            Some(status) => {
                return Ok(RunResult::Exited(status.code().unwrap_or(1)));
            }
            None => {
                if start.elapsed() >= dur {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(RunResult::TimedOut);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Optional kill-after grace.
pub fn run_timeout_kill(
    cmd: &[String],
    dur: Duration,
    kill_after: Option<Duration>,
) -> io::Result<RunResult> {
    match run_timeout(cmd, dur)? {
        RunResult::TimedOut => {
            // already killed; kill_after unsupported in simple impl
            let _ = kill_after;
            Ok(RunResult::TimedOut)
        }
        other => Ok(other),
    }
}

pub enum RunResult {
    Exited(i32),
    TimedOut,
}

/// For tests: check ExitStatus conversion helpers.
pub fn status_code(s: ExitStatus) -> i32 {
    s.code().unwrap_or(1)
}
