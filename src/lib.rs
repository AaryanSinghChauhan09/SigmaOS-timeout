//! timeout — run a command with a time limit.
#![forbid(unsafe_code)]

use std::io;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Parse duration strings like "5", "5s", "500ms", "1m", "1h", "1.5".
///
/// Returns `None` for non-numeric, negative, or NaN input. Positive
/// infinity maps to [`Duration::MAX`] (matches GNU strtod→HUGE_VAL
/// clamping); finite values are bounded so `from_secs_f64` cannot panic.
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
    let v = num.parse::<f64>().ok()?;
    let secs = v * mult;
    if secs == f64::INFINITY {
        return Some(Duration::MAX);
    }
    // NaN fails both comparisons; negative and >= 2^64 are rejected
    // (Duration::from_secs_f64 panics on those).
    if !(secs >= 0.0 && secs < u64::MAX as f64) {
        return None;
    }
    Some(Duration::from_secs_f64(secs))
}

/// Signal sent to the command when the deadline expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Term,
    Kill,
    Int,
    Hup,
    Quit,
    Alrm,
    User1,
    User2,
    /// Raw signal number (1–31 on Linux).
    Num(i32),
}

impl Signal {
    /// Parse a signal name (`TERM`, `SIGTERM`, `9`, …) into a [`Signal`].
    pub fn parse(s: &str) -> Option<Signal> {
        let up = s.trim().to_ascii_uppercase();
        let up = up.strip_prefix("SIG").unwrap_or(&up);
        match up {
            "TERM" => Some(Signal::Term),
            "KILL" => Some(Signal::Kill),
            "INT" | "INTERRUPT" => Some(Signal::Int),
            "HUP" => Some(Signal::Hup),
            "QUIT" => Some(Signal::Quit),
            "ALRM" => Some(Signal::Alrm),
            "USR1" => Some(Signal::User1),
            "USR2" => Some(Signal::User2),
            _ => up
                .parse::<i32>()
                .ok()
                .filter(|&n| (1..=31).contains(&n))
                .map(Signal::Num),
        }
    }

    /// Signal number for `kill -<n>` / `kill -<NAME>`.
    pub fn number(&self) -> i32 {
        match self {
            Signal::Hup => 1,
            Signal::Int => 2,
            Signal::Quit => 3,
            Signal::Kill => 9,
            Signal::Term => 15,
            Signal::Alrm => 14,
            Signal::User1 => 10,
            Signal::User2 => 12,
            Signal::Num(n) => *n,
        }
    }
}

/// Outcome of [`run_timeout_opts`].
pub enum RunResult {
    /// Command exited on its own before the deadline.
    Exited(i32),
    /// Deadline expired; the signal was delivered and the command's
    /// final status observed. `preserved` is the status the command
    /// would have had without timeout (exit code, or 128+signal).
    TimedOut { preserved: i32 },
}

/// Send `sig` to `pid` via the `kill` binary (safe; no libc needed).
/// Returns false when the `kill` binary cannot be spawned — the
/// caller then falls back to `child.kill()` (SIGKILL).
fn send_signal(pid: u32, sig: Signal) -> bool {
    Command::new("kill")
        .arg(format!("-{}", sig.number()))
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// Status → preserved exit code: exit code, or 128+signal.
fn preserved_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(code) = status.code() {
            code
        } else {
            128 + status.signal().unwrap_or(0)
        }
    }
    #[cfg(not(unix))]
    {
        status.code().unwrap_or(1)
    }
}

/// Run command; kill after duration. Returns exit status or timeout marker.
pub fn run_timeout(cmd: &[String], dur: Duration) -> io::Result<RunResult> {
    run_timeout_opts(cmd, dur, Signal::Term, None)
}

/// Full timeout semantics: on deadline send `sig`, then — if
/// `kill_after` is set — escalate to SIGKILL once that grace elapses.
/// Without `kill_after` we wait for the command to exit after the
/// signal (matching GNU timeout, which also waits indefinitely).
pub fn run_timeout_opts(
    cmd: &[String],
    dur: Duration,
    sig: Signal,
    kill_after: Option<Duration>,
) -> io::Result<RunResult> {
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
            Some(status) => return Ok(RunResult::Exited(status.code().unwrap_or(1))),
            None => {
                if start.elapsed() >= dur {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    // Deadline hit: deliver the configured signal.
    let pid = child.id();
    if !send_signal(pid, sig) {
        // No `kill` binary: fall back to SIGKILL so we never hang.
        let _ = child.kill();
        let status = child.wait()?;
        return Ok(RunResult::TimedOut {
            preserved: preserved_code(status),
        });
    }
    if sig == Signal::Kill {
        // SIGKILL cannot be caught; just reap.
        let status = child.wait()?;
        return Ok(RunResult::TimedOut {
            preserved: preserved_code(status),
        });
    }
    let kill_deadline = kill_after.map(|k| Instant::now() + k);
    loop {
        match child.try_wait()? {
            Some(status) => {
                return Ok(RunResult::TimedOut {
                    preserved: preserved_code(status),
                });
            }
            None => {
                if let Some(dl) = kill_deadline {
                    if Instant::now() >= dl {
                        let _ = child.kill();
                        let status = child.wait()?;
                        return Ok(RunResult::TimedOut {
                            preserved: preserved_code(status),
                        });
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Optional kill-after grace (compat wrapper).
pub fn run_timeout_kill(
    cmd: &[String],
    dur: Duration,
    kill_after: Option<Duration>,
) -> io::Result<RunResult> {
    run_timeout_opts(cmd, dur, Signal::Term, kill_after)
}

/// For tests: check ExitStatus conversion helpers.
pub fn status_code(s: ExitStatus) -> i32 {
    s.code().unwrap_or(1)
}
