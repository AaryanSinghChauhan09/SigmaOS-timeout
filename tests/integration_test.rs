use pretty_assertions::assert_eq;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::Command;
use std::time::{Duration, Instant};

fn timeout(args: &[&str]) -> (i32, Vec<u8>, Vec<u8>) {
    let out = Command::new(env!("CARGO_BIN_EXE_timeout"))
        .arg0("timeout")
        .args(args)
        .output()
        .expect("spawn timeout");
    // shell-style status: 128+signal for signal deaths
    let rc = out
        .status
        .code()
        .or_else(|| out.status.signal().map(|s| 128 + s))
        .unwrap_or(-1);
    (rc, out.stdout, out.stderr)
}

fn txt(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn help_and_version() {
    let (rc, out, err) = timeout(&["--help"]);
    assert_eq!(rc, 0);
    assert_eq!(err, b"");
    let s = txt(&out);
    assert!(s.starts_with("Usage: timeout [OPTION] DURATION COMMAND [ARG]..."));
    assert!(s.contains("--preserve-status"));
    assert!(s.contains("--foreground"));
    assert!(s.contains("--kill-after=DURATION"));
    assert!(s.contains("--signal=SIGNAL"));
    assert!(s.contains("--verbose"));

    let (rc, out, err) = timeout(&["--version"]);
    assert_eq!(rc, 0);
    assert_eq!(err, b"");
    assert!(txt(&out).starts_with("timeout (GNU coreutils) 9.4"));
}

#[test]
fn unrecognized_option() {
    let (rc, _, err) = timeout(&["--bogus"]);
    assert_eq!(rc, 125);
    assert_eq!(
        txt(&err),
        "timeout: unrecognized option '--bogus'\n\
         Try 'timeout --help' for more information.\n"
    );
}

#[test]
fn missing_operands_is_usage_error() {
    for args in [&["5"][..], &[][..], &["--preserve-status"][..]] {
        let (rc, _, err) = timeout(args);
        assert_eq!(rc, 125, "args: {:?}", args);
        assert_eq!(txt(&err), "Try 'timeout --help' for more information.\n");
    }
}

#[test]
fn invalid_duration() {
    let (rc, _, err) = timeout(&["abc", "sleep", "1"]);
    assert_eq!(rc, 125);
    assert_eq!(
        txt(&err),
        "timeout: invalid time interval ‘abc’\n\
         Try 'timeout --help' for more information.\n"
    );
    // trailing garbage is also rejected
    let (rc, _, err) = timeout(&["1x", "sleep", "1"]);
    assert_eq!(rc, 125);
    assert!(txt(&err).contains("invalid time interval ‘1x’"));
}

#[test]
fn duration_suffixes() {
    // fractional + unit suffixes accepted (verified vs GNU 9.4)
    let (rc, _, _) = timeout(&["0.2", "sleep", "0.01"]);
    assert_eq!(rc, 0);
    let (rc, _, _) = timeout(&["1s", "sleep", "0.01"]);
    assert_eq!(rc, 0);
    let (rc, _, _) = timeout(&["0.001m", "sleep", "0.01"]);
    assert_eq!(rc, 0);
}

#[test]
fn command_runs_and_status_propagates() {
    let (rc, out, err) = timeout(&["5", "echo", "hi"]);
    assert_eq!(rc, 0);
    assert_eq!(out, b"hi\n");
    assert_eq!(err, b"");

    let (rc, _, _) = timeout(&["5", "sh", "-c", "exit 42"]);
    assert_eq!(rc, 42);

    let (rc, _, _) = timeout(&["5", "false"]);
    assert_eq!(rc, 1);
}

#[test]
fn timeout_exit_124() {
    let start = Instant::now();
    let (rc, _, err) = timeout(&["0.1", "sleep", "5"]);
    let elapsed = start.elapsed();
    assert_eq!(rc, 124);
    assert_eq!(err, b"");
    // killed promptly after ~0.1s, well before the 5s sleep ends
    assert!(elapsed < Duration::from_secs(3), "elapsed: {:?}", elapsed);
}

#[test]
fn preserve_status_on_timeout() {
    // --preserve-status: timeout expiry still yields command's status.
    // A command killed by SIGTERM reports 143.
    let (rc, _, _) = timeout(&["--preserve-status", "0.1", "sleep", "5"]);
    assert_eq!(rc, 143);
}

#[test]
fn signal_option_selects_term_signal() {
    // -s KILL: child dies by SIGKILL → status 137 (or 124 without preserve)
    // GNU: when the command dies of SIGKILL, timeout kills itself with
    // SIGKILL so the exit status honestly reports 137 (128+9).
    let (rc, _, _) = timeout(&["-s", "KILL", "0.1", "sleep", "5"]);
    assert_eq!(rc, 137);
    let (rc, _, _) = timeout(&["--preserve-status", "-s", "KILL", "0.1", "sleep", "5"]);
    assert_eq!(rc, 137);
    let (rc, _, _) = timeout(&["-s", "9", "0.1", "sleep", "5"]);
    assert_eq!(rc, 137);
    // catchable signals still yield 124 without --preserve-status
    let (rc, _, _) = timeout(&["-s", "HUP", "0.1", "sleep", "5"]);
    assert_eq!(rc, 124);
}

#[test]
fn invalid_signal_is_usage_error() {
    let (rc, _, err) = timeout(&["-s", "BOGUS", "0.1", "sleep", "1"]);
    assert_eq!(rc, 125);
    let s = txt(&err);
    assert!(s.contains("‘BOGUS’: invalid signal"), "{}", s);
    assert!(s.contains("Try 'timeout --help'"));
}

#[test]
fn exec_failures() {
    let (rc, _, err) = timeout(&["0.1", "nonexistent_cmd_xyz"]);
    assert_eq!(rc, 127);
    assert_eq!(
        txt(&err),
        "timeout: failed to run command ‘nonexistent_cmd_xyz’: \
         No such file or directory\n"
    );

    // a directory is not executable → 126
    let (rc, _, err) = timeout(&["0.1", "/tmp"]);
    assert_eq!(rc, 126);
    assert!(txt(&err).contains("failed to run command ‘/tmp’"));
}

#[test]
fn kill_after_escalates() {
    // TERM-ignoring command: -k forces SIGKILL after kill-after elapses.
    let start = Instant::now();
    let (rc, _, _) = timeout(&["-k", "0.1", "0.1", "sh", "-c", "trap '' TERM; sleep 5"]);
    let elapsed = start.elapsed();
    // SIGKILL escalation → timeout reports 137 like GNU
    assert_eq!(rc, 137);
    // ~0.1s timeout + ~0.1s kill-after, far below the 5s sleep
    assert!(elapsed < Duration::from_secs(3), "elapsed: {:?}", elapsed);
}

#[test]
fn verbose_reports_signal() {
    let (rc, _, err) = timeout(&["-v", "0.1", "sleep", "5"]);
    assert_eq!(rc, 124);
    let s = txt(&err);
    assert!(
        s.contains("sending signal TERM to command ‘sleep’"),
        "{}",
        s
    );
}

#[test]
fn options_after_operand_are_command_args() {
    // POSIX ordering: "+k:s:v" stops option processing at first operand.
    // `timeout 0.1 sleep -v` → "-v" is an arg to sleep, not verbose.
    let (rc, _, err) = timeout(&["0.1", "echo", "-v"]);
    assert_eq!(rc, 0);
    // echo prints "-v" literally; no verbose diagnostics on stderr
    assert_eq!(err, b"");
}

#[test]
fn duration_zero_disables_timeout() {
    // GNU: a zero duration disables the timer — command runs to completion.
    let (rc, _, _) = timeout(&["0", "sleep", "0.05"]);
    assert_eq!(rc, 0);
}
