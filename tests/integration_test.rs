// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for sigmaos-timeout (AAA pattern).
//! Exit codes verified against GNU timeout (coreutils).

use pretty_assertions::assert_eq;
use sigmaos_timeout::{parse_duration, run_timeout, run_timeout_opts, RunResult, Signal};
use std::process::Command;
use std::time::Duration;

fn secs(s: &str) -> Option<Duration> {
    parse_duration(s)
}

// ---------------------------------------------------------------------------
// parse_duration
// ---------------------------------------------------------------------------

#[test]
fn parses_all_unit_suffixes() {
    // Arrange & Act & Assert
    assert_eq!(secs("5").unwrap().as_secs(), 5);
    assert_eq!(secs("5s").unwrap().as_secs(), 5);
    assert_eq!(secs("500ms").unwrap().as_millis(), 500);
    assert_eq!(secs("2m").unwrap().as_secs(), 120);
    assert_eq!(secs("1h").unwrap().as_secs(), 3600);
    assert_eq!(secs("1d").unwrap().as_secs(), 86400);
    assert_eq!(secs("1.5").unwrap().as_secs_f64(), 1.5);
}

#[test]
fn rejects_invalid_durations_instead_of_panicking() {
    // Arrange & Act & Assert — NaN/negative previously panicked in
    // Duration::from_secs_f64.
    assert_eq!(secs("abc"), None);
    assert_eq!(secs(""), None);
    assert_eq!(secs("nan"), None);
    assert_eq!(secs("-5"), None);
    assert_eq!(secs("NaNh"), None);
}

#[test]
fn huge_duration_clamps_to_duration_max() {
    // Arrange & Act
    let d = secs("1e999").unwrap();

    // Assert: GNU accepts HUGE_VAL durations; we must not panic.
    assert_eq!(d, Duration::MAX);
}

// ---------------------------------------------------------------------------
// Signal
// ---------------------------------------------------------------------------

#[test]
fn parses_signal_names_numbers_and_sig_prefix() {
    // Arrange & Act & Assert
    assert_eq!(Signal::parse("TERM"), Some(Signal::Term));
    assert_eq!(Signal::parse("SIGKILL"), Some(Signal::Kill));
    assert_eq!(Signal::parse("kill"), Some(Signal::Kill));
    assert_eq!(Signal::parse("9"), Some(Signal::Num(9)));
    assert_eq!(Signal::parse("INT"), Some(Signal::Int));
    assert_eq!(Signal::parse("USR1"), Some(Signal::User1));
    assert_eq!(Signal::parse("BADSIG"), None);
    assert_eq!(Signal::parse("0"), None);
    assert_eq!(Signal::parse("32"), None);
}

#[test]
fn signal_numbers_match_linux() {
    // Arrange & Act & Assert
    assert_eq!(Signal::Term.number(), 15);
    assert_eq!(Signal::Kill.number(), 9);
    assert_eq!(Signal::Int.number(), 2);
    assert_eq!(Signal::Hup.number(), 1);
    assert_eq!(Signal::Num(10).number(), 10);
}

// ---------------------------------------------------------------------------
// run_timeout (lib)
// ---------------------------------------------------------------------------

#[test]
fn command_exiting_before_deadline_reports_code() {
    // Arrange
    let cmd = vec!["/bin/true".to_string()];

    // Act
    let r = run_timeout(&cmd, Duration::from_secs(5)).unwrap();

    // Assert
    assert!(matches!(r, RunResult::Exited(0)));
}

#[test]
fn command_failure_code_is_preserved() {
    // Arrange
    let cmd = vec!["/bin/false".to_string()];

    // Act
    let r = run_timeout(&cmd, Duration::from_secs(5)).unwrap();

    // Assert
    assert!(matches!(r, RunResult::Exited(1)));
}

#[test]
fn empty_command_is_invalid_input() {
    // Arrange
    let cmd: Vec<String> = vec![];

    // Act
    let r = run_timeout(&cmd, Duration::from_millis(10));

    // Assert
    assert!(r.is_err());
}

#[test]
fn nonexistent_command_is_spawn_error() {
    // Arrange
    let cmd = vec!["/nonexistent_cmd_xyz".to_string()];

    // Act
    let r = run_timeout(&cmd, Duration::from_secs(1));

    // Assert
    assert!(r.is_err());
}

#[test]
fn sleeping_command_times_out_with_sigterm_status() {
    // Arrange: sleep ignores nothing; SIGTERM → 128+15 = 143 preserved
    let cmd = vec!["sleep".to_string(), "30".to_string()];

    // Act
    let r = run_timeout(&cmd, Duration::from_millis(80)).unwrap();

    // Assert
    match r {
        RunResult::TimedOut { preserved } => assert_eq!(preserved, 143),
        RunResult::Exited(c) => panic!("expected timeout, got exit {c}"),
    }
}

#[test]
fn sigkill_timeout_preserves_137() {
    // Arrange
    let cmd = vec!["sleep".to_string(), "30".to_string()];

    // Act
    let r = run_timeout_opts(&cmd, Duration::from_millis(80), Signal::Kill, None).unwrap();

    // Assert
    match r {
        RunResult::TimedOut { preserved } => assert_eq!(preserved, 137),
        RunResult::Exited(c) => panic!("expected timeout, got exit {c}"),
    }
}

#[test]
fn kill_after_escalates_term_ignoring_command() {
    // Arrange: sh ignores TERM, so only the KILL escalation ends it
    let cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "trap '' TERM; sleep 30 & wait".to_string(),
    ];

    // Act
    let r = run_timeout_opts(
        &cmd,
        Duration::from_millis(80),
        Signal::Term,
        Some(Duration::from_millis(150)),
    )
    .unwrap();

    // Assert
    match r {
        RunResult::TimedOut { preserved } => assert_eq!(preserved, 137),
        RunResult::Exited(c) => panic!("expected timeout, got exit {c}"),
    }
}

// ---------------------------------------------------------------------------
// binary integration (CARGO_BIN_EXE_timeout)
// ---------------------------------------------------------------------------

fn timeout(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_timeout"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn binary_help_and_version_exit_zero() {
    // Arrange & Act & Assert
    assert!(timeout(&["--help"]).status.success());
    assert!(timeout(&["--version"]).status.success());
}

#[test]
fn binary_missing_operand_exits_125() {
    // Arrange & Act & Assert — GNU prints only the Try line
    for args in [&[][..], &["5"][..], &["abc"][..]] {
        let out = timeout(args);
        assert_eq!(out.status.code(), Some(125), "args: {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Try 'timeout --help'"));
    }
}

#[test]
fn binary_invalid_interval_exits_125() {
    // Arrange & Act
    let out = timeout(&["abc", "true"]);

    // Assert
    assert_eq!(out.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid time interval"));
}

#[test]
fn binary_nan_interval_does_not_panic() {
    // Arrange & Act — previously panicked inside from_secs_f64
    let out = timeout(&["nan", "true"]);

    // Assert
    assert_eq!(out.status.code(), Some(125));
}

#[test]
fn binary_huge_interval_is_accepted() {
    // Arrange & Act
    let out = timeout(&["1e999", "true"]);

    // Assert
    assert!(out.status.success());
}

#[test]
fn binary_command_not_found_exits_127() {
    // Arrange & Act
    let out = timeout(&["1", "/nonexistent_cmd_xyz"]);

    // Assert
    assert_eq!(out.status.code(), Some(127));
}

#[test]
fn binary_propagates_command_status() {
    // Arrange & Act & Assert
    assert_eq!(timeout(&["5", "true"]).status.code(), Some(0));
    assert_eq!(timeout(&["5", "false"]).status.code(), Some(1));
    assert_eq!(
        timeout(&["5", "sh", "-c", "exit 42"]).status.code(),
        Some(42)
    );
}

#[test]
fn binary_timeout_exits_124() {
    // Arrange & Act
    let out = timeout(&["0.05", "sleep", "30"]);

    // Assert
    assert_eq!(out.status.code(), Some(124));
}

#[test]
fn binary_preserve_status_returns_143_for_sigterm() {
    // Arrange & Act
    let out = timeout(&["--preserve-status", "0.05", "sleep", "30"]);

    // Assert
    assert_eq!(out.status.code(), Some(143));
}

#[test]
fn binary_preserve_status_returns_137_for_sigkill() {
    // Arrange & Act
    let out = timeout(&["--preserve-status", "-s", "KILL", "0.05", "sleep", "30"]);

    // Assert
    assert_eq!(out.status.code(), Some(137));
}

#[test]
fn binary_options_after_duration_belong_to_command() {
    // Arrange & Act: `echo --help` prints echo's help, not ours
    let out = timeout(&["5", "echo", "--help"]);

    // Assert
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Echo the STRING"));
}

#[test]
fn binary_unrecognized_option_exits_125() {
    // Arrange & Act
    let out = timeout(&["--bogus"]);

    // Assert
    assert_eq!(out.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unrecognized option"));
}
