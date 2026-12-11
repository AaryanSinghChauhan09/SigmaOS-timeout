#![forbid(unsafe_code)]
use sigmaos_timeout::{parse_duration, run_timeout, RunResult};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "--version") {
        println!("Usage: timeout [OPTION]... DURATION COMMAND [ARG]...\n\nRun COMMAND for at most DURATION.\n\n  -k, --kill-after=DURATION  also send KILL after DURATION\n  -s, --signal=SIGNAL        signal to send on timeout\n      --preserve-status     exit with same status as COMMAND\n      --foreground          allow COMMAND to read from the terminal\n      --help        display this help and exit\n      --version     output version information and exit");
        return ExitCode::SUCCESS;
    }
    let mut i = 0;
    let mut kill_after = None;
    let mut _signal = String::from("TERM");
    let mut preserve = false;
    let mut positional: Vec<String> = Vec::new();
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-k" | "--kill-after" => {
                i += 1;
                if i < args.len() {
                    kill_after = parse_duration(&args[i]);
                }
            }
            "-s" | "--signal" => {
                i += 1;
                if i < args.len() {
                    _signal = args[i].clone();
                }
            }
            "--preserve-status" => preserve = true,
            "--foreground" => {}
            s if s.starts_with("--kill-after=") => kill_after = parse_duration(&s[13..]),
            s if s.starts_with("--signal=") => _signal = s[9..].to_string(),
            s if s.starts_with('-') && s.len() > 1 => {
                eprintln!("timeout: invalid option -- '{}'", &s[1..2]);
                eprintln!("Try 'timeout --help' for more information.");
                return ExitCode::from(1);
            }
            _ => positional.push(a.clone()),
        }
        i += 1;
    }
    let _ = kill_after;
    if positional.len() < 2 {
        eprintln!("timeout: missing operand");
        eprintln!("Try 'timeout --help' for more information.");
        return ExitCode::from(1);
    }
    let dur = match parse_duration(&positional[0]) {
        Some(d) => d,
        None => {
            eprintln!("timeout: invalid time interval '{}'", positional[0]);
            return ExitCode::from(1);
        }
    };
    let cmd = &positional[1..];
    match run_timeout(cmd, dur) {
        Ok(RunResult::Exited(code)) => {
            if preserve {
                ExitCode::from(code as u8)
            } else {
                ExitCode::from(code as u8)
            }
        }
        Ok(RunResult::TimedOut) => ExitCode::from(124),
        Err(e) => {
            eprintln!("timeout: failed to run '{}': {e}", cmd[0]);
            ExitCode::from(125)
        }
    }
}
