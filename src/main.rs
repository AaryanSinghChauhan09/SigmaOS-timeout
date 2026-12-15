#![forbid(unsafe_code)]
use sigmaos_timeout::{parse_duration, run_timeout_opts, RunResult, Signal};
use std::env;
use std::process::ExitCode;

fn help() {
    println!("Usage: timeout [OPTION]... DURATION COMMAND [ARG]...\n\nRun COMMAND for at most DURATION.\n\n  -k, --kill-after=DURATION  also send KILL after DURATION\n  -s, --signal=SIGNAL        signal to send on timeout\n      --preserve-status     exit with same status as COMMAND\n      --foreground          allow COMMAND to read from the terminal\n      --help        display this help and exit\n      --version     output version information and exit");
}

fn usage_err(msg: &str) -> ExitCode {
    eprintln!("timeout: {msg}");
    eprintln!("Try 'timeout --help' for more information.");
    ExitCode::from(125)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    let mut kill_after = None;
    let mut signal = Signal::Term;
    let mut preserve = false;
    let mut positional: Vec<String> = Vec::new();
    let mut options_done = false;

    while i < args.len() {
        let a = &args[i];
        // Options are only recognized before the first operand
        // (DURATION); everything after belongs to COMMAND verbatim.
        if !options_done && a == "--" {
            options_done = true;
            i += 1;
            continue;
        }
        if !options_done && a.starts_with('-') && a.len() > 1 {
            match a.as_str() {
                "--help" => {
                    help();
                    return ExitCode::SUCCESS;
                }
                "--version" => {
                    println!("timeout (SigmaOS) 0.1.0");
                    return ExitCode::SUCCESS;
                }
                "--preserve-status" => preserve = true,
                "--foreground" => {}
                "-k" | "--kill-after" | "-s" | "--signal" => {
                    i += 1;
                    if i >= args.len() {
                        if a.starts_with("--") {
                            return usage_err(&format!("option '{a}' requires an argument"));
                        }
                        return usage_err(&format!(
                            "option requires an argument -- '{}'",
                            &a[a.len() - 1..]
                        ));
                    }
                    let v = &args[i];
                    if a.starts_with("-k") || a == "--kill-after" {
                        match parse_duration(v) {
                            Some(d) => kill_after = Some(d),
                            None => {
                                return usage_err(&format!("invalid time interval '{v}'"));
                            }
                        }
                    } else {
                        match Signal::parse(v) {
                            Some(s) => signal = s,
                            None => return usage_err(&format!("invalid signal '{v}'")),
                        }
                    }
                }
                s if s.starts_with("--kill-after=") => match parse_duration(&s[13..]) {
                    Some(d) => kill_after = Some(d),
                    None => {
                        return usage_err(&format!("invalid time interval '{}'", &s[13..]));
                    }
                },
                s if s.starts_with("--signal=") => match Signal::parse(&s[9..]) {
                    Some(sg) => signal = sg,
                    None => return usage_err(&format!("invalid signal '{}'", &s[9..])),
                },
                // attached short-option argument: -k5, -sKILL
                s if s.starts_with("-k") && s.len() > 2 => match parse_duration(&s[2..]) {
                    Some(d) => kill_after = Some(d),
                    None => {
                        return usage_err(&format!("invalid time interval '{}'", &s[2..]));
                    }
                },
                s if s.starts_with("-s") && s.len() > 2 => match Signal::parse(&s[2..]) {
                    Some(sg) => signal = sg,
                    None => return usage_err(&format!("invalid signal '{}'", &s[2..])),
                },
                s => {
                    return usage_err(&format!("unrecognized option '{s}'"));
                }
            }
        } else {
            positional.push(a.clone());
            options_done = true;
        }
        i += 1;
    }

    // GNU timeout reports a bare "Try --help" line for missing
    // operands (no "missing operand" diagnostic).
    if positional.len() < 2 {
        eprintln!("Try 'timeout --help' for more information.");
        return ExitCode::from(125);
    }
    let dur = match parse_duration(&positional[0]) {
        Some(d) => d,
        None => return usage_err(&format!("invalid time interval '{}'", positional[0])),
    };
    let cmd = &positional[1..];
    match run_timeout_opts(cmd, dur, signal, kill_after) {
        Ok(RunResult::Exited(code)) => ExitCode::from(code as u8),
        Ok(RunResult::TimedOut { preserved }) => {
            if preserve {
                ExitCode::from(preserved as u8)
            } else {
                ExitCode::from(124)
            }
        }
        Err(e) => {
            eprintln!("timeout: failed to run command '{}': {e}", cmd[0]);
            ExitCode::from(127)
        }
    }
}
