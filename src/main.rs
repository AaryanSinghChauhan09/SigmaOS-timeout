#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

fn main() {
    let raw: Vec<OsString> = env::args_os().collect();
    let argv0 = raw
        .first()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();
    let args: Vec<Vec<u8>> = raw.iter().skip(1).map(|s| s.as_bytes().to_vec()).collect();
    sigmaos_timeout::timeout_run(&argv0, &args);
}
