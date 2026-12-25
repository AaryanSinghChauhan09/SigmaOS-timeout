//! Faithful port of the GNU coreutils cksum(1): digest.c
//! HASH_ALGO_CKSUM framework (all algorithms, --base64/--raw/
//! --untagged/--debug/-l/--tag + check mode) over crc_sum_stream
//! (cksum.c), bsd/sysv sums (sum.c), MD5, SHA-1, SHA-2, BLAKE2b, SM3.
#![allow(missing_docs)]
// SAFETY: unsafe is confined to libc FFI (locale/errno/fs ops),
// matching the established SigmaOS port pattern.
#![allow(unsafe_code)]

use std::sync::OnceLock;

// ------------------------------------------------------------------
// Locale detection (gnulib gettext_quote / MB_CUR_MAX)
// ------------------------------------------------------------------

/// Whether the locale codeset is UTF-8 (single-byte locales get ''
/// quotes and per-byte isprint checks, like MB_CUR_MAX == 1).
pub fn is_utf8_locale() -> bool {
    static UTF8: OnceLock<bool> = OnceLock::new();
    *UTF8.get_or_init(|| {
        // SAFETY: one-time locale probe at first use.
        unsafe {
            libc::setlocale(libc::LC_ALL, c"".as_ptr());
            let cs = libc::nl_langinfo(libc::CODESET);
            if cs.is_null() {
                return false;
            }
            let v = std::ffi::CStr::from_ptr(cs).to_string_lossy();
            let u = v.to_ascii_uppercase();
            u.contains("UTF-8") || u.contains("UTF8")
        }
    })
}

fn unibyte_locale() -> bool {
    !is_utf8_locale()
}

// ------------------------------------------------------------------
// quotearg: faithful port of quotearg_buffer_restyled for the styles
// pathchk needs (shell_escape+colon, shell_escape_always, locale).
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum QStyle {
    /// Resolved shell_always_quoting_style (all shell styles resolve
    /// to this inside quotearg_buffer_restyled).
    ShellAlways,
    /// c_quoting_style (single-quote restyle).
    CQuote,
    /// locale_quoting_style.
    Locale,
}

struct QState {
    out: Vec<u8>,
    elide: bool,
    style: QStyle,
    escaping: bool,
    pending_shell_escape_end: bool,
    encountered_single_quote: bool,
    all_compat: bool,
    unibyte: bool,
    qtt_colon: bool,
}

impl QState {
    #[inline]
    fn store(&mut self, c: u8) {
        self.out.push(c);
    }

    /// START_ESC — Err means C `goto force_outer_quoting_style`.
    fn start_esc(&mut self) -> Result<(), ()> {
        if self.elide {
            return Err(());
        }
        self.escaping = true;
        if self.style == QStyle::ShellAlways && !self.pending_shell_escape_end {
            self.store(b'\'');
            self.store(b'$');
            self.store(b'\'');
            self.pending_shell_escape_end = true;
        }
        self.store(b'\\');
        Ok(())
    }

    /// END_ESC — runs before every store_c.
    fn end_esc(&mut self) {
        if self.pending_shell_escape_end && !self.escaping {
            self.store(b'\'');
            self.store(b'\'');
            self.pending_shell_escape_end = false;
        }
    }
}

/// UTF-8 quote marks for locale_quoting_style (gettext_quote fallback).
fn locale_quotes() -> (&'static [u8], &'static [u8]) {
    if is_utf8_locale() {
        ("\u{2018}".as_bytes(), "\u{2019}".as_bytes())
    } else {
        (b"'", b"'")
    }
}

/// scan one char / multibyte sequence: (length, printable)
fn scan_mb(arg: &[u8], i: usize, unibyte: bool) -> (usize, bool) {
    if unibyte {
        let c = arg[i];
        return (1, (0x20..=0x7e).contains(&c));
    }
    let rest = &arg[i..];
    match std::str::from_utf8(rest) {
        Ok(s) => {
            let ch = s.chars().next().unwrap();
            (ch.len_utf8(), is_c32print(ch))
        }
        Err(e) => {
            let v = e.valid_up_to();
            if v > 0 {
                let ch = std::str::from_utf8(&rest[..v])
                    .unwrap()
                    .chars()
                    .next()
                    .unwrap();
                (ch.len_utf8(), is_c32print(ch))
            } else {
                (1, false)
            }
        }
    }
}

extern "C" {
    /// POSIX iswprint(3); wint_t is u32 on Linux.
    fn iswprint(wc: u32) -> i32;
}

/// gnulib c32isprint on glibc/Linux resolves to the system iswprint(3)
/// under the (already set) locale.
fn is_c32print(ch: char) -> bool {
    // SAFETY: iswprint is always safe to call; the locale was set by
    // is_utf8_locale() before any multibyte scan.
    unsafe { iswprint(ch as u32) != 0 }
}

/// Result of one quotearg_buffer_restyled pass: output bytes plus the
/// state variables that persist across C's `goto process_input`
/// re-run (pending_shell_escape_end, encountered_single_quote,
/// all_c_and_shell_quote_compat are declared before the label in
/// coreutils 9.4's quotearg.c and therefore carry over).
#[derive(Default)]
pub struct QResult {
    out: Vec<u8>,
    pending_end: bool,
    all_compat: bool,
    encountered_sq: bool,
}

/// One pass of quotearg_buffer_restyled.
/// `pending0` seeds pending_shell_escape_end (nonzero only on the
/// C-faithful re-run after the single-quote scan pass).
/// Err(()) == C `goto force_outer_quoting_style`.
fn quotearg_pass(
    arg: &[u8],
    elide: bool,
    style: QStyle,
    qtt_colon: bool,
    pending0: bool,
) -> Result<QResult, ()> {
    let n = arg.len();
    let (left_quote, right_quote) = if style == QStyle::Locale {
        locale_quotes()
    } else {
        (&b"'"[..], &b"'"[..])
    };
    // quote_string: c/shell styles use "'" (shell) or "\"" (c);
    // locale uses right_quote.
    let quote_string: &[u8] = match style {
        QStyle::CQuote => b"\"",
        QStyle::Locale => right_quote,
        _ => b"'",
    };
    // is_shell: C `quoting_style == shell_always_quoting_style` after
    // style resolution — true for both ShellAlways and CQuote? No:
    // CQuote is the literal c_quoting_style, not shell_always.
    let is_shell = style == QStyle::ShellAlways;

    let mut q = QState {
        out: Vec::new(),
        elide,
        style,
        escaping: false,
        pending_shell_escape_end: pending0,
        encountered_single_quote: false,
        all_compat: true,
        unibyte: unibyte_locale(),
        qtt_colon,
    };

    // ---- style-resolution switch ----
    match style {
        QStyle::CQuote => {
            if !elide {
                q.store(b'"');
            }
        }
        QStyle::Locale => {
            if !elide {
                for &b in left_quote {
                    q.store(b);
                }
            }
        }
        QStyle::ShellAlways => {
            if !elide {
                q.store(b'\'');
            }
        }
    }

    let mut i = 0usize;
    while i < n {
        q.escaping = false;
        let mut is_right_quote = false;
        // backslash_escapes && style != shell_always && quote_string_len
        // && memeq(arg+i, quote_string)
        if style != QStyle::ShellAlways
            && !quote_string.is_empty()
            && arg[i..].starts_with(quote_string)
        {
            if elide {
                return Err(());
            }
            is_right_quote = true;
        }

        let c = arg[i];
        let mut compat = false;
        let mut esc: Option<u8> = None;
        let mut mb: Option<(usize, bool)> = None;
        let mut pre: Option<&'static [u8]> = None;

        match c {
            0 => {
                q.start_esc()?;
                if style != QStyle::ShellAlways && i + 1 < n && arg[i + 1].is_ascii_digit() {
                    q.store(b'0');
                    q.store(b'0');
                }
                // c = '0' → store_c stores '0' after the escape prefix
                q.end_esc();
                q.store(b'0');
                if !compat {
                    q.all_compat = false;
                }
                i += 1;
                continue;
            }
            b'?' => {
                // trigraph split only for c_quoting_style with
                // QA_SPLIT_TRIGRAPHS — never set for our callers.
                if is_shell && elide {
                    return Err(());
                }
            }
            0x07 => esc = Some(b'a'),
            0x08 => esc = Some(b'b'),
            0x0c => esc = Some(b'f'),
            b'\n' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'n');
            }
            b'\r' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'r');
            }
            b'\t' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b't');
            }
            0x0b => esc = Some(b'v'),
            b'\\' => {
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    // goto store_c: raw backslash
                } else {
                    esc = Some(b'\\');
                }
            }
            b'{' | b'}' => {
                if n == 1 {
                    // isolated → falls into #/~ group → i==0 →
                    // space/special group
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b'#' | b'~' => {
                if i == 0 {
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b' ' => {
                compat = true;
                if is_shell && elide {
                    return Err(());
                }
            }
            b'!' | b'"' | b'$' | b'&' | b'(' | b')' | b'*' | b';' | b'<' | b'=' | b'>' | b'['
            | b'^' | b'`' | b'|' => {
                if is_shell && elide {
                    return Err(());
                }
            }
            b'\'' => {
                q.encountered_single_quote = true;
                compat = true;
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    pre = Some(b"'\\'");
                    q.pending_shell_escape_end = false;
                }
            }
            b'%'
            | b'+'
            | b','
            | b'-'
            | b'.'
            | b'/'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b']'
            | b'_'
            | b'a'..=b'z'
            | b':' => {
                compat = true;
            }
            _ => {
                mb = Some(scan_mb(arg, i, q.unibyte));
            }
        }

        if let Some((m, printable)) = mb {
            compat = printable;
            if 1 < m || (!printable) {
                // multibyte sequence or unprintable unibyte char
                let ilim = i + m;
                let mut j = i;
                let mut cc = arg[j];
                loop {
                    if !printable {
                        q.start_esc()?;
                        q.store(b'0' + (cc >> 6));
                        q.store(b'0' + ((cc >> 3) & 7));
                        cc = b'0' + (cc & 7);
                    } else if is_right_quote {
                        q.store(b'\\');
                        is_right_quote = false;
                    }
                    if ilim <= j + 1 {
                        break;
                    }
                    q.end_esc();
                    q.store(cc);
                    j += 1;
                    cc = arg[j];
                }
                q.end_esc();
                q.store(cc);
                if !compat {
                    q.all_compat = false;
                }
                i = j + 1;
                continue;
            }
        }

        // quote_these_too escape: consulted when
        // ((backslash_escapes && style != shell_always) || elide)
        // && quote_these_too && bit(c).  backslash_escapes and
        // quote_string_len are always true for our styles; only ':'
        // is ever flagged.
        if !is_right_quote && (!is_shell || elide) && q.qtt_colon && c == b':' {
            q.start_esc()?;
            q.end_esc();
            q.store(b':');
            if !compat {
                q.all_compat = false;
            }
            i += 1;
            continue;
        }

        if let Some(p) = pre {
            for &b in p {
                q.store(b);
            }
        }
        if esc.is_some() {
            q.start_esc()?;
        }
        q.end_esc();
        q.store(esc.unwrap_or(c));
        if !compat {
            q.all_compat = false;
        }
        i += 1;
    }

    if q.out.is_empty() && is_shell && elide {
        return Err(());
    }

    // closing quote_string
    if !elide {
        for &b in quote_string {
            q.store(b);
        }
    }
    Ok(QResult {
        out: q.out,
        pending_end: q.pending_shell_escape_end,
        all_compat: q.all_compat,
        encountered_sq: q.encountered_single_quote,
    })
}

/// Non-elide shell_always pass with the C-faithful single-quote
/// handling: a scan pass detects whether every character is compatible
/// with both C and shell quoting; if so the result is restyled to
/// c_quoting_style, otherwise the pass re-runs with
/// pending_shell_escape_end carried over from the scan.
fn quotearg_shell_full(arg: &[u8], qtt_colon: bool) -> Vec<u8> {
    let r = quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, false).unwrap_or_default();
    if !r.encountered_sq {
        return r.out;
    }
    if r.all_compat {
        return quotearg_pass(arg, false, QStyle::CQuote, qtt_colon, false)
            .map(|x| x.out)
            .unwrap_or_default();
    }
    quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, r.pending_end)
        .map(|x| x.out)
        .unwrap_or_default()
}

/// quotef(): shell-escape quoting with ':' in quote_these_too.
/// Used for file-name diagnostics (coreutils quotef).
pub fn quotef(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, true, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

/// quoteaf(): shell_escape_always_quoting_style — always '…' quoted,
/// restyled to "…" when a single quote is the only problem.
pub fn quoteaf(name: &[u8]) -> Vec<u8> {
    quotearg_shell_full(name, false)
}

/// quote(): locale_quoting_style — always quoted, C-style escapes.
pub fn quote_locale(name: &[u8]) -> Vec<u8> {
    quotearg_pass(name, false, QStyle::Locale, false, false)
        .map(|x| x.out)
        .unwrap_or_default()
}
/// Mirrors gnulib `emit_ancillary_info`: returns true when the
/// effective LC_MESSAGES locale name starts with "en_" (English
/// locales suppress the --help translation-bugs line). Applies
/// `setlocale(LC_ALL, "")` first, like `initialize_main`.
pub fn lc_messages_is_en() -> bool {
    // SAFETY: setlocale with valid category and ""/NULL pointers is
    // always safe; the returned pointer is a static C string.
    unsafe {
        libc::setlocale(libc::LC_ALL, c"".as_ptr());
        let p = libc::setlocale(libc::LC_MESSAGES, std::ptr::null());
        if p.is_null() {
            return false;
        }
        std::ffi::CStr::from_ptr(p).to_bytes().starts_with(b"en_")
    }
}

use std::ffi::CStr;
#[cfg(unix)]
#[allow(dead_code)]
fn errno() -> i32 {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe { *libc::__errno_location() }
}

/// strerror(3) text for `errno`, matching error(3) output.
pub fn errno_str(e: i32) -> Vec<u8> {
    // SAFETY: strerror returns a pointer to a static C string.
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            Vec::new()
        } else {
            CStr::from_ptr(p).to_bytes().to_vec()
        }
    }
}

#[allow(dead_code)]
fn c_str(bytes: &[u8]) -> std::ffi::CString {
    std::ffi::CString::new(bytes).expect("argv strings cannot contain NUL")
}

/// Copy a possibly-null C string into owned bytes.
#[allow(dead_code)]
unsafe fn cstr_bytes(p: *const libc::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        Some(CStr::from_ptr(p).to_bytes().to_vec())
    }
}

fn errno_val() -> i32 {
    // SAFETY: __errno_location.
    unsafe { *libc::__errno_location() }
}
fn stderr_write(b: &[u8]) {
    // SAFETY: write stderr.
    unsafe {
        libc::write(libc::STDERR_FILENO, b.as_ptr() as *const _, b.len());
    }
}

fn stdout_write(b: &[u8]) {
    // SAFETY: write stdout.
    unsafe {
        libc::write(libc::STDOUT_FILENO, b.as_ptr() as *const _, b.len());
    }
}

// ==================================================================
// sig2str.c / operand2sig.c — signal name machinery
// ==================================================================

const SIGNUM_BOUND: i64 = 64;
// glibc Linux: kernel reserves 32,33 → user RT range is 34..=64.
const SIGRTMIN: i32 = 34;
const SIGRTMAX: i32 = 64;

// numname_table: GNU order, Linux-defined SIG* only.
// Duplicates keep GNU's first-match-wins semantics.
const NUMNAME_TABLE: &[(i32, &str)] = &[
    (1, "HUP"),
    (2, "INT"),
    (3, "QUIT"),
    (4, "ILL"),
    (5, "TRAP"),
    (6, "ABRT"),
    (8, "FPE"),
    (9, "KILL"),
    (11, "SEGV"),
    (7, "BUS"),
    (13, "PIPE"),
    (14, "ALRM"),
    (15, "TERM"),
    (10, "USR1"),
    (12, "USR2"),
    (17, "CHLD"),
    (23, "URG"),
    (19, "STOP"),
    (20, "TSTP"),
    (18, "CONT"),
    (21, "TTIN"),
    (22, "TTOU"),
    // XSI
    (31, "SYS"),
    (29, "POLL"),
    (26, "VTALRM"),
    (27, "PROF"),
    (24, "XCPU"),
    (25, "XFSZ"),
    // Unix Version 7
    (6, "IOT"),
    // Unix System V
    (17, "CLD"),
    (30, "PWR"),
    // GNU/Linux 2.2 and Solaris 8
    (29, "LOST"),
    (28, "WINCH"),
    // GNU/Linux 2.2
    (29, "IO"),
    (16, "STKFLT"),
    // Korn shell and Bash
    (0, "EXIT"),
];

fn is_digit(c: u8) -> bool {
    (c as u32).wrapping_sub(b'0' as u32) <= 9
}

/// strtol(s,&end,10) prefix: skip isspace, optional sign, digits.
/// Returns (value, end_index); end_index==0 means no conversion
/// (strtol leaves endp at the original pointer). None on ERANGE.
fn strtol_prefix(s: &[u8]) -> Option<(i64, usize)> {
    let mut i = 0usize;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let neg = if i < s.len() && s[i] == b'-' {
        i += 1;
        true
    } else {
        if i < s.len() && s[i] == b'+' {
            i += 1;
        }
        false
    };
    // Accumulate negatively so i64::MIN is representable.
    let mut v: i64 = 0;
    let mut any = false;
    while i < s.len() && s[i].is_ascii_digit() {
        any = true;
        v = v.checked_mul(10)?.checked_sub((s[i] - b'0') as i64)?;
        i += 1;
    }
    if !any {
        return Some((0, 0));
    }
    Some((if neg { v } else { -v }, i))
}

/// strtol(s,&end,10) requiring *end=='\0'; returns value or None.
fn strtol_full(s: &[u8]) -> Option<i64> {
    let n = strtol_prefix(s)?;
    if n.1 == s.len() {
        Some(n.0)
    } else {
        None
    }
}

/// strtol on a suffix requiring full consumption → value or None.
fn strtol_suffix(s: &[u8]) -> Option<i64> {
    strtol_full(s)
}

/// str2signum: name/number → signum or -1.
fn str2signum(signame: &[u8]) -> i32 {
    if signame.first().is_some_and(|&c| is_digit(c)) {
        match strtol_full(signame) {
            Some(n) if n <= SIGNUM_BOUND => n as i32,
            _ => -1,
        }
    } else {
        for &(num, name) in NUMNAME_TABLE {
            if name.as_bytes() == signame {
                return num;
            }
        }
        let (rtmin, rtmax) = (SIGRTMIN, SIGRTMAX);
        if rtmin > 0 && signame.starts_with(b"RTMIN") {
            if let Some(n) = strtol_suffix(&signame[5..]) {
                if (0..=(rtmax - rtmin) as i64).contains(&n) {
                    return rtmin + n as i32;
                }
            }
        } else if rtmax > 0 && signame.starts_with(b"RTMAX") {
            if let Some(n) = strtol_suffix(&signame[5..]) {
                if ((rtmin - rtmax) as i64..=0).contains(&n) {
                    return rtmax + n as i32;
                }
            }
        }
        -1
    }
}

/// sig2str: signum → name, None on failure.
fn sig2str(signum: i32) -> Option<String> {
    for &(num, name) in NUMNAME_TABLE {
        if num == signum {
            return Some(name.to_string());
        }
    }
    let (rtmin, rtmax) = (SIGRTMIN, SIGRTMAX);
    if !(rtmin <= signum && signum <= rtmax) {
        return None;
    }
    let (base, prefix) = if signum <= rtmin + (rtmax - rtmin) / 2 {
        (rtmin, "RTMIN")
    } else {
        (rtmax, "RTMAX")
    };
    let delta = signum - base;
    if delta == 0 {
        Some(prefix.to_string())
    } else {
        Some(format!(
            "{}{}{}",
            prefix,
            if delta > 0 { "+" } else { "-" },
            delta.abs()
        ))
    }
}

/// str2sig: name → signum via str2signum.
fn str2sig(signame: &[u8]) -> Option<i32> {
    let n = str2signum(signame);
    if n < 0 {
        None
    } else {
        Some(n)
    }
}

fn invalid_signal(prog: &[u8], operand: &[u8]) {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(&quote_locale(operand));
    m.extend_from_slice(b": invalid signal\n");
    stderr_write(&m);
}

/// operand2sig: operand → (signum, signame); prints "invalid signal".
fn operand2sig(prog: &[u8], operand: &[u8]) -> Option<(i32, String)> {
    let signum: i32;
    if operand.first().is_some_and(|&c| is_digit(c)) {
        // strtol full-string, errno/overflow and int-truncation checks,
        // then exit-status mask: >=0xFF → &0xFF else &0x7F.
        match strtol_full(operand) {
            Some(l) if l == l as i32 as i64 => {
                let n0 = l as i32;
                signum = n0 & if n0 >= 0xFF { 0xFF } else { 0x7F };
            }
            _ => {
                invalid_signal(prog, operand);
                return None;
            }
        }
    } else {
        // ASCII-upcase (C locale), then str2sig, then optional "SIG" prefix.
        let upcased: Vec<u8> = operand
            .iter()
            .map(|&c| {
                if c.is_ascii_lowercase() {
                    c - b'a' + b'A'
                } else {
                    c
                }
            })
            .collect();
        signum = match str2sig(&upcased) {
            Some(n) => n,
            None => {
                if upcased.len() > 3 && &upcased[..3] == b"SIG" {
                    match str2sig(&upcased[3..]) {
                        Some(n) => n,
                        None => {
                            invalid_signal(prog, operand);
                            return None;
                        }
                    }
                } else {
                    invalid_signal(prog, operand);
                    return None;
                }
            }
        };
    }
    match sig2str(signum) {
        Some(name) => Some((signum, name)),
        None => {
            invalid_signal(prog, operand);
            None
        }
    }
}

// ==================================================================
// kill.c — list_signals / send_signals / main flow
// ==================================================================

// ==================================================================
// timeout.c — faithful port
// ==================================================================

// ------------------------------------------------------------------
// xstrtod / parse_duration
// ------------------------------------------------------------------

/// C-locale isspace.
fn c_isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// strtod-compatible prefix parse → (value, end_offset).
/// Handles decimal, hex floats (0x…p…), inf/infinity/nan.
fn strtod_prefix(s: &[u8]) -> Option<(f64, usize)> {
    let mut i = 0;
    while i < s.len() && c_isspace(s[i]) {
        i += 1;
    }
    let start = i;
    // sign
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        i += 1;
    }
    let rest = &s[i..];

    // inf / infinity / nan (case-insensitive)
    let lower: Vec<u8> = rest.iter().map(|c| c.to_ascii_lowercase()).collect();
    for name in [b"infinity".as_slice(), b"inf".as_slice()] {
        if lower.len() >= name.len() && &lower[..name.len()] == name {
            // must not be followed by alpha (strtod word boundary)
            let end = i + name.len();
            if end >= s.len() || !s[end].is_ascii_alphabetic() {
                let v: f64 = std::str::from_utf8(&s[start..end]).ok()?.parse().ok()?;
                return Some((if s[start] == b'-' { -v } else { v }, end));
            }
        }
    }
    if lower.len() >= 3 && &lower[..3] == b"nan" {
        let mut end = i + 3;
        // nan(n-char-sequence)
        if end < s.len() && s[end] == b'(' {
            let mut j = end + 1;
            while j < s.len() && (s[j].is_ascii_alphanumeric() || s[j] == b'_') {
                j += 1;
            }
            if j < s.len() && s[j] == b')' {
                end = j + 1;
            }
        }
        if end >= s.len() || !s[end].is_ascii_alphabetic() {
            let v: f64 = f64::NAN;
            let _ = v;
            return Some((f64::NAN, end));
        }
    }

    // hex float: 0x hexdigits [. hexdigits] p[+-]digits  (p required)
    if rest.len() >= 2 && rest[0] == b'0' && (rest[1] | 0x20) == b'x' {
        if let Some((v, e)) = parse_hex_float(s, start, i) {
            return Some((v, e));
        }
        // not a valid hex float → strtod falls back to "0"
        let v: f64 = s[start..start + 1]
            .iter()
            .map(|&c| c as char)
            .collect::<String>()
            .parse()
            .unwrap_or(0.0);
        let v = if s[start] == b'-' { -v } else { v };
        return Some((v, start + 1));
    }

    // decimal: digits [. digits] [(e|E)[+-]?digits]
    let mut j = i;
    let mut ndig = 0usize;
    while j < s.len() && s[j].is_ascii_digit() {
        j += 1;
        ndig += 1;
    }
    let mut tok_end = j;
    if j < s.len() && s[j] == b'.' {
        let mut k = j + 1;
        while k < s.len() && s[k].is_ascii_digit() {
            k += 1;
            ndig += 1;
        }
        if ndig > 0 {
            tok_end = k;
            j = k;
        }
    }
    if ndig == 0 {
        return None;
    }
    // exponent — only if digits follow [eE][+-]?
    if j < s.len() && (s[j] == b'e' || s[j] == b'E') {
        let mut k = j + 1;
        if k < s.len() && (s[k] == b'+' || s[k] == b'-') {
            k += 1;
        }
        let ds = k;
        while k < s.len() && s[k].is_ascii_digit() {
            k += 1;
        }
        if k > ds {
            tok_end = k;
        }
    }
    let tok = &s[start..tok_end];
    let txt = std::str::from_utf8(tok).ok()?;
    let v: f64 = txt.parse().ok()?;
    Some((v, tok_end))
}

/// Parse C99 hex float starting at `start` (points at optional sign,
/// `i` is after the sign). Returns (value, end) or None if invalid
/// (missing binary exponent or no hex digits).
fn parse_hex_float(s: &[u8], start: usize, i: usize) -> Option<(f64, usize)> {
    // i points just after sign; s[i]=='0', s[i+1] in xX
    let mut j = i + 2;
    let mut mant: f64 = 0.0;
    let mut any = false;
    let mut exp2: i64 = 0;
    // integer hex digits
    while j < s.len() && s[j].is_ascii_hexdigit() {
        mant = mant * 16.0 + (s[j] as char).to_digit(16).unwrap() as f64;
        j += 1;
        any = true;
        exp2 += 4;
    }
    if j < s.len() && s[j] == b'.' {
        j += 1;
        while j < s.len() && s[j].is_ascii_hexdigit() {
            mant = mant * 16.0 + (s[j] as char).to_digit(16).unwrap() as f64;
            j += 1;
            any = true;
            exp2 -= 4;
        }
    }
    if !any {
        return None;
    }
    // binary exponent required
    if j >= s.len() || (s[j] != b'p' && s[j] != b'P') {
        return None;
    }
    j += 1;
    let esign;
    if j < s.len() && (s[j] == b'+' || s[j] == b'-') {
        esign = if s[j] == b'-' { -1i64 } else { 1i64 };
        j += 1;
    } else {
        esign = 1;
    }
    let ds = j;
    let mut e: i64 = 0;
    while j < s.len() && s[j].is_ascii_digit() {
        e = e.saturating_mul(10).saturating_add((s[j] - b'0') as i64);
        j += 1;
    }
    if j == ds {
        return None;
    }
    exp2 += esign * e;
    let mut v = mant;
    // scale by 2^exp2 via repeated multiply/divide by 2^30 chunks
    let mut e = exp2;
    while e > 30 {
        v *= 1073741824.0;
        e -= 30;
    }
    while e < -30 {
        v /= 1073741824.0;
        e += 30;
    }
    while e > 0 {
        v *= 2.0;
        e -= 1;
    }
    while e < 0 {
        v /= 2.0;
        e += 1;
    }
    if s[start] == b'-' {
        v = -v;
    }
    Some((v, j))
}

/// gnulib xstrtod wrapper: conversion happened and not (val!=0 && ERANGE).
/// timeout additionally accepts ERANGE (overflow → HUGE_VAL).
fn xstrtod(s: &[u8]) -> Option<(f64, usize)> {
    strtod_prefix(s)
}

fn apply_time_suffix(x: &mut f64, suffix: u8) -> bool {
    let m: f64 = match suffix {
        0 | b's' => 1.0,
        b'm' => 60.0,
        b'h' => 3600.0,
        b'd' => 86400.0,
        _ => return false,
    };
    *x *= m;
    true
}

fn parse_duration(prog: &[u8], s: &[u8]) -> f64 {
    // xstrtod(str,&ep,&duration,cl_strtod) || errno == ERANGE
    //   — parse must consume a valid prefix; ERANGE (overflow) accepted.
    // !(0 <= duration) → invalid
    // (*ep && *(ep+1)) → invalid (more than one trailing char)
    // !apply_time_suffix(duration, *ep) → invalid
    let mut duration = f64::NAN;
    let mut valid = false;
    if let Some((v, end)) = xstrtod(s) {
        let mut d = v;
        // (*ep && *(ep+1)) → invalid: trailing run longer than 1 char
        let trailing_ok = end == s.len() || end + 1 == s.len();
        let suffix_ok = if end == s.len() {
            true
        } else {
            apply_time_suffix(&mut d, s[end])
        };
        if trailing_ok && suffix_ok && 0.0 <= d {
            duration = d;
            valid = true;
        }
    }
    if !valid {
        let mut m = prog.to_vec();
        m.extend_from_slice(b": invalid time interval ");
        m.extend_from_slice(&quote_locale(s));
        m.push(b'\n');
        stderr_write(&m);
        usage_fail(prog);
    }
    duration
}

// ------------------------------------------------------------------
// getopt_long "+k:s:v" — REQUIRE_ORDER (no permutation)
// ------------------------------------------------------------------

const FOREGROUND_OPTION: i32 = i32::MAX; // CHAR_MAX+1 on this platform
const PRESERVE_STATUS_OPTION: i32 = i32::MAX - 1;
const GETOPT_HELP_CHAR: i32 = -2;
const GETOPT_VERSION_CHAR: i32 = -3;

struct LongOpt {
    name: &'static [u8],
    has_arg: u8,
    val: i32,
}

const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: b"kill-after",
        has_arg: 1,
        val: b'k' as i32,
    },
    LongOpt {
        name: b"signal",
        has_arg: 1,
        val: b's' as i32,
    },
    LongOpt {
        name: b"verbose",
        has_arg: 0,
        val: b'v' as i32,
    },
    LongOpt {
        name: b"foreground",
        has_arg: 0,
        val: FOREGROUND_OPTION,
    },
    LongOpt {
        name: b"preserve-status",
        has_arg: 0,
        val: PRESERVE_STATUS_OPTION,
    },
    LongOpt {
        name: b"help",
        has_arg: 0,
        val: GETOPT_HELP_CHAR,
    },
    LongOpt {
        name: b"version",
        has_arg: 0,
        val: GETOPT_VERSION_CHAR,
    },
];

struct Opts {
    kill_after: f64,
    term_signal: i32,
    verbose: bool,
    foreground: bool,
    preserve_status: bool,
    /// index into args of first operand (DURATION)
    optind: usize,
}

fn opt_err(argv0: &[u8], msg: &[u8]) {
    let mut m = argv0.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
}

/// process one "--xxx" element at args[i]; returns option or Err.
/// May consume args[i+1] as required arg (i advanced via out param).
fn long_option(
    prog: &[u8],
    argv0: &[u8],
    args: &[Vec<u8>],
    i: usize,
) -> Result<(i32, Option<Vec<u8>>, bool), ()> {
    let elem = &args[i];
    let body = &elem[2..]; // after "--"
    let nameend = body.iter().position(|&c| c == b'=').unwrap_or(body.len());
    let name = &body[..nameend];
    let namelen = name.len();

    // exact match
    let mut pfound: Option<&LongOpt> = None;
    for p in LONGOPTS {
        if p.name.len() == namelen && p.name[..namelen] == *name {
            pfound = Some(p);
            break;
        }
    }
    if pfound.is_none() {
        // abbreviations
        let mut ambig_set = 0u32;
        let mut any_diff = false;
        let mut f: Option<&LongOpt> = None;
        for (idx, p) in LONGOPTS.iter().enumerate() {
            if p.name.len() >= namelen && p.name[..namelen] == *name {
                match f {
                    None => {
                        f = Some(p);
                        ambig_set |= 1 << idx;
                    }
                    Some(first) if p.has_arg != first.has_arg || p.val != first.val => {
                        ambig_set |= 1 << idx;
                        any_diff = true;
                    }
                    _ => {}
                }
            }
        }
        if any_diff {
            let mut m = argv0.to_vec();
            m.extend_from_slice(b": option '--");
            m.extend_from_slice(body);
            m.extend_from_slice(b"' is ambiguous; possibilities:");
            for (idx, p) in LONGOPTS.iter().enumerate() {
                if ambig_set & (1 << idx) != 0 {
                    m.extend_from_slice(b" '--");
                    m.extend_from_slice(p.name);
                    m.push(b'\'');
                }
            }
            m.push(b'\n');
            stderr_write(&m);
            return Err(());
        }
        pfound = f;
    }
    let p = match pfound {
        Some(p) => p,
        None => {
            let mut m = argv0.to_vec();
            m.extend_from_slice(b": unrecognized option '--");
            m.extend_from_slice(body);
            m.push(b'\'');
            m.push(b'\n');
            stderr_write(&m);
            return Err(());
        }
    };

    // consume element; '=' arg or next element for required
    let mut consumed_next = false;
    let optarg: Option<Vec<u8>> = if nameend < body.len() {
        if p.has_arg == 1 {
            Some(body[nameend + 1..].to_vec())
        } else {
            let mut m = argv0.to_vec();
            m.extend_from_slice(b": option '--");
            m.extend_from_slice(p.name);
            m.extend_from_slice(b"' doesn't allow an argument\n");
            stderr_write(&m);
            return Err(());
        }
    } else if p.has_arg == 1 {
        if i + 1 < args.len() {
            consumed_next = true;
            Some(args[i + 1].clone())
        } else {
            let mut m = argv0.to_vec();
            m.extend_from_slice(b": option '--");
            m.extend_from_slice(p.name);
            m.extend_from_slice(b"' requires an argument\n");
            stderr_write(&m);
            return Err(());
        }
    } else {
        None
    };
    let _ = prog;
    Ok((p.val, optarg, consumed_next))
}

/// Parse options per getopt "+k:s:v" REQUIRE_ORDER.
/// Returns Err after getopt printed its diagnostic (caller → usage 125).
fn parse_opts(prog: &[u8], argv0: &[u8], args: &[Vec<u8>]) -> Result<Opts, ()> {
    let mut o = Opts {
        kill_after: 0.0,
        term_signal: 15, // SIGTERM
        verbose: false,
        foreground: false,
        preserve_status: false,
        optind: 0,
    };
    let mut i = 0usize;
    while i < args.len() {
        let e = &args[i];
        if e == b"--" {
            i += 1;
            break;
        }
        if e.len() > 1 && e[0] == b'-' && e[1] == b'-' {
            // long option ("--" handled above; "--" alone never reaches)
            let (val, optarg, consumed_next) = long_option(prog, argv0, args, i)?;
            if consumed_next {
                i += 1;
            }
            apply_opt(prog, &mut o, val, optarg)?;
            i += 1;
            continue;
        }
        if e.len() > 1 && e[0] == b'-' {
            // short cluster
            let mut p = 1usize;
            while p < e.len() {
                let c = e[p];
                p += 1;
                match c {
                    b'v' => o.verbose = true,
                    b'k' | b's' => {
                        let arg: Vec<u8> = if p < e.len() {
                            e[p..].to_vec()
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].clone()
                        } else {
                            opt_err(
                                argv0,
                                &[
                                    b"option requires an argument -- '".to_vec(),
                                    vec![c],
                                    b"'".to_vec(),
                                ]
                                .concat(),
                            );
                            return Err(());
                        };
                        apply_opt(prog, &mut o, c as i32, Some(arg))?;
                        break; // arg consumed rest of element
                    }
                    _ => {
                        opt_err(
                            argv0,
                            &[b"invalid option -- '".to_vec(), vec![c], b"'".to_vec()].concat(),
                        );
                        return Err(());
                    }
                }
            }
            i += 1;
            continue;
        }
        // first non-option → REQUIRE_ORDER stop
        break;
    }
    o.optind = i;
    Ok(o)
}

fn apply_opt(prog: &[u8], o: &mut Opts, val: i32, optarg: Option<Vec<u8>>) -> Result<(), ()> {
    match val {
        v if v == b'k' as i32 => {
            o.kill_after = parse_duration(prog, &optarg.unwrap());
        }
        v if v == b's' as i32 => {
            let arg = optarg.unwrap();
            match operand2sig(prog, &arg) {
                Some((sn, _)) => o.term_signal = sn,
                None => return Err(()),
            }
        }
        v if v == b'v' as i32 => o.verbose = true,
        v if v == FOREGROUND_OPTION => o.foreground = true,
        v if v == PRESERVE_STATUS_OPTION => o.preserve_status = true,
        GETOPT_HELP_CHAR => usage_success(prog),
        GETOPT_VERSION_CHAR => {
            stdout_write(TIMEOUT_VERSION.as_bytes());
            std::process::exit(0);
        }
        _ => return Err(()),
    }
    Ok(())
}

// ------------------------------------------------------------------
// help / version / usage
// ------------------------------------------------------------------

const TIMEOUT_HELP: &str = concat!(
    "Usage: %s [OPTION] DURATION COMMAND [ARG]...\n",
    "  or:  %s [OPTION]\n",
    "Start COMMAND, and kill it if still running after DURATION.\n",
    "\n",
    "Mandatory arguments to long options are mandatory for short options too.\n",
    "      --preserve-status\n",
    "                 exit with the same status as COMMAND, even when the\n",
    "                   command times out\n",
    "      --foreground\n",
    "                 when not running timeout directly from a shell prompt,\n",
    "                   allow COMMAND to read from the TTY and get TTY signals;\n",
    "                   in this mode, children of COMMAND will not be timed out\n",
    "  -k, --kill-after=DURATION\n",
    "                 also send a KILL signal if COMMAND is still running\n",
    "                   this long after the initial signal was sent\n",
    "  -s, --signal=SIGNAL\n",
    "                 specify the signal to be sent on timeout;\n",
    "                   SIGNAL may be a name like 'HUP' or a number;\n",
    "                   see 'kill -l' for a list of signals\n",
    "  -v, --verbose  diagnose to stderr any signal sent upon timeout\n",
    "      --help        display this help and exit\n",
    "      --version     output version information and exit\n",
    "\n",
    "DURATION is a floating point number with an optional suffix:\n",
    "'s' for seconds (the default), 'm' for minutes, 'h' for hours or 'd' for days.\n",
    "A duration of 0 disables the associated timeout.\n",
    "\n",
    "Upon timeout, send the TERM signal to COMMAND, if no other SIGNAL specified.\n",
    "The TERM signal kills any process that does not block or catch that signal.\n",
    "It may be necessary to use the KILL signal, since this signal can't be caught.\n",
    "\n",
    "Exit status:\n",
    "  124  if COMMAND times out, and --preserve-status is not specified\n",
    "  125  if the timeout command itself fails\n",
    "  126  if COMMAND is found but cannot be invoked\n",
    "  127  if COMMAND cannot be found\n",
    "  137  if COMMAND (or timeout itself) is sent the KILL (9) signal (128+9)\n",
    "  -    the exit status of COMMAND otherwise\n",
    "\n",
    "GNU coreutils online help: <https://www.gnu.org/software/coreutils/>\n",
    "Full documentation <https://www.gnu.org/software/coreutils/timeout>\n",
    "or available locally via: info '(coreutils) timeout invocation'\n",
);

const TIMEOUT_VERSION: &str = "timeout (GNU coreutils) 9.4\n\
Copyright (C) 2023 Free Software Foundation, Inc.\n\
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n\
This is free software: you are free to change and redistribute it.\n\
There is NO WARRANTY, to the extent permitted by law.\n\
\n\
Written by Pádraig Brady.\n";

fn usage_success(prog: &[u8]) -> ! {
    let mut out = Vec::new();
    let mut rest = TIMEOUT_HELP.as_bytes();
    while let Some(i) = rest.windows(2).position(|w| w == b"%s") {
        out.extend_from_slice(&rest[..i]);
        out.extend_from_slice(prog);
        rest = &rest[i + 2..];
    }
    out.extend_from_slice(rest);
    if !lc_messages_is_en() {
        let marker = b"\nGNU coreutils online help:";
        if let Some(i) = out.windows(marker.len()).position(|w| w == marker) {
            let tail: Vec<u8> = out.split_off(i + 1);
            out.extend_from_slice(
                b"Report any translation bugs to <https://translationproject.org/team/>\n",
            );
            out.extend_from_slice(&tail);
        } else {
            out.extend_from_slice(
                b"Report any translation bugs to <https://translationproject.org/team/>\n",
            );
        }
    }
    stdout_write(&out);
    std::process::exit(0);
}

/// usage(EXIT_CANCELED): emit_try_help + exit 125.
fn usage_fail(prog: &[u8]) -> ! {
    let mut t = b"Try '".to_vec();
    t.extend_from_slice(prog);
    t.extend_from_slice(b" --help' for more information.\n");
    stderr_write(&t);
    std::process::exit(125);
}

fn error_msg(prog: &[u8], msg: &[u8]) {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
}

fn error_msg_errno(prog: &[u8], msg: &[u8], e: i32) {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.extend_from_slice(b": ");
    m.extend_from_slice(&errno_str(e));
    m.push(b'\n');
    stderr_write(&m);
}

// ------------------------------------------------------------------
// process engine (statics shared with signal handlers)
// ------------------------------------------------------------------

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

static TIMED_OUT: AtomicBool = AtomicBool::new(false);
static TERM_SIGNAL: AtomicI32 = AtomicI32::new(15);
static MONITORED_PID: AtomicI32 = AtomicI32::new(0);
static KILL_AFTER_BITS: AtomicU64 = AtomicU64::new(0);
static FOREGROUND: AtomicBool = AtomicBool::new(false);
static VERBOSE: AtomicBool = AtomicBool::new(false);
static COMMAND: OnceLock<Vec<u8>> = OnceLock::new();
static PROG_NAME: OnceLock<Vec<u8>> = OnceLock::new();

fn prog_name() -> &'static [u8] {
    PROG_NAME.get().map(|v| v.as_slice()).unwrap_or(b"timeout")
}

fn command() -> &'static [u8] {
    COMMAND.get().map(|v| v.as_slice()).unwrap_or(b"")
}

// SAFETY: all handler bodies only touch lock-free statics and call
// async-signal-safe-ish libc ops (kill/signal/write/timer_*), matching
// the reference C implementation which does the same work inline.

extern "C" fn cleanup_handler(sig: libc::c_int) {
    // SAFETY: handler context; only atomic statics + libc calls.
    unsafe { cleanup(sig) }
}

extern "C" fn chld_handler(_sig: libc::c_int) {}

/// dtotimespec: double seconds → timespec (round up ns, saturate).
fn dtotimespec(sec: f64) -> libc::timespec {
    const HZ: f64 = 1_000_000_000.0;
    let tmin = i64::MIN as f64;
    let tmax = i64::MAX as f64;
    // !(tmin < sec): true for sec <= tmin or NaN (matches C semantics)
    if sec.partial_cmp(&tmin) != Some(std::cmp::Ordering::Greater) {
        return libc::timespec {
            tv_sec: i64::MIN,
            tv_nsec: 0,
        };
    }
    // !(sec < 1.0 + tmax): true for sec >= bound or NaN
    if sec.partial_cmp(&(1.0 + tmax)) != Some(std::cmp::Ordering::Less) {
        return libc::timespec {
            tv_sec: i64::MAX,
            tv_nsec: 999_999_999,
        };
    }
    let s = sec as i64; // trunc toward zero; sec >= 0 here
    let frac = HZ * (sec - s as f64);
    let mut ns = frac as i64;
    if (ns as f64) < frac {
        ns += 1;
    }
    let mut s2 = s + ns / 1_000_000_000;
    ns %= 1_000_000_000;
    if ns < 0 {
        s2 -= 1;
        ns += 1_000_000_000;
    }
    libc::timespec {
        tv_sec: s2,
        tv_nsec: ns,
    }
}

/// settimeout: arm SIGALRM via timer_settime; fallback alarm().
fn settimeout(duration: f64, warn: bool) {
    let ts = dtotimespec(duration);
    // SAFETY: timer FFI.
    unsafe {
        let mut timerid: libc::timer_t = std::ptr::null_mut();
        if libc::timer_create(libc::CLOCK_REALTIME, std::ptr::null_mut(), &mut timerid) == 0 {
            let its = libc::itimerspec {
                it_interval: libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: ts,
            };
            if libc::timer_settime(timerid, 0, &its, std::ptr::null_mut()) == 0 {
                return;
            }
            if warn {
                error_msg_errno(prog_name(), b"warning: timer_settime", errno_val());
            }
            libc::timer_delete(timerid);
        } else if warn && errno_val() != libc::ENOSYS {
            error_msg_errno(prog_name(), b"warning: timer_create", errno_val());
        }
    }
    // fallback: alarm() single-second resolution
    let timeint: libc::c_uint = if duration >= u32::MAX as f64 {
        u32::MAX
    } else {
        let fl = duration as u32;
        fl + u32::from((fl as f64) < duration)
    };
    // SAFETY: alarm FFI.
    unsafe {
        libc::alarm(timeint);
    }
}

/// send_sig: kill(where,sig), ignoring sig first when where==0.
fn send_sig(wh: libc::pid_t, sig: libc::c_int) {
    // SAFETY: signal/kill FFI.
    unsafe {
        if wh == 0 {
            libc::signal(sig, libc::SIG_IGN);
        }
        libc::kill(wh, sig);
    }
}

/// cleanup(): the shared signal handler body.
/// # Safety: called from signal handler context.
unsafe fn cleanup(mut sig: libc::c_int) {
    if sig == libc::SIGALRM {
        TIMED_OUT.store(true, Ordering::SeqCst);
        sig = TERM_SIGNAL.load(Ordering::SeqCst);
    }
    let monitored = MONITORED_PID.load(Ordering::SeqCst);
    if monitored != 0 {
        let kill_after = f64::from_bits(KILL_AFTER_BITS.load(Ordering::SeqCst));
        if kill_after != 0.0 {
            let saved = errno_val();
            TERM_SIGNAL.store(libc::SIGKILL, Ordering::SeqCst);
            settimeout(kill_after, false);
            KILL_AFTER_BITS.store(0.0f64.to_bits(), Ordering::SeqCst);
            set_errno_val(saved);
        }
        if VERBOSE.load(Ordering::SeqCst) {
            // signame = sig2str(sig) else "%d"
            let name = sig2str(sig).unwrap_or_else(|| sig.to_string());
            let mut m = prog_name().to_vec();
            m.extend_from_slice(b": sending signal ");
            m.extend_from_slice(name.as_bytes());
            m.extend_from_slice(b" to command ");
            m.extend_from_slice(&quote_locale(command()));
            m.push(b'\n');
            stderr_write(&m);
        }
        send_sig(monitored, sig);
        if !FOREGROUND.load(Ordering::SeqCst) {
            send_sig(0, sig);
            if sig != libc::SIGKILL && sig != libc::SIGCONT {
                send_sig(monitored, libc::SIGCONT);
                send_sig(0, libc::SIGCONT);
            }
        }
    } else {
        libc::_exit(128 + sig);
    }
}

fn set_errno_val(e: i32) {
    // SAFETY: errno location FFI.
    unsafe {
        *libc::__errno_location() = e;
    }
}

fn unblock_signal(sig: libc::c_int) {
    // SAFETY: sigprocmask FFI.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        if libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) != 0 {
            error_msg_errno(prog_name(), b"warning: sigprocmask", errno_val());
        }
    }
}

fn install_sigchld() {
    // SAFETY: sigaction FFI.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_sigaction = chld_handler as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
    }
    unblock_signal(libc::SIGCHLD);
}

fn install_cleanup(sigterm: libc::c_int) {
    // SAFETY: sigaction/signal FFI.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_sigaction = cleanup_handler as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        for &sig in &[
            libc::SIGALRM,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGHUP,
            libc::SIGTERM,
            sigterm,
        ] {
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
    unsafe {
        libc::signal(libc::SIGTTIN, libc::SIG_IGN);
        libc::signal(libc::SIGTTOU, libc::SIG_IGN);
    }
    install_sigchld();
}

/// block_cleanup_and_chld: returns the previous mask for sigsuspend.
fn block_cleanup_and_chld(sigterm: libc::c_int) -> libc::sigset_t {
    // SAFETY: sigprocmask FFI.
    unsafe {
        let mut block_set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut block_set);
        for &sig in &[
            libc::SIGALRM,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGHUP,
            libc::SIGTERM,
            sigterm,
            libc::SIGCHLD,
        ] {
            libc::sigaddset(&mut block_set, sig);
        }
        let mut old_set: libc::sigset_t = std::mem::zeroed();
        if libc::sigprocmask(libc::SIG_BLOCK, &block_set, &mut old_set) != 0 {
            error_msg_errno(prog_name(), b"warning: sigprocmask", errno_val());
        }
        old_set
    }
}

/// disable_core_dumps: prctl(PR_SET_DUMPABLE, 0).
fn disable_core_dumps() -> bool {
    // SAFETY: prctl FFI.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 {
            return true;
        }
    }
    error_msg_errno(
        prog_name(),
        b"warning: disabling core dumps failed",
        errno_val(),
    );
    false
}

pub fn timeout_run(argv0: &[u8], args: &[Vec<u8>]) -> ! {
    PROG_NAME.set(argv0.to_vec()).ok();
    let prog = argv0;
    let o = match parse_opts(prog, argv0, args) {
        Ok(o) => o,
        Err(()) => usage_fail(prog),
    };
    let operands = &args[o.optind..];
    if operands.len() < 2 {
        usage_fail(prog);
    }
    let timeout = parse_duration(prog, &operands[0]);
    let cmd_args = &operands[1..];
    let command = cmd_args[0].clone();
    COMMAND.set(command.clone()).ok();

    // options into statics for handlers
    TERM_SIGNAL.store(o.term_signal, Ordering::SeqCst);
    KILL_AFTER_BITS.store(o.kill_after.to_bits(), Ordering::SeqCst);
    FOREGROUND.store(o.foreground, Ordering::SeqCst);
    VERBOSE.store(o.verbose, Ordering::SeqCst);

    if !o.foreground {
        // SAFETY: setpgid FFI.
        unsafe {
            libc::setpgid(0, 0);
        }
    }

    install_cleanup(o.term_signal);

    // SAFETY: fork FFI.
    let monitored = unsafe { libc::fork() };
    if monitored == -1 {
        error_msg_errno(prog_name(), b"fork system call failed", errno_val());
        std::process::exit(125);
    } else if monitored == 0 {
        // child
        // SAFETY: signal/execvp FFI.
        unsafe {
            libc::signal(libc::SIGTTIN, libc::SIG_DFL);
            libc::signal(libc::SIGTTOU, libc::SIG_DFL);
            // build argv: command + args, NUL-terminated c strings
            let mut cargv: Vec<*const libc::c_char> = Vec::with_capacity(cmd_args.len() + 1);
            let mut owned: Vec<std::ffi::CString> = Vec::with_capacity(cmd_args.len());
            for a in cmd_args {
                owned.push(std::ffi::CString::new(a.as_slice()).unwrap_or_default());
            }
            for c in &owned {
                cargv.push(c.as_ptr());
            }
            cargv.push(std::ptr::null());
            libc::execvp(cargv[0], cargv.as_ptr());
            let exit_status: i32 = if errno_val() == libc::ENOENT {
                127
            } else {
                126
            };
            let mut m = prog_name().to_vec();
            m.extend_from_slice(b": failed to run command ");
            m.extend_from_slice(&quote_locale(&command));
            m.extend_from_slice(b": ");
            m.extend_from_slice(&errno_str(errno_val()));
            m.push(b'\n');
            stderr_write(&m);
            libc::_exit(exit_status);
        }
    }

    MONITORED_PID.store(monitored, Ordering::SeqCst);

    // parent
    unblock_signal(libc::SIGALRM);
    settimeout(timeout, true);
    let cleanup_set = block_cleanup_and_chld(o.term_signal);

    let mut status: libc::c_int = 0;
    let mut preserve_status = o.preserve_status;
    let wait_result = loop {
        // SAFETY: waitpid/sigsuspend FFI.
        let r = unsafe { libc::waitpid(monitored, &mut status, libc::WNOHANG) };
        if r != 0 {
            break r;
        }
        unsafe {
            libc::sigsuspend(&cleanup_set);
        }
    };

    if wait_result < 0 {
        error_msg_errno(prog_name(), b"error waiting for command", errno_val());
        status = 125;
    } else {
        // SAFETY: wait status macros.
        unsafe {
            if libc::WIFEXITED(status) {
                status = libc::WEXITSTATUS(status);
            } else if libc::WIFSIGNALED(status) {
                let sig = libc::WTERMSIG(status);
                if libc::WCOREDUMP(status) {
                    error_msg(prog_name(), b"the monitored command dumped core");
                }
                if !TIMED_OUT.load(Ordering::SeqCst) && disable_core_dumps() {
                    libc::signal(sig, libc::SIG_DFL);
                    unblock_signal(sig);
                    libc::raise(sig);
                }
                if TIMED_OUT.load(Ordering::SeqCst) && sig == libc::SIGKILL {
                    preserve_status = true;
                }
                status = sig + 128;
            } else {
                let mut m = prog_name().to_vec();
                m.extend_from_slice(b": unknown status from command (");
                m.extend_from_slice(status.to_string().as_bytes());
                m.extend_from_slice(b")\n");
                stderr_write(&m);
                status = 1;
            }
        }
    }

    let timed_out = TIMED_OUT.load(Ordering::SeqCst);
    if timed_out && !preserve_status {
        status = 124;
    }
    std::process::exit(status);
}
