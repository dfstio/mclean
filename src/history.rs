#![allow(
    clippy::indexing_slicing,
    reason = "byte-level history parser indexes within checked bounds; to be replaced by get() by the end of March 2027"
)]

// Shell history redaction: finds AWS and Pulumi secrets in ~/.zsh_history, ~/.bash_history,
// ~/.zsh_sessions, ~/.bash_sessions, $ZDOTDIR and $HISTFILE, and replaces each secret value with
// REDACTED while keeping the commands and every other byte untouched.
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::emit;

// The text that replaces a secret value
pub(crate) const MARK: &[u8] = b"REDACTED";
// A history file bigger than this is left alone with a warning
const MAX_BYTES: u64 = 64 << 20;
// How long to wait for zsh's .LOCK on a history file, and how often to retry
const LOCK_WAIT: Duration = Duration::from_secs(2);
const LOCK_POLL: Duration = Duration::from_millis(100);
// How many times to retry a rewrite when an unlocked writer changes the file mid-rewrite
const REWRITE_TRIES: usize = 3;
// Prefix written to .LOCK files created by mclean so crashed mclean locks can be distinguished
// from zsh's own locks
const MCLEAN_LOCK_PREFIX: &str = "mclean ";
// Maximum nesting depth when recursing into quoted `ssh` / `sh -c` / `$(...)` commands in Rule C
const MAX_NESTED_CMD_DEPTH: u8 = 2;

const PULUMI_PREFIX: &[u8] = b"pul-";
const PULUMI_HEX_LEN: usize = 40;
const PULUMI_TOKEN_LEN: usize = PULUMI_PREFIX.len() + PULUMI_HEX_LEN;

// Refuse to follow a symbolic link on the final path component when opening a history file
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k"
    )
))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k"
    ))
))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "linux"
)))]
const O_NOFOLLOW: i32 = 0;

// Prevent read-only opens from blocking if a file is concurrently replaced with a FIFO
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "riscv64"
    )
))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "riscv64"
        )
    )
)))]
const O_NONBLOCK: i32 = 0;

// ELOOP returned by open(O_NOFOLLOW) when the final path component became a symlink
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const ELOOP: i32 = 62;
#[cfg(target_os = "linux")]
const ELOOP: i32 = 40;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "linux"
)))]
const ELOOP: i32 = -1;

// ESRCH returned by kill(pid, 0) when a process no longer exists
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "linux"
))]
const ESRCH: i32 = 3;

#[derive(Clone, Copy, PartialEq)]
enum SecretKind {
    Key,
    Token,
    Passphrase,
}

// ASCII-lowercase secret names matched case-insensitively in Rule A
const NAMED_SECRETS: &[(&[u8], SecretKind)] = &[
    (b"secret_access_key", SecretKind::Key),
    (b"secret-access-key", SecretKind::Key),
    (b"secretaccesskey", SecretKind::Key),
    (b"aws_secret_key", SecretKind::Key),
    (b"aws-secret-key", SecretKind::Key),
    (b"awssecretkey", SecretKind::Key),
    (b"session_token", SecretKind::Token),
    (b"session-token", SecretKind::Token),
    (b"sessiontoken", SecretKind::Token),
    (b"security_token", SecretKind::Token),
    (b"security-token", SecretKind::Token),
    (b"securitytoken", SecretKind::Token),
    (b"pulumi_access_token", SecretKind::Token),
    (b"pulumi-access-token", SecretKind::Token),
    (b"pulumiaccesstoken", SecretKind::Token),
    (b"pulumi_config_passphrase", SecretKind::Passphrase),
    (b"pulumi-config-passphrase", SecretKind::Passphrase),
    (b"pulumiconfigpassphrase", SecretKind::Passphrase),
];

// Flags on `pulumi` / `pulumi config` / `pulumi config set` that take a following word as value
// when not written `--flag=value`
const PULUMI_VALUE_FLAGS: &[&[u8]] = &[
    b"-s",
    b"--stack",
    b"--config-file",
    b"-C",
    b"--cwd",
    b"--color",
    b"--type",
    b"--tracing",
    b"--profiling",
    b"--event-log",
    b"--memprofilerate",
    b"-v",
    b"--verbose",
];

// One history file found to contain secrets
pub(crate) struct HistoryFile {
    pub(crate) path: PathBuf,
    id: (u64, u64),
    // Verified real directory above path (home when under home, else the file's parent) and its
    // inode, plus whether path sits under home
    root: PathBuf,
    root_id: (u64, u64),
    under_home: bool,
    // Only zsh history files use zsh's `<path>.LOCK` convention; bash does not
    use_zsh_lock: bool,
    pub(crate) secrets: usize,
    // Some(sessions_folder) for files in .zsh_sessions or .bash_sessions, None for top-level files
    group: Option<PathBuf>,
}

// What the history scan found; scanning only reads
#[derive(Default)]
pub(crate) struct HistoryPlan {
    pub(crate) home: Option<PathBuf>,
    pub(crate) files: Vec<HistoryFile>,
    pub(crate) warnings: u32,
}

impl HistoryPlan {
    pub(crate) fn has_work(&self) -> bool {
        !self.files.is_empty()
    }
}

// ----- Redaction -----

// Redacts AWS and Pulumi secrets from raw history bytes (never assumes UTF-8: zsh metafies
// non-ASCII bytes). Runs Rules A, B and C against each logical entry and merges overlapping spans
// so nested secrets are replaced cleanly in one pass and counted once.
pub(crate) fn redact(text: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(text.len());
    let mut total = 0;

    for (start, end) in LogicalEntries::new(text) {
        let entry = &text[start..end];
        let mut spans = Vec::new();
        if entry_may_have_named_secret(entry) {
            collect_named_spans(entry, &mut spans);
        }
        collect_pulumi_token_spans(entry, &mut spans);
        if entry_may_have_cli_secret(entry) {
            collect_cli_spans(entry, 0, 0, &mut spans);
        }
        if spans.is_empty() {
            out.extend_from_slice(entry);
            continue;
        }
        // Earliest start first; on ties, longest span first so outer spans subsume inner ones
        spans.sort_unstable_by_key(|&(s, e)| (s, Reverse(e)));
        let mut copied = 0;
        let mut i = 0;
        while i < spans.len() {
            let (s, mut e) = spans[i];
            i += 1;
            while i < spans.len() && spans[i].0 < e {
                e = e.max(spans[i].1);
                i += 1;
            }
            if s < copied || s >= e {
                continue;
            }
            out.extend_from_slice(&entry[copied..s]);
            out.extend_from_slice(MARK);
            copied = e;
            total += 1;
        }
        out.extend_from_slice(&entry[copied..]);
    }

    (out, total)
}

// Fast zero-allocation pre-checks so entries without candidate keywords allocate nothing
fn entry_may_have_named_secret(entry: &[u8]) -> bool {
    entry.windows(3).any(|w| {
        w.eq_ignore_ascii_case(b"sec")
            || w.eq_ignore_ascii_case(b"ses")
            || w.eq_ignore_ascii_case(b"pul")
    })
}

fn entry_may_have_cli_secret(entry: &[u8]) -> bool {
    contains_subslice(entry, b"pulumi") || contains_subslice(entry, b"aws")
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum QuoteKind {
    Single,
    AnsiSingle,
    Double,
}

// Compact top-level shell quote span on a logical entry
#[derive(Clone, Copy, Debug)]
struct QuoteSpan {
    open: usize,
    content_start: usize,
    // Index of the closing quote, or entry.len() if unclosed
    close: usize,
    closed: bool,
    kind: QuoteKind,
}

// Iterative explicit-stack nesting frame for balanced `"..."`, `$(...)` and `${...}` scanning
// (eliminates mutual recursion so adversarial nested input can never overflow the call stack).
// `DoubleBrace` distinguishes `"${...}"` (where `'` is literal in zsh) from unquoted `${...}`.
#[derive(Clone, Copy, PartialEq)]
enum NestFrame {
    Double,
    Paren,
    Brace,
    DoubleBrace,
}

// Iteratively scans from `start` until the `initial` frame closes:
// - `Double`: returns `(closing_quote_idx, true)`
// - `Paren`: returns `(byte_after_closing_paren, true)`
// - `Brace` / `DoubleBrace`: returns `(closing_brace_idx, true)`
// Returns `(entry.len(), false)` if unclosed.
fn scan_balanced(entry: &[u8], start: usize, initial: NestFrame) -> (usize, bool) {
    let mut stack = vec![initial];
    let mut q = start;
    while q < entry.len() {
        let Some(&top) = stack.last() else {
            break;
        };
        match top {
            NestFrame::Double => match entry[q] {
                b'\\' if q + 1 < entry.len() => q += 2,
                b'$' if entry.get(q + 1) == Some(&b'(') => {
                    stack.push(NestFrame::Paren);
                    q += 2;
                }
                b'$' if entry.get(q + 1) == Some(&b'{') => {
                    stack.push(NestFrame::DoubleBrace);
                    q += 2;
                }
                b'"' => {
                    stack.pop();
                    if stack.is_empty() {
                        return (q, true);
                    }
                    q += 1;
                }
                _ => q += 1,
            },
            NestFrame::Paren => match entry[q] {
                b'\\' if q + 1 < entry.len() => q += 2,
                b'$' if entry.get(q + 1) == Some(&b'\'') => {
                    q = scan_ansi_single_after(entry, q + 2);
                }
                b'\'' => {
                    q = scan_single_after(entry, q + 1);
                }
                b'"' => {
                    stack.push(NestFrame::Double);
                    q += 1;
                }
                b'$' if entry.get(q + 1) == Some(&b'(') => {
                    stack.push(NestFrame::Paren);
                    q += 2;
                }
                b'$' if entry.get(q + 1) == Some(&b'{') => {
                    stack.push(NestFrame::Brace);
                    q += 2;
                }
                b'(' => {
                    stack.push(NestFrame::Paren);
                    q += 1;
                }
                b')' => {
                    stack.pop();
                    q += 1;
                    if stack.is_empty() {
                        return (q, true);
                    }
                }
                _ => q += 1,
            },
            NestFrame::Brace => match entry[q] {
                b'\\' if q + 1 < entry.len() => q += 2,
                b'$' if entry.get(q + 1) == Some(&b'\'') => {
                    q = scan_ansi_single_after(entry, q + 2);
                }
                b'\'' => {
                    q = scan_single_after(entry, q + 1);
                }
                b'"' => {
                    stack.push(NestFrame::Double);
                    q += 1;
                }
                b'$' if entry.get(q + 1) == Some(&b'(') => {
                    stack.push(NestFrame::Paren);
                    q += 2;
                }
                b'$' if entry.get(q + 1) == Some(&b'{') => {
                    stack.push(NestFrame::Brace);
                    q += 2;
                }
                b'{' => {
                    stack.push(NestFrame::Brace);
                    q += 1;
                }
                b'}' => {
                    stack.pop();
                    if stack.is_empty() {
                        return (q, true);
                    }
                    q += 1;
                }
                _ => q += 1,
            },
            // Inside `"${...}"`, `'` is a literal apostrophe in zsh, not a single-quote opener
            NestFrame::DoubleBrace => match entry[q] {
                b'\\' if q + 1 < entry.len() => q += 2,
                b'"' => {
                    stack.push(NestFrame::Double);
                    q += 1;
                }
                b'$' if entry.get(q + 1) == Some(&b'(') => {
                    stack.push(NestFrame::Paren);
                    q += 2;
                }
                b'$' if entry.get(q + 1) == Some(&b'{') => {
                    stack.push(NestFrame::DoubleBrace);
                    q += 2;
                }
                b'{' => {
                    stack.push(NestFrame::DoubleBrace);
                    q += 1;
                }
                b'}' => {
                    stack.pop();
                    if stack.is_empty() {
                        return (q, true);
                    }
                    q += 1;
                }
                _ => q += 1,
            },
        }
    }
    (entry.len(), false)
}

fn scan_single_after(entry: &[u8], start: usize) -> usize {
    match entry[start..].iter().position(|&b| b == b'\'') {
        Some(rel) => start + rel + 1,
        None => entry.len(),
    }
}

fn scan_ansi_single_after(entry: &[u8], start: usize) -> usize {
    let mut q = start;
    while q < entry.len() {
        if entry[q] == b'\\' && q + 1 < entry.len() {
            q += 2;
        } else if entry[q] == b'\'' {
            return q + 1;
        } else {
            q += 1;
        }
    }
    entry.len()
}

fn scan_double_quote_end(entry: &[u8], start: usize) -> (usize, bool) {
    scan_balanced(entry, start, NestFrame::Double)
}

fn scan_cmd_subst_end(entry: &[u8], start: usize) -> usize {
    scan_balanced(entry, start, NestFrame::Paren).0
}

// Precomputed O(N) delimiter table for a logical entry:
// - `outer_quotes`: sorted top-level quote spans
// - `double_closes`: exact closing index for every balanced `"..."` / `$"..."` (including nested
//   ones inside `$(...)`, `${...}`, or lazily scanned single-quoted spans)
// - `brace_closes`: exact closing index for every balanced `${...}` (keyed by index of `{`)
// Every nested delimiter lookup in Rule A is O(1) and 100% exact (no unsound unclosed caching).
struct DelimTable {
    outer_quotes: Vec<QuoteSpan>,
    // Maps opening `"` index -> matching closing `"` index
    double_closes: HashMap<usize, usize>,
    // Maps `{` index of `${...}` -> matching closing `}` index
    brace_closes: HashMap<usize, usize>,
    // Tracks which single-quoted outer spans have already had their inner content scanned
    scanned_singles: HashSet<usize>,
}

impl DelimTable {
    fn build(entry: &[u8]) -> Self {
        let mut table = Self {
            outer_quotes: Vec::new(),
            double_closes: HashMap::new(),
            brace_closes: HashMap::new(),
            scanned_singles: HashSet::new(),
        };
        table.scan_region(entry, 0, entry.len(), true);
        table
    }

    // Lazily scans inner `"` and `${...}` pairs inside a single-quoted outer span at most once
    // (O(span.len()) amortized across the entire entry)
    fn ensure_single_scanned(&mut self, entry: &[u8], span: QuoteSpan) {
        if self.scanned_singles.insert(span.open) {
            self.scan_region(entry, span.content_start, span.close, false);
        }
    }

    // Single-pass iterative O(N) scanner that records top-level `outer_quotes` (when
    // `record_outer`) and every balanced `"` and `${...}` (or `\${...}` inside `"..."`) pair into
    // `double_closes` / `brace_closes`
    fn scan_region(&mut self, entry: &[u8], start: usize, end: usize, record_outer: bool) {
        #[derive(Clone, Copy)]
        enum DelimFrame {
            Double,
            Paren,
            Brace,
            DoubleBrace,
            EscapedBrace,
        }
        let slice = &entry[..end];
        let mut stack: Vec<(DelimFrame, usize, usize)> = Vec::new();
        let mut pos = start;
        while pos < end {
            if let Some(&(top, open_pos, _)) = stack.last() {
                match top {
                    DelimFrame::Double => match slice[pos] {
                        b'\\' if slice[pos..].starts_with(b"\\${") => {
                            stack.push((DelimFrame::EscapedBrace, pos + 2, pos + 3));
                            pos += 3;
                        }
                        b'\\' if pos + 1 < end => pos += 2,
                        b'$' if slice.get(pos + 1) == Some(&b'(') => {
                            stack.push((DelimFrame::Paren, pos, pos + 2));
                            pos += 2;
                        }
                        b'$' if slice.get(pos + 1) == Some(&b'{') => {
                            stack.push((DelimFrame::DoubleBrace, pos + 1, pos + 2));
                            pos += 2;
                        }
                        b'"' => {
                            let Some((_, quote_pos, content_start)) = stack.pop() else {
                                pos += 1;
                                continue;
                            };
                            // Record exact closing quote for `"` (at `content_start - 1`)
                            self.double_closes.insert(content_start - 1, pos);
                            if record_outer && stack.is_empty() {
                                self.outer_quotes.push(QuoteSpan {
                                    open: quote_pos,
                                    content_start,
                                    close: pos,
                                    closed: true,
                                    kind: QuoteKind::Double,
                                });
                            }
                            pos += 1;
                        }
                        _ => pos += 1,
                    },
                    DelimFrame::Paren => match slice[pos] {
                        b'\\' if pos + 1 < end => pos += 2,
                        b'$' if slice.get(pos + 1) == Some(&b'\'') => {
                            pos = scan_ansi_single_after(slice, pos + 2);
                        }
                        b'\'' => {
                            pos = scan_single_after(slice, pos + 1);
                        }
                        b'$' if slice.get(pos + 1) == Some(&b'"') => {
                            stack.push((DelimFrame::Double, pos, pos + 2));
                            pos += 2;
                        }
                        b'"' => {
                            stack.push((DelimFrame::Double, pos, pos + 1));
                            pos += 1;
                        }
                        b'$' if slice.get(pos + 1) == Some(&b'(') => {
                            stack.push((DelimFrame::Paren, pos, pos + 2));
                            pos += 2;
                        }
                        b'$' if slice.get(pos + 1) == Some(&b'{') => {
                            stack.push((DelimFrame::Brace, pos + 1, pos + 2));
                            pos += 2;
                        }
                        b'(' => {
                            stack.push((DelimFrame::Paren, pos, pos + 1));
                            pos += 1;
                        }
                        b')' => {
                            stack.pop();
                            pos += 1;
                        }
                        _ => pos += 1,
                    },
                    DelimFrame::Brace => match slice[pos] {
                        b'\\' if pos + 1 < end => pos += 2,
                        b'$' if slice.get(pos + 1) == Some(&b'\'') => {
                            pos = scan_ansi_single_after(slice, pos + 2);
                        }
                        b'\'' => {
                            pos = scan_single_after(slice, pos + 1);
                        }
                        b'$' if slice.get(pos + 1) == Some(&b'"') => {
                            stack.push((DelimFrame::Double, pos, pos + 2));
                            pos += 2;
                        }
                        b'"' => {
                            stack.push((DelimFrame::Double, pos, pos + 1));
                            pos += 1;
                        }
                        b'$' if slice.get(pos + 1) == Some(&b'(') => {
                            stack.push((DelimFrame::Paren, pos, pos + 2));
                            pos += 2;
                        }
                        b'$' if slice.get(pos + 1) == Some(&b'{') => {
                            stack.push((DelimFrame::Brace, pos + 1, pos + 2));
                            pos += 2;
                        }
                        b'{' => {
                            stack.push((DelimFrame::Brace, usize::MAX, pos + 1));
                            pos += 1;
                        }
                        b'}' => {
                            stack.pop();
                            if open_pos != usize::MAX {
                                self.brace_closes.insert(open_pos, pos);
                            }
                            pos += 1;
                        }
                        _ => pos += 1,
                    },
                    DelimFrame::DoubleBrace => match slice[pos] {
                        b'\\' if slice[pos..].starts_with(b"\\${") => {
                            stack.push((DelimFrame::EscapedBrace, pos + 2, pos + 3));
                            pos += 3;
                        }
                        b'\\' if pos + 1 < end => pos += 2,
                        b'$' if slice.get(pos + 1) == Some(&b'"') => {
                            stack.push((DelimFrame::Double, pos, pos + 2));
                            pos += 2;
                        }
                        b'"' => {
                            stack.push((DelimFrame::Double, pos, pos + 1));
                            pos += 1;
                        }
                        b'$' if slice.get(pos + 1) == Some(&b'(') => {
                            stack.push((DelimFrame::Paren, pos, pos + 2));
                            pos += 2;
                        }
                        b'$' if slice.get(pos + 1) == Some(&b'{') => {
                            stack.push((DelimFrame::DoubleBrace, pos + 1, pos + 2));
                            pos += 2;
                        }
                        b'{' => {
                            stack.push((DelimFrame::DoubleBrace, usize::MAX, pos + 1));
                            pos += 1;
                        }
                        b'}' => {
                            stack.pop();
                            if open_pos != usize::MAX {
                                self.brace_closes.insert(open_pos, pos);
                            }
                            pos += 1;
                        }
                        _ => pos += 1,
                    },
                    // Tracks `\${...}` inside outer double quotes without letting an unclosed `{`
                    // swallow the real closing `"` of the enclosing double-quoted string
                    DelimFrame::EscapedBrace => match slice[pos] {
                        b'\\' if slice[pos..].starts_with(b"\\${") => {
                            stack.push((DelimFrame::EscapedBrace, pos + 2, pos + 3));
                            pos += 3;
                        }
                        b'\\' if pos + 1 < end => pos += 2,
                        b'{' => {
                            stack.push((DelimFrame::EscapedBrace, usize::MAX, pos + 1));
                            pos += 1;
                        }
                        b'}' => {
                            stack.pop();
                            if open_pos != usize::MAX {
                                self.brace_closes.insert(open_pos, pos);
                            }
                            pos += 1;
                        }
                        b'"' => {
                            while matches!(stack.last(), Some(&(DelimFrame::EscapedBrace, _, _))) {
                                stack.pop();
                            }
                        }
                        _ => pos += 1,
                    },
                }
            } else {
                // Top level of this region
                match slice[pos] {
                    b'\\' => pos += usize::from(pos + 1 < end) + 1,
                    b'$' if slice.get(pos + 1) == Some(&b'\'') => {
                        let open = pos;
                        let content_start = pos + 2;
                        let after = scan_ansi_single_after(slice, content_start);
                        let closed = after <= end
                            && after > content_start
                            && slice[after - 1] == b'\''
                            && (after < end || is_unescaped_at(slice, content_start, after - 1));
                        let close = if closed { after - 1 } else { end };
                        if record_outer {
                            self.outer_quotes.push(QuoteSpan {
                                open,
                                content_start,
                                close,
                                closed,
                                kind: QuoteKind::AnsiSingle,
                            });
                        }
                        pos = after;
                    }
                    b'$' if slice.get(pos + 1) == Some(&b'"') => {
                        stack.push((DelimFrame::Double, pos, pos + 2));
                        pos += 2;
                    }
                    b'\'' => {
                        let open = pos;
                        let content_start = pos + 1;
                        let (close, closed) =
                            match slice[content_start..].iter().position(|&b| b == b'\'') {
                                Some(rel) => (content_start + rel, true),
                                None => (end, false),
                            };
                        if record_outer {
                            self.outer_quotes.push(QuoteSpan {
                                open,
                                content_start,
                                close,
                                closed,
                                kind: QuoteKind::Single,
                            });
                        }
                        pos = if closed { close + 1 } else { end };
                    }
                    b'"' => {
                        stack.push((DelimFrame::Double, pos, pos + 1));
                        pos += 1;
                    }
                    b'$' if slice.get(pos + 1) == Some(&b'(') => {
                        stack.push((DelimFrame::Paren, pos, pos + 2));
                        pos += 2;
                    }
                    b'$' if slice.get(pos + 1) == Some(&b'{') => {
                        stack.push((DelimFrame::Brace, pos + 1, pos + 2));
                        pos += 2;
                    }
                    _ => pos += 1,
                }
            }
        }
        // Record an unclosed top-level double quote if the bottom frame is `DelimFrame::Double`
        if record_outer && let Some(&(DelimFrame::Double, open, content_start)) = stack.first() {
            self.outer_quotes.push(QuoteSpan {
                open,
                content_start,
                close: end,
                closed: false,
                kind: QuoteKind::Double,
            });
        }
    }
}

fn is_unescaped_at(entry: &[u8], start: usize, idx: usize) -> bool {
    let mut slashes = 0;
    let mut k = idx;
    while k > start && entry[k - 1] == b'\\' {
        slashes += 1;
        k -= 1;
    }
    slashes % 2 == 0
}

// Advances a monotonic cursor into `spans` and returns the outer quote span strictly containing
// `pos` (i.e. `content_start <= pos < close`), if any
fn enclosing_quote(spans: &[QuoteSpan], cursor: &mut usize, pos: usize) -> Option<QuoteSpan> {
    while *cursor < spans.len() && spans[*cursor].close <= pos {
        *cursor += 1;
    }
    spans
        .get(*cursor)
        .copied()
        .filter(|span| span.content_start <= pos && pos < span.close)
}

// Checks whether an outer quote wraps a whole `KEY=VALUE` assignment in an env/export context
// (e.g. `export "KEY=two words"` or `docker run -e 'KEY=two words'`). Runs in O(word_len) using
// `cmd_first_word` tracked incrementally during the forward scan.
fn is_whole_quoted_assign(
    entry: &[u8],
    span: QuoteSpan,
    after_name: usize,
    p_before_eq: usize,
    cmd_first_word: &[u8],
) -> bool {
    if !span.closed || p_before_eq != after_name || span.content_start > after_name {
        return false;
    }
    if !entry[span.content_start..after_name]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
    {
        return false;
    }
    let mut end = span.open;
    while end > 0 && matches!(entry[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    let had_eq = end > 0 && entry[end - 1] == b'=';
    if had_eq {
        end -= 1;
    }
    let mut start = end;
    while start > 0
        && !matches!(
            entry[start - 1],
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')'
        )
    {
        start -= 1;
    }
    let prev = &entry[start..end];
    if matches!(
        prev,
        b"export"
            | b"env"
            | b"declare"
            | b"typeset"
            | b"local"
            | b"readonly"
            | b"-e"
            | b"--env"
            | b"--build-arg"
            | b"--from-literal"
            | b"--secret"
    ) {
        return true;
    }
    if had_eq {
        return false;
    }
    matches!(
        cmd_first_word,
        b"export" | b"env" | b"declare" | b"typeset" | b"local" | b"readonly"
    )
}

// Tracks the first word of the current shell command in O(N) total across `entry`
struct CmdHeadTracker {
    scan_pos: usize,
    span_cursor: usize,
    cmd_start: usize,
    head: (usize, usize),
}

impl CmdHeadTracker {
    fn new() -> Self {
        Self {
            scan_pos: 0,
            span_cursor: 0,
            cmd_start: 0,
            head: (0, 0),
        }
    }

    fn advance_to(&mut self, entry: &[u8], spans: &[QuoteSpan], target: usize) {
        while self.scan_pos < target {
            if let Some(span) = enclosing_quote(spans, &mut self.span_cursor, self.scan_pos) {
                self.scan_pos = span.close.min(target);
                continue;
            }
            let b = entry[self.scan_pos];
            if matches!(b, b';' | b'&' | b'|' | b'(' | b')' | b'\n') {
                self.cmd_start = self.scan_pos + 1;
                self.head = (self.cmd_start, self.cmd_start);
            } else if self.head.0 == self.head.1 && !matches!(b, b' ' | b'\t' | b'\r') {
                let start = self.scan_pos;
                let mut end = start;
                while end < entry.len()
                    && !matches!(
                        entry[end],
                        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')'
                    )
                {
                    end += 1;
                }
                self.head = (start, end);
            }
            self.scan_pos += 1;
        }
    }

    fn word<'a>(&self, entry: &'a [u8]) -> &'a [u8] {
        &entry[self.head.0..self.head.1]
    }
}

// Caches ONLY flat (non-nested) searches where the monotonic invariant is mathematically exact:
// - flat quotes (`'`, `\"`, `\'`): if none exists in `[failed_start..limit)`, none exists in
//   `[start2..limit)` for any `start2 >= failed_start`
// - plain backslash-free unquoted runs: every `start2` inside `[start..end]` ends at `end`
#[derive(Default)]
struct FlatCache {
    // [0: `'`, 1: `\"`, 2: `\'`] -> (limit, failed_start)
    no_closer: [(usize, usize); 3],
    // Last plain (backslash-free) unquoted run: (limit, in_outer_double, start, end)
    unquoted_run: Option<(usize, bool, usize, usize)>,
}

impl FlatCache {
    fn known_missing(&self, slot: usize, limit: usize, start: usize) -> bool {
        let (cached_limit, failed_start) = self.no_closer[slot];
        cached_limit == limit && start >= failed_start
    }

    fn record_missing(&mut self, slot: usize, limit: usize, start: usize) {
        self.no_closer[slot] = (limit, start);
    }
}

// Rule A: named secret values in assign form (`=`, `+=`, `:`), POSIX `${VAR:=secret}` /
// `${VAR:-secret}` defaults, or whitespace form (when shaped like a key or token). Strictly O(N)
// per logical entry.
fn collect_named_spans(entry: &[u8], out_spans: &mut Vec<(usize, usize)>) {
    let mut delims = DelimTable::build(entry);
    let mut quote_cursor = 0;
    let mut cmd_head = CmdHeadTracker::new();
    let mut cache = FlatCache::default();
    let mut checked_whole_assign_span: Option<usize> = None;

    let mut i = 0;
    while i < entry.len() {
        if !matches!(entry[i].to_ascii_lowercase(), b's' | b'a' | b'p') {
            i += 1;
            continue;
        }
        let Some((pat, kind)) = NAMED_SECRETS.iter().find(|(pat, _)| {
            entry.len() - i >= pat.len() && entry[i..i + pat.len()].eq_ignore_ascii_case(pat)
        }) else {
            i += 1;
            continue;
        };
        let after_name = i + pat.len();
        // The name must end here: skips PULUMI_CONFIG_PASSPHRASE_FILE, --secret-access-key-file
        if after_name < entry.len()
            && (entry[after_name].is_ascii_alphanumeric()
                || matches!(entry[after_name], b'_' | b'-'))
        {
            i += 1;
            continue;
        }
        match var_ref_kind(entry, i) {
            VarRef::Simple => {
                i = after_name;
                continue;
            }
            VarRef::Braced(brace_open) => {
                if let Some((vs, ve, resume)) = read_braced_default(
                    entry,
                    brace_open,
                    after_name,
                    &mut delims,
                    &mut quote_cursor,
                ) {
                    out_spans.push((vs, ve));
                    i = resume.max(after_name);
                    continue;
                }
                i = after_name;
                continue;
            }
            VarRef::None => {}
        }

        let mut p = after_name;
        // Optional closing quote after a JSON or escaped-JSON key name
        if entry[p..].starts_with(b"\\\"") || entry[p..].starts_with(b"\\'") {
            p += 2;
        } else if p < entry.len() && matches!(entry[p], b'"' | b'\'') {
            p += 1;
        }
        let ws = p;
        p = skip_ws_and_cont(entry, p, entry.len());

        // Support `=`, `+=` (shell append assignment), and `:`
        let assign_sep = if p < entry.len() && matches!(entry[p], b'=' | b':') {
            Some((entry[p], p, p > ws))
        } else if p == ws && entry[p..].starts_with(b"+=") {
            Some((b'=', p + 1, false))
        } else {
            None
        };

        if let Some((sep, eq_pos, had_ws_before_sep)) = assign_sep {
            // Skip `==` comparisons and Rust/C++ `::` scope operators
            if entry.get(eq_pos + 1) == Some(&sep) {
                i = eq_pos + 2;
                continue;
            }
            let outer = enclosing_quote(&delims.outer_quotes, &mut quote_cursor, eq_pos);
            if let Some(span) = outer
                && span.kind == QuoteKind::Single
            {
                delims.ensure_single_scanned(entry, span);
            }
            let limit = outer.map_or(entry.len(), |s| s.close);
            let in_outer_double = outer.is_some_and(|s| s.kind == QuoteKind::Double);
            // In shell `VAR= cmd` (no whitespace before `=`), spaces after `=` end an empty
            // assignment rather than introducing a value; only `\\\n` continues it. In `:` and
            // INI `key = val` (whitespace before `=`), spaces after the separator are skipped.
            let after_sep = if sep == b'=' && !had_ws_before_sep {
                skip_cont_only(entry, eq_pos + 1, limit)
            } else {
                skip_ws_and_cont(entry, eq_pos + 1, limit)
            };

            // Handle `ssh host 'export KEY='\''secret'\'''` single-quote splice right after `=`
            if sep == b'='
                && after_sep == limit
                && outer.is_some_and(|s| s.kind == QuoteKind::Single && s.closed)
                && entry[limit..].starts_with(b"'\\''")
            {
                let splice_start = limit + 4;
                if let Some(rel) = find_subslice(&entry[splice_start..], b"'\\''") {
                    let splice_end = splice_start + rel;
                    let val = &entry[splice_start..splice_end];
                    if is_assign_secret(val, sep, true, true) {
                        out_spans.push((splice_start, splice_end));
                        i = splice_end + 4;
                        continue;
                    }
                }
            }

            let val_span = if sep == b'='
                && let Some(span) = outer
                && checked_whole_assign_span != Some(span.open)
                && {
                    checked_whole_assign_span = Some(span.open);
                    cmd_head.advance_to(entry, &delims.outer_quotes, span.open);
                    is_whole_quoted_assign(entry, span, after_name, ws, cmd_head.word(entry))
                } {
                let sq = matches!(span.kind, QuoteKind::Single | QuoteKind::AnsiSingle);
                ValueSpan {
                    start: after_sep,
                    end: limit,
                    resume: limit,
                    quoted: true,
                    single_quoted: sq,
                    concat_disqualified: false,
                }
            } else {
                read_value(
                    &entry[..limit],
                    after_sep,
                    in_outer_double,
                    outer.is_some(),
                    &delims.double_closes,
                    &mut cache,
                )
            };

            if !val_span.concat_disqualified
                && is_assign_secret(
                    &entry[val_span.start..val_span.end],
                    sep,
                    val_span.quoted,
                    val_span.single_quoted,
                )
            {
                out_spans.push((val_span.start, val_span.end));
                i = val_span.resume.max(after_name);
                continue;
            }
        } else if p > ws && *kind != SecretKind::Passphrase {
            let outer = enclosing_quote(&delims.outer_quotes, &mut quote_cursor, ws);
            if let Some(span) = outer
                && span.kind == QuoteKind::Single
            {
                delims.ensure_single_scanned(entry, span);
            }
            let limit = outer.map_or(entry.len(), |s| s.close);
            let in_outer_double = outer.is_some_and(|s| s.kind == QuoteKind::Double);
            let val_p = skip_ws_and_cont(entry, ws, limit);
            if val_p < limit {
                let val_span = read_value(
                    &entry[..limit],
                    val_p,
                    in_outer_double,
                    outer.is_some(),
                    &delims.double_closes,
                    &mut cache,
                );
                if !val_span.concat_disqualified
                    && looks_like_secret(*kind, &entry[val_span.start..val_span.end])
                {
                    out_spans.push((val_span.start, val_span.end));
                    i = val_span.resume.max(after_name);
                    continue;
                }
            }
        }
        i = after_name;
    }
}

// Skips horizontal whitespace (`' '`, `'\t'`) and line continuations (`\\\n`, `\\\r\n`) up to limit
fn skip_ws_and_cont(entry: &[u8], mut p: usize, limit: usize) -> usize {
    while p < limit {
        if matches!(entry[p], b' ' | b'\t') {
            p += 1;
        } else if let Some(cont) = line_cont_len(&entry[..limit], p) {
            p += cont;
        } else {
            break;
        }
    }
    p
}

// Skips only `\\\n` / `\\\r\n` line continuations (never plain spaces/tabs) up to limit,
// stopping when the next line starts a separate pasted command (e.g. `export KEY=\\\nexport ...`)
fn skip_cont_only(entry: &[u8], mut p: usize, limit: usize) -> usize {
    while let Some(cont) = line_cont_len(&entry[..limit], p) {
        if next_line_starts_command(&entry[..limit], p + cont, true) {
            break;
        }
        p += cont;
    }
    p
}

#[derive(Clone, Copy, PartialEq)]
enum VarRef {
    None,
    Simple,
    // Index of `{` in `${...}`
    Braced(usize),
}

fn var_ref_kind(entry: &[u8], pos: usize) -> VarRef {
    let mut w = pos;
    while w > 0 && (entry[w - 1].is_ascii_alphanumeric() || entry[w - 1] == b'_') {
        w -= 1;
    }
    if w > 1 && entry[w - 1] == b'{' && entry[w - 2] == b'$' {
        VarRef::Braced(w - 1)
    } else if w > 0 && entry[w - 1] == b'$' {
        VarRef::Simple
    } else {
        VarRef::None
    }
}

// Handles `${AWS_SECRET_ACCESS_KEY:=secret}` and `${AWS_SECRET_ACCESS_KEY:-secret}` (and `=`,
// `-`, plus escaped `\"...\"` / `\'...\'` defaults) in O(1) using `delims.brace_closes`.
fn read_braced_default(
    entry: &[u8],
    brace_open: usize,
    after_name: usize,
    delims: &mut DelimTable,
    quote_cursor: &mut usize,
) -> Option<(usize, usize, usize)> {
    let outer = enclosing_quote(&delims.outer_quotes, quote_cursor, after_name);
    if let Some(span) = outer
        && span.kind == QuoteKind::Single
    {
        delims.ensure_single_scanned(entry, span);
    }
    let limit = outer.map_or(entry.len(), |s| s.close);
    let &close = delims.brace_closes.get(&brace_open)?;
    if close > limit || close <= after_name {
        return None;
    }
    let rest = &entry[after_name..close];
    let op_len = if rest.starts_with(b":=") || rest.starts_with(b":-") {
        2
    } else if rest.starts_with(b"=") || rest.starts_with(b"-") {
        1
    } else {
        return None;
    };
    let val_start = after_name + op_len;
    if val_start >= close {
        return None;
    }
    let in_outer_double = outer.is_some_and(|s| s.kind == QuoteKind::Double);
    // Unwrap `\"...\"` / `\'...\'`, or `"..."` / `$"..."` in O(1) via `delims.double_closes` (and
    // `'...'` / `$'...'` outside outer double quotes, where `DelimTable` never nests inside them)
    let (vs, ve, quoted, sq) = if close - val_start >= 4
        && ((entry[val_start..].starts_with(b"\\\"") && entry[..close].ends_with(b"\\\""))
            || (entry[val_start..].starts_with(b"\\'") && entry[..close].ends_with(b"\\'")))
    {
        let sq = entry[val_start + 1] == b'\'' && !in_outer_double;
        (val_start + 2, close - 2, true, sq)
    } else if close - val_start >= 3
        && entry[val_start..].starts_with(b"$\"")
        && entry[close - 1] == b'"'
        && delims.double_closes.get(&(val_start + 1)) == Some(&(close - 1))
    {
        (val_start + 2, close - 1, true, false)
    } else if close - val_start >= 2
        && entry[val_start] == b'"'
        && entry[close - 1] == b'"'
        && delims.double_closes.get(&val_start) == Some(&(close - 1))
    {
        (val_start + 1, close - 1, true, false)
    } else if !in_outer_double
        && close - val_start >= 3
        && entry[val_start..].starts_with(b"$'")
        && entry[close - 1] == b'\''
        && scan_ansi_single_after(&entry[..close], val_start + 2) == close
    {
        (val_start + 2, close - 1, true, true)
    } else if !in_outer_double
        && close - val_start >= 2
        && entry[val_start] == b'\''
        && entry[close - 1] == b'\''
        && !entry[val_start + 1..close - 1].contains(&b'\'')
    {
        (val_start + 1, close - 1, true, true)
    } else {
        (val_start, close, false, false)
    };
    if is_assign_secret(&entry[vs..ve], b'=', quoted, sq) {
        return Some((vs, ve, close + 1));
    }
    None
}

struct ValueSpan {
    start: usize,
    end: usize,
    resume: usize,
    quoted: bool,
    single_quoted: bool,
    // Set when a concatenated shell word's first non-empty segment starts with an unquoted or
    // double-quoted `$` / `` ` `` expansion (e.g. `"$A"-"$B"` or `"$DIR"/key`)
    concat_disqualified: bool,
}

// Reads a single quoted value, concatenated shell word (`'it'\''s-secret'`, `""secret`,
// `part1'part2'`), escaped-quoted JSON value (only inside outer double quotes), or unquoted value
// starting at `p` inside `slice`. Strictly O(1) amortized for rejected matches.
fn read_value(
    slice: &[u8],
    p: usize,
    in_outer_double: bool,
    in_outer_quote: bool,
    double_closes: &HashMap<usize, usize>,
    cache: &mut FlatCache,
) -> ValueSpan {
    if p >= slice.len() {
        return ValueSpan {
            start: p,
            end: p,
            resume: p,
            quoted: false,
            single_quoted: false,
            concat_disqualified: false,
        };
    }
    let limit = slice.len();

    // Escaped quotes `\"...\"` / `\'...\'` ONLY inside outer double-quoted strings (e.g. JSON in
    // `echo "{\"SecretAccessKey\":\"...\"}"`). Outside outer quotes, `\'` / `\"` are ordinary
    // backslash-escaped literal chars inside a shell word.
    if in_outer_double && (slice[p..].starts_with(b"\\\"") || slice[p..].starts_with(b"\\'")) {
        let slot = if slice[p + 1] == b'"' { 1 } else { 2 };
        let quote_byte = slice[p + 1];
        let start = p + 2;
        if !cache.known_missing(slot, limit, start) {
            if let Some(close) = find_escaped_quote_close(slice, start, quote_byte) {
                return ValueSpan {
                    start,
                    end: close,
                    resume: close + 2,
                    quoted: true,
                    single_quoted: false,
                    concat_disqualified: false,
                };
            }
            cache.record_missing(slot, limit, start);
        }
        let end = unquoted_end(slice, start, in_outer_double, cache);
        return ValueSpan {
            start,
            end,
            resume: end,
            quoted: false,
            single_quoted: false,
            concat_disqualified: false,
        };
    }

    // Outside outer quotes, detect concatenated shell words (`'it'\''s'`, `""key`, `a'b'`,
    // `"$A"-"$B"`)
    if !in_outer_quote {
        let seg = read_single_segment(slice, p, false, double_closes, cache);
        if seg.resume < slice.len() && is_concat_continuation(slice, seg.resume) {
            // Fast O(1) short-circuit: if the first non-empty segment already disqualifies this
            // concatenated word (e.g. `"$x"` in `session_token="$x"session_token="$x"...`), do
            // not scan the rest of the line
            if seg.end > seg.start && is_disqualified_first_segment(slice, &seg) {
                return ValueSpan {
                    start: p,
                    end: seg.resume,
                    resume: seg.resume,
                    quoted: true,
                    single_quoted: seg.single_quoted,
                    concat_disqualified: true,
                };
            }
            let (word_end, first_nonempty) = read_concat_word(slice, seg, double_closes, cache);
            let disqualified = match first_nonempty {
                None => true,
                Some((fs, fe, fsq)) => is_disqualified_segment_bytes(&slice[fs..fe], fsq),
            };
            return ValueSpan {
                start: p,
                end: word_end,
                resume: word_end,
                quoted: true,
                single_quoted: first_nonempty.is_some_and(|(_, _, fsq)| fsq),
                concat_disqualified: disqualified,
            };
        }
        return seg;
    }

    read_single_segment(slice, p, in_outer_double, double_closes, cache)
}

// Finds the closing `\"` or `\'` inside an outer double-quoted JSON literal: `4k + 1` backslashes
// before the quote (`\"`, `\\\\\"`, ...) close the string at `q + slashes - 1`, whereas `4k + 3`
// (`\\\"`, ...) are escaped inner quotes
fn find_escaped_quote_close(slice: &[u8], start: usize, quote_byte: u8) -> Option<usize> {
    let mut q = start;
    while q + 1 < slice.len() {
        if slice[q] == b'\\' {
            let mut slashes = 0;
            while q + slashes < slice.len() && slice[q + slashes] == b'\\' {
                slashes += 1;
            }
            if q + slashes < slice.len() && slice[q + slashes] == quote_byte && slashes % 4 == 1 {
                return Some(q + slashes - 1);
            }
            q += slashes + usize::from(q + slashes < slice.len());
        } else {
            q += 1;
        }
    }
    None
}

fn is_disqualified_first_segment(slice: &[u8], seg: &ValueSpan) -> bool {
    is_disqualified_segment_bytes(&slice[seg.start..seg.end], seg.single_quoted)
}

// Mirrors every `quoted = true` rejection condition in `is_assign_secret` so `read_concat_word`
// short-circuits in O(1) whenever the resulting concatenated word would be rejected
fn is_disqualified_segment_bytes(bytes: &[u8], single_quoted: bool) -> bool {
    bytes.is_empty()
        || bytes == MARK
        || bytes.starts_with(b"REDACTED/")
        || bytes.starts_with(b".*")
        || bytes.starts_with(b".+")
        || (bytes[0] == b'\\'
            && (bytes.len() < 2
                || matches!(
                    bytes[1],
                    b'w' | b'W' | b'd' | b'D' | b's' | b'S' | b'b' | b'B'
                )))
        || (bytes[0] == b'[' && looks_like_regex_class(bytes))
        || (!single_quoted && matches!(bytes[0], b'$' | b'`'))
        || matches!(bytes[0], b'(' | b'{' | b'<' | b'>')
}

fn read_single_segment(
    slice: &[u8],
    p: usize,
    in_outer_double: bool,
    double_closes: &HashMap<usize, usize>,
    cache: &mut FlatCache,
) -> ValueSpan {
    let limit = slice.len();
    if slice[p..].starts_with(b"$'") {
        let start = p + 2;
        if !cache.known_missing(0, limit, start) {
            let mut q = start;
            while q < limit {
                if slice[q] == b'\\' && q + 1 < limit {
                    q += 2;
                } else if slice[q] == b'\'' {
                    return ValueSpan {
                        start,
                        end: q,
                        resume: q + 1,
                        quoted: true,
                        single_quoted: !in_outer_double,
                        concat_disqualified: false,
                    };
                } else {
                    q += 1;
                }
            }
            cache.record_missing(0, limit, start);
        }
        let end = unquoted_end(slice, start, in_outer_double, cache);
        return ValueSpan {
            start,
            end,
            resume: end,
            quoted: false,
            single_quoted: !in_outer_double,
            concat_disqualified: false,
        };
    }
    if slice[p..].starts_with(b"$\"") {
        let quote_idx = p + 1;
        let start = p + 2;
        if let Some(&close) = double_closes.get(&quote_idx)
            && close < limit
        {
            return ValueSpan {
                start,
                end: close,
                resume: close + 1,
                quoted: true,
                single_quoted: false,
                concat_disqualified: false,
            };
        }
        let end = unquoted_end(slice, start, in_outer_double, cache);
        return ValueSpan {
            start,
            end,
            resume: end,
            quoted: false,
            single_quoted: false,
            concat_disqualified: false,
        };
    }
    if slice[p] == b'\'' {
        let start = p + 1;
        if !cache.known_missing(0, limit, start) {
            if let Some(rel) = slice[start..].iter().position(|&b| b == b'\'') {
                return ValueSpan {
                    start,
                    end: start + rel,
                    resume: start + rel + 1,
                    quoted: true,
                    single_quoted: !in_outer_double,
                    concat_disqualified: false,
                };
            }
            cache.record_missing(0, limit, start);
        }
        let end = unquoted_end(slice, start, in_outer_double, cache);
        return ValueSpan {
            start,
            end,
            resume: end,
            quoted: false,
            single_quoted: !in_outer_double,
            concat_disqualified: false,
        };
    }
    if slice[p] == b'"' {
        let start = p + 1;
        if let Some(&close) = double_closes.get(&p)
            && close < limit
        {
            return ValueSpan {
                start,
                end: close,
                resume: close + 1,
                quoted: true,
                single_quoted: false,
                concat_disqualified: false,
            };
        }
        let end = unquoted_end(slice, start, in_outer_double, cache);
        return ValueSpan {
            start,
            end,
            resume: end,
            quoted: false,
            single_quoted: false,
            concat_disqualified: false,
        };
    }
    let end = unquoted_end(slice, p, in_outer_double, cache);
    ValueSpan {
        start: p,
        end,
        resume: end,
        quoted: false,
        single_quoted: false,
        concat_disqualified: false,
    }
}

// Whether `slice[pos]` continues the same shell word right after a quote/unquoted piece
fn is_concat_continuation(slice: &[u8], pos: usize) -> bool {
    let b = slice[pos];
    if matches!(b, b'\'' | b'"') {
        return true;
    }
    if b == b'\\' {
        if line_cont_len(slice, pos).is_some() {
            return false;
        }
        return pos + 1 < slice.len();
    }
    !is_unquoted_stop(b)
}

// Advances across remaining concatenated shell-word segments, short-circuiting as soon as the first
// non-empty segment is disqualified so repeated `""$x` concatenations stay O(N)
fn read_concat_word(
    slice: &[u8],
    first: ValueSpan,
    double_closes: &HashMap<usize, usize>,
    cache: &mut FlatCache,
) -> (usize, Option<(usize, usize, bool)>) {
    let mut first_nonempty =
        (first.end > first.start).then_some((first.start, first.end, first.single_quoted));
    let mut pos = first.resume;
    while pos < slice.len() && is_concat_continuation(slice, pos) {
        let seg = if slice[pos..].starts_with(b"$'")
            || slice[pos..].starts_with(b"$\"")
            || matches!(slice[pos], b'\'' | b'"')
        {
            read_single_segment(slice, pos, false, double_closes, cache)
        } else {
            let end = unquoted_end(slice, pos, false, cache);
            ValueSpan {
                start: pos,
                end,
                resume: end,
                quoted: false,
                single_quoted: false,
                concat_disqualified: false,
            }
        };
        if first_nonempty.is_none() && seg.end > seg.start {
            first_nonempty = Some((seg.start, seg.end, seg.single_quoted));
            if is_disqualified_first_segment(slice, &seg) {
                return (seg.resume, first_nonempty);
            }
        }
        if seg.resume <= pos {
            break;
        }
        pos = seg.resume;
    }
    (pos, first_nonempty)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// Length of a `\\\n` or `\\\r\n` line continuation starting at `pos`, if present
fn line_cont_len(slice: &[u8], pos: usize) -> Option<usize> {
    if slice.get(pos) != Some(&b'\\') {
        return None;
    }
    if slice.get(pos + 1) == Some(&b'\n') {
        Some(2)
    } else if slice.get(pos + 1) == Some(&b'\r') && slice.get(pos + 2) == Some(&b'\n') {
        Some(3)
    } else {
        None
    }
}

// Scans an unquoted value. Stops before `\\\n` / `\\\r\n` because `.zsh_history` uses `\\\n` to
// separate pasted lines (e.g. `AWS_SECRET_ACCESS_KEY=...\\\nAWS_ACCESS_KEY_ID=...`). Caches the
// last scanned run so repeated rejected unquoted tokens stay O(N) even with backslashes (any
// `start` not immediately preceded by `\` is guaranteed to be an iteration boundary of the cached
// scan and therefore reaches the exact same `cend`).
fn unquoted_end(slice: &[u8], start: usize, in_outer_double: bool, cache: &mut FlatCache) -> usize {
    let limit = slice.len();
    if let Some((climit, cdouble, cstart, cend)) = cache.unquoted_run
        && climit == limit
        && cdouble == in_outer_double
        && start >= cstart
        && start <= cend
        && (start == cstart || slice[start - 1] != b'\\')
    {
        return cend;
    }
    let mut q = start;
    while q < limit {
        if slice[q] == b'\\' {
            if line_cont_len(slice, q).is_some() || q + 1 >= limit {
                break;
            }
            if in_outer_double && matches!(slice[q + 1], b'"' | b'\'') {
                break;
            }
            q += 2;
            continue;
        }
        if is_unquoted_stop(slice[q]) {
            break;
        }
        q += 1;
    }
    if q > start {
        cache.unquoted_run = Some((limit, in_outer_double, start, q));
    }
    q
}

// Bytes that end an unquoted value. `=`, `/` and `+` are kept because base64 AWS keys and STS
// session tokens use them.
fn is_unquoted_stop(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'\''
                | b'"'
                | b';'
                | b'&'
                | b'|'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b']'
                | b'<'
                | b'>'
                | b','
                | b'`'
        )
}

// Assign-form values that count as secrets: skips empty values, already-redacted values, sed
// wildcards and `REDACTED/...` replacements, jq field paths, regex classes, `#` comments, common
// boolean/type literals, and (outside single quotes) shell expansions
fn is_assign_secret(val: &[u8], sep: u8, quoted: bool, single_quoted: bool) -> bool {
    if val.is_empty()
        || val == MARK
        || val.starts_with(b"REDACTED/")
        || val.starts_with(b".*")
        || val.starts_with(b".+")
    {
        return false;
    }
    if !quoted {
        if val == b"#" || (sep == b':' && val[0] == b'.') {
            return false;
        }
        if matches!(
            val,
            b"true"
                | b"false"
                | b"null"
                | b"None"
                | b"undefined"
                | b"str"
                | b"string"
                | b"String"
                | b"bool"
                | b"int"
                | b"usize"
        ) {
            return false;
        }
    }
    // Allow escaped literal values (`\$val`, `\'val`, `"\"val\""`, `$'\'val'`), while skipping
    // regex shorthand classes (`\w+`, `\S+`) and bare `\"` / `\'`
    if val[0] == b'\\' {
        if val.len() < 2 {
            return false;
        }
        if matches!(
            val[1],
            b'w' | b'W' | b'd' | b'D' | b's' | b'S' | b'b' | b'B'
        ) {
            return false;
        }
        if matches!(val[1], b'"' | b'\'') {
            return quoted || val.len() >= 3;
        }
        return true;
    }
    if val[0] == b'[' {
        return quoted && !looks_like_regex_class(val);
    }
    if single_quoted {
        !matches!(val[0], b'(' | b'{' | b'<' | b'>')
    } else {
        !matches!(val[0], b'$' | b'(' | b'{' | b'<' | b'>' | b'`')
    }
}

fn looks_like_regex_class(val: &[u8]) -> bool {
    const MAX_REGEX_CLASS_LEN: usize = 64;
    let prefix = &val[..val.len().min(MAX_REGEX_CLASS_LEN)];
    let Some(close) = prefix.iter().position(|&b| b == b']') else {
        return val.len() <= MAX_REGEX_CLASS_LEN;
    };
    let next = val.get(close + 1).copied();
    matches!(next, Some(b'*' | b'+' | b'?' | b'{') | None)
}

// Whitespace-form values (such as `aws configure set aws_secret_access_key <val>`) must match the
// shape of the secret kind so commands like `unset AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN` stay
fn looks_like_secret(kind: SecretKind, val: &[u8]) -> bool {
    match kind {
        SecretKind::Key => {
            val.len() == 40
                && val
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'/' | b'+'))
        }
        SecretKind::Token => {
            val.len() >= 100
                && val.iter().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(*b, b'/' | b'+' | b'=' | b'-' | b'_')
                })
        }
        SecretKind::Passphrase => false,
    }
}

// Rule B: Pulumi access tokens (`pul-` followed by 40 hex digits) anywhere in an entry
fn collect_pulumi_token_spans(entry: &[u8], spans: &mut Vec<(usize, usize)>) {
    let mut i = 0;
    while i < entry.len() {
        if entry[i..].starts_with(PULUMI_PREFIX)
            && (i == 0 || !entry[i - 1].is_ascii_alphanumeric())
            && i + PULUMI_TOKEN_LEN <= entry.len()
            && entry[i + PULUMI_PREFIX.len()..i + PULUMI_TOKEN_LEN]
                .iter()
                .all(u8::is_ascii_hexdigit)
            && (i + PULUMI_TOKEN_LEN == entry.len()
                || !entry[i + PULUMI_TOKEN_LEN].is_ascii_alphanumeric())
        {
            spans.push((i, i + PULUMI_TOKEN_LEN));
            i += PULUMI_TOKEN_LEN;
        } else {
            i += 1;
        }
    }
}

// Zero-allocation iterator grouping consecutive physical lines joined by a trailing unescaped `\`
// before `\n` or `\r\n`
struct LogicalEntries<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> LogicalEntries<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl Iterator for LogicalEntries<'_> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.data.len() {
            return None;
        }
        let entry_start = self.pos;
        loop {
            let rest = &self.data[self.pos..];
            let (body_end, next_pos) = match rest.iter().position(|&b| b == b'\n') {
                Some(nl) => {
                    let end = if nl > 0 && rest[nl - 1] == b'\r' {
                        self.pos + nl - 1
                    } else {
                        self.pos + nl
                    };
                    (end, self.pos + nl + 1)
                }
                None => (self.data.len(), self.data.len()),
            };
            let mut slashes = 0;
            let mut k = body_end;
            while k > self.pos && self.data[k - 1] == b'\\' {
                slashes += 1;
                k -= 1;
            }
            self.pos = next_pos;
            if slashes % 2 == 0 || self.pos >= self.data.len() {
                break;
            }
        }
        Some((entry_start, self.pos))
    }
}

#[derive(Clone, Copy)]
enum Token {
    // `;`, `&&`, `||`, `&`, `(`, `)`, newline, or a pasted zsh command boundary after `\\\n`
    Sep,
    // `|` or `|&`
    Pipe,
    // `<<<` (takes the next Word as stdin)
    HereString,
    // Redirection operator whose target is the next Word (`>`, `>>`, `2>`, `<`, `<<`, etc.)
    Redir,
    // Self-contained redirection with no separate target word (`2>&1`, `2>&-`)
    RedirInline,
    Word(usize, usize),
}

// Whether `entry[pos..]` (immediately after `\\\n` / `\\\r\n`) starts a new pasted command line
// rather than continuing the previous command's arguments.
// - Indented lines (`  ...`) are continuations unless starting with `pulumi` / `aws`.
// - Base64-padded values (`...=` / `...==`) and wrapped `key=value` args are NOT treated as new
//   commands.
// - Unindented lines right after a pasted `word\` (no space before `\`) that begin with a
//   command word followed by whitespace (e.g. `git status`, `aws-vault exec ...`) ARE new
//   commands.
fn next_line_starts_command(entry: &[u8], pos: usize, had_space_before_slash: bool) -> bool {
    let mut p = pos;
    while p < entry.len() && matches!(entry[p], b' ' | b'\t') {
        p += 1;
    }
    let indented = p > pos;
    if p >= entry.len() {
        return false;
    }
    let start = p;
    while p < entry.len()
        && !matches!(
            entry[p],
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'#'
        )
    {
        p += 1;
    }
    let word = &entry[start..p];
    if word.is_empty() || word.starts_with(b"-") {
        return false;
    }
    let base = basename(word);
    if matches!(base, b"pulumi" | b"aws") {
        return true;
    }
    if indented {
        return false;
    }
    if matches!(
        base,
        b"export"
            | b"echo"
            | b"printf"
            | b"print"
            | b"ssh"
            | b"sh"
            | b"bash"
            | b"zsh"
            | b"env"
            | b"sudo"
            | b"cat"
            | b"aws-vault"
    ) {
        return true;
    }
    // Unindented pasted line after `word\` (no space before `\`, which is zsh's serialization of
    // a literal newline): if the first token is a plain command name followed by spaces/args
    // (e.g. `git status`), treat it as a separate command
    if !had_space_before_slash
        && p < entry.len()
        && matches!(entry[p], b' ' | b'\t')
        && word
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'/' | b'.'))
    {
        return true;
    }
    false
}

// Zero-allocation streaming shell tokenizer for a logical entry
struct TokenStream<'a> {
    entry: &'a [u8],
    i: usize,
}

impl<'a> TokenStream<'a> {
    fn new(entry: &'a [u8]) -> Self {
        Self { entry, i: 0 }
    }
}

impl Iterator for TokenStream<'_> {
    type Item = Token;

    fn next(&mut self) -> Option<Self::Item> {
        let entry = self.entry;
        while self.i < entry.len() {
            if matches!(entry[self.i], b' ' | b'\t' | b'\r') {
                self.i += 1;
                continue;
            }
            if entry[self.i] == b'\n' {
                self.i += 1;
                return Some(Token::Sep);
            }
            if let Some(cont) = line_cont_len(entry, self.i) {
                let had_space = self.i > 0 && matches!(entry[self.i - 1], b' ' | b'\t');
                let after = self.i + cont;
                self.i = after;
                if next_line_starts_command(entry, after, had_space) {
                    return Some(Token::Sep);
                }
                continue;
            }
            // Unquoted `#` at start of a word begins a comment to end of line
            if entry[self.i] == b'#' {
                while self.i < entry.len() && entry[self.i] != b'\n' {
                    self.i += 1;
                }
                continue;
            }
            if entry[self.i] == b'|' {
                if entry.get(self.i + 1) == Some(&b'|') {
                    self.i += 2;
                    return Some(Token::Sep);
                }
                if entry.get(self.i + 1) == Some(&b'&') {
                    self.i += 2;
                    return Some(Token::Pipe);
                }
                self.i += 1;
                return Some(Token::Pipe);
            }
            if entry[self.i] == b'&' {
                if entry[self.i..].starts_with(b"&>>") {
                    self.i += 3;
                    return Some(Token::Redir);
                }
                if entry[self.i..].starts_with(b"&>") {
                    self.i += 2;
                    return Some(Token::Redir);
                }
                if entry.get(self.i + 1) == Some(&b'&') {
                    self.i += 2;
                    return Some(Token::Sep);
                }
                self.i += 1;
                return Some(Token::Sep);
            }
            if matches!(entry[self.i], b';' | b'(' | b')') {
                self.i += 1;
                return Some(Token::Sep);
            }
            // Optional fd digits immediately followed by `<` or `>`
            let mut d = self.i;
            while d < entry.len() && entry[d].is_ascii_digit() {
                d += 1;
            }
            if d < entry.len() && matches!(entry[d], b'<' | b'>') {
                if entry[d..].starts_with(b"<<<") {
                    self.i = d + 3;
                    return Some(Token::HereString);
                }
                let (tok, next) = read_redir(entry, d);
                self.i = next;
                return Some(tok);
            }
            let start = self.i;
            while self.i < entry.len() {
                match entry[self.i] {
                    b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<'
                    | b'>' => break,
                    b'\\' => {
                        if let Some(cont) = line_cont_len(entry, self.i) {
                            let after = self.i + cont;
                            // Join across `\\\n` only when non-separator word bytes immediately
                            // follow AND the next line does not start a new pasted command
                            if after < entry.len()
                                && !matches!(
                                    entry[after],
                                    b' ' | b'\t'
                                        | b'\r'
                                        | b'\n'
                                        | b';'
                                        | b'&'
                                        | b'|'
                                        | b'('
                                        | b')'
                                        | b'<'
                                        | b'>'
                                        | b'#'
                                )
                                && !next_line_starts_command(entry, after, false)
                            {
                                self.i = after;
                                continue;
                            }
                            break;
                        }
                        self.i += usize::from(self.i + 1 < entry.len()) + 1;
                    }
                    b'$' if entry.get(self.i + 1) == Some(&b'(') => {
                        self.i = scan_cmd_subst_end(entry, self.i + 2);
                    }
                    b'$' if entry.get(self.i + 1) == Some(&b'\'') => {
                        self.i = scan_ansi_single_after(entry, self.i + 2);
                    }
                    b'$' if entry.get(self.i + 1) == Some(&b'"') => {
                        let (close, closed) = scan_double_quote_end(entry, self.i + 2);
                        self.i = if closed { close + 1 } else { entry.len() };
                    }
                    b'`' => {
                        self.i += 1;
                        while self.i < entry.len() && entry[self.i] != b'`' {
                            if entry[self.i] == b'\\' && self.i + 1 < entry.len() {
                                self.i += 2;
                            } else {
                                self.i += 1;
                            }
                        }
                        if self.i < entry.len() {
                            self.i += 1;
                        }
                    }
                    b'\'' => {
                        self.i = scan_single_after(entry, self.i + 1);
                    }
                    b'"' => {
                        let (close, closed) = scan_double_quote_end(entry, self.i + 1);
                        self.i = if closed { close + 1 } else { entry.len() };
                    }
                    _ => self.i += 1,
                }
            }
            if self.i > start {
                return Some(Token::Word(start, self.i));
            }
            self.i += 1;
        }
        None
    }
}

fn read_redir(entry: &[u8], d: usize) -> (Token, usize) {
    if entry[d..].starts_with(b"<<-") {
        return (Token::Redir, d + 3);
    }
    if entry[d..].starts_with(b"<&") || entry[d..].starts_with(b">&") {
        let mut r = d + 2;
        if r < entry.len() && entry[r] == b'-' {
            return (Token::RedirInline, r + 1);
        }
        let digit_start = r;
        while r < entry.len() && entry[r].is_ascii_digit() {
            r += 1;
        }
        if r > digit_start {
            return (Token::RedirInline, r);
        }
        return (Token::Redir, d + 2);
    }
    if entry[d..].starts_with(b"<<")
        || entry[d..].starts_with(b">>")
        || entry[d..].starts_with(b"<>")
        || entry[d..].starts_with(b">|")
    {
        return (Token::Redir, d + 2);
    }
    (Token::Redir, d + 1)
}

#[derive(Default)]
struct ParsedCmd {
    words: Vec<(usize, usize)>,
    here_string: Option<(usize, usize)>,
    // Whether this command received stdin from the previous command via `|`
    piped_from_prev: bool,
}

// Rule C: CLI commands whose secrets appear as positional or flag arguments (`pulumi config set
// --secret`, `pulumi config set-all --secret`, `aws secretsmanager ... --secret-string` /
// `--secret-binary`, `aws ssm put-parameter --type SecureString --value`, and `aws configure set`).
// Streams commands without buffering all tokens, appending spans offset by `base` into `spans`.
fn collect_cli_spans(entry: &[u8], base: usize, depth: u8, spans: &mut Vec<(usize, usize)>) {
    let mut local_spans: Vec<(usize, usize)> = Vec::new();
    let mut prev: Option<ParsedCmd> = None;
    let mut current = ParsedCmd::default();
    let mut expect_redir_target = false;
    let mut expect_here_string = false;

    for token in TokenStream::new(entry) {
        if expect_redir_target {
            expect_redir_target = false;
            if matches!(token, Token::Word(..)) {
                continue;
            }
        }
        if expect_here_string {
            expect_here_string = false;
            if let Token::Word(s, e) = token {
                current.here_string = Some((s, e));
                continue;
            }
        }
        match token {
            Token::Word(s, e) => current.words.push((s, e)),
            Token::RedirInline => {}
            Token::Redir => expect_redir_target = true,
            Token::HereString => expect_here_string = true,
            Token::Pipe => {
                if !current.words.is_empty() {
                    let prev_ref = prev.as_ref().filter(|_| current.piped_from_prev);
                    collect_command_spans(entry, &current, prev_ref, depth, &mut local_spans);
                    prev = Some(current);
                    current = ParsedCmd {
                        piped_from_prev: true,
                        ..ParsedCmd::default()
                    };
                } else {
                    current.piped_from_prev = false;
                    prev = None;
                }
            }
            Token::Sep => {
                if !current.words.is_empty() {
                    let prev_ref = prev.as_ref().filter(|_| current.piped_from_prev);
                    collect_command_spans(entry, &current, prev_ref, depth, &mut local_spans);
                }
                prev = None;
                current = ParsedCmd::default();
            }
        }
    }
    if !current.words.is_empty() {
        let prev_ref = prev.as_ref().filter(|_| current.piped_from_prev);
        collect_command_spans(entry, &current, prev_ref, depth, &mut local_spans);
    }

    for (s, e) in local_spans {
        spans.push((base + s, base + e));
    }
}

fn is_cli_name(w: &[u8], cmd: &[u8]) -> bool {
    !w.starts_with(b"-")
        && !w.contains(&b'=')
        && (w == cmd
            || (w.len() > cmd.len() && w.ends_with(cmd) && w[w.len() - cmd.len() - 1] == b'/'))
}

fn is_cmd_boundary_word(raw: &[u8], unwrapped: &[u8]) -> bool {
    raw == b"\\;"
        || raw == b"\\&&"
        || is_cli_name(unwrapped, b"pulumi")
        || is_cli_name(unwrapped, b"aws")
}

// Visits each word in `cmd.words` at most once (advancing `idx` by the number of words consumed
// by `collect_pulumi_spans` / `collect_aws_spans`), guaranteeing O(words.len()) runtime even on
// adversarial `"aws ".repeat(50_000)` or `"pulumi config set ".repeat(20_000)` lines while still
// catching multiple `aws`/`pulumi` commands separated by `\;` in `ssh prod ...`.
fn collect_command_spans(
    entry: &[u8],
    cmd: &ParsedCmd,
    prev: Option<&ParsedCmd>,
    depth: u8,
    spans: &mut Vec<(usize, usize)>,
) {
    let words = &cmd.words;
    let is_shell_or_ssh = words.iter().any(|&(s, e)| {
        let (us, ue, quoted, _) = unwrap_quotes_span(entry, s, e);
        !quoted
            && matches!(
                basename(&entry[us..ue]),
                b"ssh" | b"sh" | b"bash" | b"zsh" | b"dash" | b"ksh"
            )
    });
    let mut idx = 0;

    while idx < words.len() {
        let (s, e) = words[idx];
        let (us, ue, _, _) = unwrap_quotes_span(entry, s, e);
        let name = &entry[us..ue];
        if is_cli_name(name, b"pulumi") {
            let consumed =
                collect_pulumi_spans(entry, &words[idx + 1..], cmd.here_string, prev, spans);
            idx += 1 + consumed;
            continue;
        }
        if is_cli_name(name, b"aws") {
            let consumed = collect_aws_spans(entry, &words[idx + 1..], spans);
            idx += 1 + consumed;
            continue;
        }
        idx += 1;
    }

    if depth < MAX_NESTED_CMD_DEPTH {
        // Recurse into command substitutions (`$(...)` and `` `...` ``) inside any word
        for &(s, e) in words {
            collect_subst_spans(entry, s, e, depth, spans);
        }
        // Recurse into quoted remote/subshell commands like `ssh prod 'pulumi config set ...'`,
        // `ssh prod 'pulumi ... '\''my secret'\'''`, and `ssh prod "pulumi ... \"my secret\""`
        if is_shell_or_ssh {
            for &(s, e) in words {
                let (us, ue, quoted, single_quoted) = unwrap_quotes_span(entry, s, e);
                if quoted {
                    if entry_may_have_cli_secret(&entry[us..ue]) {
                        if single_quoted {
                            collect_cli_spans(&entry[us..ue], us, depth + 1, spans);
                        } else {
                            collect_double_quoted_cli_spans(entry, us, ue, depth + 1, spans);
                        }
                    }
                } else if e - s >= 6
                    && entry[s] == b'\''
                    && entry[e - 1] == b'\''
                    && entry_may_have_cli_secret(&entry[s..e])
                    && contains_subslice(&entry[s..e], b"'\\''")
                {
                    collect_single_spliced_cli_spans(entry, s + 1, e - 1, depth + 1, spans);
                }
            }
        }
    }
}

// Scans a word `entry[start..end]` for embedded `$(...)` and `` `...` `` command substitutions,
// properly tracking double-quote state so apostrophes inside `"..."` (e.g. `"it's $(...)"`) stay
// literal and double-quoted backticks (`"`...`"`) unescape `\"`.
fn collect_subst_spans(
    entry: &[u8],
    start: usize,
    end: usize,
    depth: u8,
    spans: &mut Vec<(usize, usize)>,
) {
    let slice = &entry[..end];
    let mut in_double = false;
    let mut q = start;
    while q < end {
        if in_double {
            match slice[q] {
                b'\\' => q += usize::from(q + 1 < end) + 1,
                b'"' => {
                    in_double = false;
                    q += 1;
                }
                b'$' if slice.get(q + 1) == Some(&b'(') => {
                    let inner_start = q + 2;
                    let (after, closed) = scan_balanced(slice, inner_start, NestFrame::Paren);
                    let inner_end = if closed { after - 1 } else { after };
                    if inner_end > inner_start
                        && entry_may_have_cli_secret(&entry[inner_start..inner_end])
                    {
                        collect_cli_spans(
                            &entry[inner_start..inner_end],
                            inner_start,
                            depth + 1,
                            spans,
                        );
                    }
                    q = after;
                }
                b'`' => {
                    let inner_start = q + 1;
                    let mut r = inner_start;
                    while r < end && slice[r] != b'`' {
                        if slice[r] == b'\\' && r + 1 < end {
                            r += 2;
                        } else {
                            r += 1;
                        }
                    }
                    if r > inner_start && entry_may_have_cli_secret(&entry[inner_start..r]) {
                        collect_double_quoted_cli_spans(entry, inner_start, r, depth + 1, spans);
                    }
                    q = if r < end { r + 1 } else { end };
                }
                _ => q += 1,
            }
        } else {
            match slice[q] {
                b'\\' => q += usize::from(q + 1 < end) + 1,
                b'$' if slice.get(q + 1) == Some(&b'\'') => {
                    q = scan_ansi_single_after(slice, q + 2);
                }
                b'\'' => {
                    q = scan_single_after(slice, q + 1);
                }
                b'$' if slice.get(q + 1) == Some(&b'"') => {
                    in_double = true;
                    q += 2;
                }
                b'"' => {
                    in_double = true;
                    q += 1;
                }
                b'$' if slice.get(q + 1) == Some(&b'(') => {
                    let inner_start = q + 2;
                    let (after, closed) = scan_balanced(slice, inner_start, NestFrame::Paren);
                    let inner_end = if closed { after - 1 } else { after };
                    if inner_end > inner_start
                        && entry_may_have_cli_secret(&entry[inner_start..inner_end])
                    {
                        collect_cli_spans(
                            &entry[inner_start..inner_end],
                            inner_start,
                            depth + 1,
                            spans,
                        );
                    }
                    q = after;
                }
                b'`' => {
                    let inner_start = q + 1;
                    let mut r = inner_start;
                    while r < end && slice[r] != b'`' {
                        if slice[r] == b'\\' && r + 1 < end {
                            r += 2;
                        } else {
                            r += 1;
                        }
                    }
                    if r > inner_start && entry_may_have_cli_secret(&entry[inner_start..r]) {
                        collect_cli_spans(&entry[inner_start..r], inner_start, depth + 1, spans);
                    }
                    q = if r < end { r + 1 } else { end };
                }
                _ => q += 1,
            }
        }
    }
}

// Unescapes `\"`, `\\`, `\$`, `` \` `` inside a double-quoted `ssh`/`sh -c` or `` "`...`" ``
// slice using compact escape-position tracking (O(escapes) memory, NOT 16x input size)
fn collect_double_quoted_cli_spans(
    entry: &[u8],
    us: usize,
    ue: usize,
    depth: u8,
    spans: &mut Vec<(usize, usize)>,
) {
    let raw = &entry[us..ue];
    let mut unescaped = Vec::with_capacity(raw.len());
    // Indices in `unescaped` that came from a 2-byte escape sequence (removes 1 byte)
    let mut escapes: Vec<usize> = Vec::new();
    let mut k = 0;
    while k < raw.len() {
        if raw[k] == b'\\' && k + 1 < raw.len() && matches!(raw[k + 1], b'"' | b'\\' | b'$' | b'`')
        {
            escapes.push(unescaped.len());
            unescaped.push(raw[k + 1]);
            k += 2;
        } else {
            unescaped.push(raw[k]);
            k += 1;
        }
    }
    let mut inner_spans = Vec::new();
    collect_cli_spans(&unescaped, 0, depth, &mut inner_spans);
    for (is, ie) in inner_spans {
        if is < ie && ie <= unescaped.len() {
            let orig_start = us + is + escapes.partition_point(|&pos| pos < is);
            let orig_end = us + ie + escapes.partition_point(|&pos| pos < ie);
            spans.push((orig_start, orig_end));
        }
    }
}

// Unescapes `'\''` splices inside a single-quoted `ssh`/`sh -c` command (e.g.
// `ssh prod 'pulumi config set --secret k '\''two words'\'''`), mapping spans back in O(log E)
fn collect_single_spliced_cli_spans(
    entry: &[u8],
    us: usize,
    ue: usize,
    depth: u8,
    spans: &mut Vec<(usize, usize)>,
) {
    let raw = &entry[us..ue];
    let mut unescaped = Vec::with_capacity(raw.len());
    // Indices in `unescaped` where `'\''` collapsed 4 bytes into 1 byte (removes 3 bytes)
    let mut splices: Vec<usize> = Vec::new();
    let mut k = 0;
    while k < raw.len() {
        if raw[k..].starts_with(b"'\\''") {
            splices.push(unescaped.len());
            unescaped.push(b'\'');
            k += 4;
        } else {
            unescaped.push(raw[k]);
            k += 1;
        }
    }
    let mut inner_spans = Vec::new();
    collect_cli_spans(&unescaped, 0, depth, &mut inner_spans);
    for (is, ie) in inner_spans {
        if is < ie && ie <= unescaped.len() {
            let orig_start = us + is + 3 * splices.partition_point(|&pos| pos < is);
            let orig_end = us + ie + 3 * splices.partition_point(|&pos| pos < ie);
            spans.push((orig_start, orig_end));
        }
    }
}

fn basename(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(slash) => &path[slash + 1..],
        None => path,
    }
}

// Returns the number of words consumed from `rest` so `collect_command_spans` advances in O(N)
fn collect_pulumi_spans(
    entry: &[u8],
    rest: &[(usize, usize)],
    here_string: Option<(usize, usize)>,
    prev: Option<&ParsedCmd>,
    spans: &mut Vec<(usize, usize)>,
) -> usize {
    let mut k = 0;
    let mut has_secret = false;
    let mut sub1: Option<&[u8]> = None;
    let mut sub2: Option<&[u8]> = None;
    while k < rest.len() && sub2.is_none() {
        let raw = &entry[rest[k].0..rest[k].1];
        let (us, ue, _, _) = unwrap_quotes_span(entry, rest[k].0, rest[k].1);
        let w = &entry[us..ue];
        if is_cmd_boundary_word(raw, w) {
            return k;
        }
        if w == b"--" {
            break;
        }
        if w == b"--secret" || w == b"--secret=true" {
            has_secret = true;
            k += 1;
            continue;
        }
        if PULUMI_VALUE_FLAGS.contains(&w) {
            k = (k + 2).min(rest.len());
            continue;
        }
        if w.starts_with(b"-") {
            k += 1;
            continue;
        }
        if sub1.is_none() {
            sub1 = Some(w);
        } else {
            sub2 = Some(w);
        }
        k += 1;
    }
    if sub1 != Some(b"config") {
        return k;
    }
    match sub2 {
        Some(b"set") => {
            let mut after_dash = false;
            let mut positionals: Vec<(usize, usize)> = Vec::new();
            while k < rest.len() {
                let raw = &entry[rest[k].0..rest[k].1];
                let (us, ue, _, _) = unwrap_quotes_span(entry, rest[k].0, rest[k].1);
                let w = &entry[us..ue];
                if raw == b"\\;" || raw == b"\\&&" {
                    break;
                }
                if positionals.len() >= 2 && is_cmd_boundary_word(raw, w) {
                    break;
                }
                if !after_dash {
                    if w == b"--" {
                        after_dash = true;
                        k += 1;
                        continue;
                    }
                    if w == b"--secret" || w == b"--secret=true" {
                        has_secret = true;
                        k += 1;
                        continue;
                    }
                    if w == b"--secret=false" {
                        k += 1;
                        continue;
                    }
                    if PULUMI_VALUE_FLAGS.contains(&w) {
                        k = (k + 2).min(rest.len());
                        continue;
                    }
                    if w.starts_with(b"-") {
                        k += 1;
                        continue;
                    }
                }
                positionals.push(rest[k]);
                k += 1;
            }
            if has_secret {
                if positionals.len() >= 2 {
                    let (vs, ve, quoted, single_quoted) =
                        unwrap_quotes_span(entry, positionals[1].0, positionals[1].1);
                    if is_pulumi_secret(entry, vs, ve, quoted, single_quoted) {
                        spans.push((vs, ve));
                    }
                } else if positionals.len() == 1 {
                    if let Some((hs, he)) = here_string {
                        let (vs, ve, quoted, single_quoted) = unwrap_quotes_span(entry, hs, he);
                        if is_pulumi_secret(entry, vs, ve, quoted, single_quoted) {
                            spans.push((vs, ve));
                        }
                    } else if let Some(prev_cmd) = prev {
                        collect_piped_secret_spans(entry, &prev_cmd.words, spans);
                    }
                }
            }
            k
        }
        Some(b"set-all") => {
            while k < rest.len() {
                let raw = &entry[rest[k].0..rest[k].1];
                let (us, ue, outer_q, outer_sq) = unwrap_quotes_span(entry, rest[k].0, rest[k].1);
                let w = &entry[us..ue];
                if is_cmd_boundary_word(raw, w) {
                    break;
                }
                if w == b"--" {
                    k += 1;
                    break;
                }
                if w == b"--secret" {
                    if k + 1 < rest.len() {
                        let (ks, ke) = rest[k + 1];
                        if let Some((vs, ve, quoted, single_quoted)) =
                            secret_kv_value_span(entry, ks, ke)
                            && is_pulumi_secret(entry, vs, ve, quoted, single_quoted)
                        {
                            spans.push((vs, ve));
                        }
                        k += 2;
                        continue;
                    }
                } else if w.starts_with(b"--secret=") {
                    let ks = us + b"--secret=".len();
                    let ke = ue;
                    let outer_double = outer_q && !outer_sq;
                    if let Some((vs, ve, inner_q, inner_sq)) = secret_kv_value_span(entry, ks, ke)
                        && is_pulumi_secret(
                            entry,
                            vs,
                            ve,
                            outer_q || inner_q,
                            outer_sq || (inner_sq && !outer_double),
                        )
                    {
                        spans.push((vs, ve));
                    }
                } else if PULUMI_VALUE_FLAGS.contains(&w) {
                    k = (k + 2).min(rest.len());
                    continue;
                }
                k += 1;
            }
            k
        }
        _ => k,
    }
}

// Extracts secret arguments from `echo`, zsh `print`, or `printf` piped into `pulumi config set
// --secret <key>`, redacting each literal argument individually
fn collect_piped_secret_spans(
    entry: &[u8],
    words: &[(usize, usize)],
    spans: &mut Vec<(usize, usize)>,
) {
    let Some(&first) = words.first() else {
        return;
    };
    let (fs, fe, _, _) = unwrap_quotes_span(entry, first.0, first.1);
    let prog = basename(&entry[fs..fe]);
    if prog == b"echo" || prog == b"print" {
        let mut idx = 1;
        while idx < words.len() {
            let w = &entry[words[idx].0..words[idx].1];
            if w == b"--" || w == b"-" {
                idx += 1;
                break;
            }
            let is_flag = if prog == b"echo" {
                w.len() >= 2
                    && w[0] == b'-'
                    && w[1..].iter().all(|b| matches!(*b, b'n' | b'e' | b'E'))
            } else {
                w.len() >= 2
                    && w[0] == b'-'
                    && w[1..]
                        .iter()
                        .all(|b| matches!(*b, b'r' | b'n' | b'l' | b'N' | b'P' | b's'))
            };
            if is_flag {
                idx += 1;
            } else {
                break;
            }
        }
        for &(s, e) in &words[idx..] {
            let (vs, ve, quoted, single_quoted) = unwrap_quotes_span(entry, s, e);
            if is_pulumi_secret(entry, vs, ve, quoted, single_quoted) {
                spans.push((vs, ve));
            }
        }
        return;
    }
    if prog == b"printf" {
        let rest = &words[1..];
        if rest.first().is_some_and(|&(s, e)| &entry[s..e] == b"-v") {
            return;
        }
        let mut idx = 0;
        if rest.first().is_some_and(|&(s, e)| &entry[s..e] == b"--") {
            idx = 1;
        }
        let args = &rest[idx..];
        if args.len() == 1 {
            let (vs, ve, quoted, single_quoted) = unwrap_quotes_span(entry, args[0].0, args[0].1);
            if is_pulumi_secret(entry, vs, ve, quoted, single_quoted) {
                spans.push((vs, ve));
            }
        } else if args.len() >= 2 {
            for &(s, e) in &args[1..] {
                let (vs, ve, quoted, single_quoted) = unwrap_quotes_span(entry, s, e);
                if is_pulumi_secret(entry, vs, ve, quoted, single_quoted) {
                    spans.push((vs, ve));
                }
            }
        }
    }
}

// Redacts `aws secretsmanager ... --secret-string` / `--secret-binary`, `aws ssm put-parameter
// --type SecureString --value`, and `aws configure set <secret_key> <val>`. Returns the number of
// words consumed from `rest` so `collect_command_spans` runs in O(N).
fn collect_aws_spans(
    entry: &[u8],
    rest: &[(usize, usize)],
    spans: &mut Vec<(usize, usize)>,
) -> usize {
    let mut k = 0;
    let mut after_dash = false;
    let mut positionals: Vec<(usize, usize)> = Vec::new();
    let mut is_configure_set_secret = false;
    let mut is_secure_string = false;
    let mut ssm_values: Vec<(usize, usize, bool, bool)> = Vec::new();

    const AWS_VALUE_FLAGS: &[&[u8]] = &[
        b"--profile",
        b"--region",
        b"--output",
        b"--query",
        b"--endpoint-url",
        b"--color",
        b"--ca-bundle",
        b"--cli-connect-timeout",
        b"--cli-read-timeout",
        b"--name",
        b"--secret-id",
        b"--description",
        b"--kms-key-id",
        b"--client-request-token",
    ];

    while k < rest.len() {
        let (s, e) = rest[k];
        let raw = &entry[s..e];
        let (us, ue, outer_q, outer_sq) = unwrap_quotes_span(entry, s, e);
        let outer_double = outer_q && !outer_sq;
        let w = &entry[us..ue];
        let is_configure_set_val = positionals.len() == 3 && is_configure_set_secret;
        if raw == b"\\;" || raw == b"\\&&" {
            break;
        }
        if !is_configure_set_val && is_cmd_boundary_word(raw, w) {
            break;
        }
        if !after_dash {
            if w == b"--" {
                if positionals.is_empty() {
                    // Wrapper delimiter like `aws-vault exec aws -- <cmd>`, not an `aws` subcommand
                    return k + 1;
                }
                after_dash = true;
                k += 1;
                continue;
            }
            if w == b"--secret-string" || w == b"--secret-binary" {
                if k + 1 < rest.len() {
                    let (vs, ve, quoted, single_quoted) =
                        unwrap_quotes_span(entry, rest[k + 1].0, rest[k + 1].1);
                    if is_aws_cli_secret(entry, vs, ve, quoted, single_quoted) {
                        spans.push((vs, ve));
                    }
                    k += 2;
                    continue;
                }
            } else if let Some(prefix_len) = if w.starts_with(b"--secret-string=") {
                Some(b"--secret-string=".len())
            } else if w.starts_with(b"--secret-binary=") {
                Some(b"--secret-binary=".len())
            } else {
                None
            } {
                let (vs, ve, inner_q, inner_sq) = unwrap_quotes_span(entry, us + prefix_len, ue);
                let sq = outer_sq || (inner_sq && !outer_double);
                if is_aws_cli_secret(entry, vs, ve, outer_q || inner_q, sq) {
                    spans.push((vs, ve));
                }
                k += 1;
                continue;
            } else if w == b"--type" && k + 1 < rest.len() {
                let (ts, te, _, _) = unwrap_quotes_span(entry, rest[k + 1].0, rest[k + 1].1);
                if &entry[ts..te] == b"SecureString" {
                    is_secure_string = true;
                }
                k += 2;
                continue;
            } else if w.starts_with(b"--type=") {
                let (ts, te, _, _) = unwrap_quotes_span(entry, us + b"--type=".len(), ue);
                if &entry[ts..te] == b"SecureString" {
                    is_secure_string = true;
                }
                k += 1;
                continue;
            } else if w == b"--value" && k + 1 < rest.len() {
                ssm_values.push((rest[k + 1].0, rest[k + 1].1, false, false));
                k += 2;
                continue;
            } else if w.starts_with(b"--value=") {
                ssm_values.push((us + b"--value=".len(), ue, outer_q, outer_sq));
                k += 1;
                continue;
            } else if AWS_VALUE_FLAGS.contains(&w) {
                k = (k + 2).min(rest.len());
                continue;
            } else if w.starts_with(b"-") && !is_configure_set_val {
                k += 1;
                continue;
            }
        }
        positionals.push((s, e));
        if positionals.len() == 3 {
            is_configure_set_secret = is_configure_set_secret_positionals(entry, &positionals);
        }
        k += 1;
    }

    if positionals.len() >= 2
        && unwrapped_word(entry, positionals[0]) == b"ssm"
        && unwrapped_word(entry, positionals[1]) == b"put-parameter"
        && is_secure_string
    {
        for (ws, we, outer_q, outer_sq) in ssm_values {
            let (vs, ve, inner_q, inner_sq) = unwrap_quotes_span(entry, ws, we);
            let outer_double = outer_q && !outer_sq;
            let sq = outer_sq || (inner_sq && !outer_double);
            if is_aws_cli_secret(entry, vs, ve, outer_q || inner_q, sq) {
                spans.push((vs, ve));
            }
        }
    }

    if positionals.len() >= 4 && is_configure_set_secret {
        let (vs, ve, quoted, single_quoted) =
            unwrap_quotes_span(entry, positionals[3].0, positionals[3].1);
        if is_aws_cli_secret(entry, vs, ve, quoted, single_quoted) {
            spans.push((vs, ve));
        }
    }

    k
}

fn unwrapped_word(entry: &[u8], (s, e): (usize, usize)) -> &[u8] {
    let (us, ue, _, _) = unwrap_quotes_span(entry, s, e);
    &entry[us..ue]
}

fn is_configure_set_secret_positionals(entry: &[u8], positionals: &[(usize, usize)]) -> bool {
    if positionals.len() < 3
        || unwrapped_word(entry, positionals[0]) != b"configure"
        || unwrapped_word(entry, positionals[1]) != b"set"
    {
        return false;
    }
    let key_name = unwrapped_word(entry, positionals[2]);
    let last_segment = match key_name.iter().rposition(|&b| b == b'.') {
        Some(dot) => &key_name[dot + 1..],
        None => key_name,
    };
    last_segment.eq_ignore_ascii_case(b"aws_secret_access_key")
        || last_segment.eq_ignore_ascii_case(b"aws_session_token")
        || last_segment.eq_ignore_ascii_case(b"aws_security_token")
}

// Inspects the first non-empty segment of a potentially concatenated shell word (such as
// `"$A"-"$B"` or `"file://$HOME"/secret.json`), returning `(slice, single_quoted)`
fn first_concat_segment_info(entry: &[u8], start: usize, end: usize) -> Option<(&[u8], bool)> {
    let slice = &entry[..end];
    let mut p = start;
    while p < end {
        if slice[p..].starts_with(b"$'") {
            let after = scan_ansi_single_after(slice, p + 2);
            let close = if after <= end && after > p + 2 && slice[after - 1] == b'\'' {
                after - 1
            } else {
                end
            };
            if close > p + 2 {
                return Some((&slice[p + 2..close], true));
            }
            p = after;
        } else if slice[p..].starts_with(b"$\"") {
            let (close, closed) = scan_double_quote_end(slice, p + 2);
            if close > p + 2 {
                return Some((&slice[p + 2..close], false));
            }
            p = if closed { close + 1 } else { end };
        } else if slice[p] == b'\'' {
            let after = scan_single_after(slice, p + 1);
            let close = if after <= end && after > p + 1 && slice[after - 1] == b'\'' {
                after - 1
            } else {
                end
            };
            if close > p + 1 {
                return Some((&slice[p + 1..close], true));
            }
            p = after;
        } else if slice[p] == b'"' {
            let (close, closed) = scan_double_quote_end(slice, p + 1);
            if close > p + 1 {
                return Some((&slice[p + 1..close], false));
            }
            p = if closed { close + 1 } else { end };
        } else {
            return Some((&slice[p..end], false));
        }
    }
    None
}

fn is_aws_cli_secret(
    entry: &[u8],
    vs: usize,
    ve: usize,
    quoted: bool,
    single_quoted: bool,
) -> bool {
    let val = &entry[vs..ve];
    if val.is_empty() || val == MARK {
        return false;
    }
    let (check, sq) = if quoted {
        (val, single_quoted)
    } else {
        match first_concat_segment_info(entry, vs, ve) {
            Some(pair) => pair,
            None => return false,
        }
    };
    !check.starts_with(b"file://")
        && !check.starts_with(b"fileb://")
        && (sq || !matches!(check[0], b'$' | b'`'))
}

// Strips one matching pair of outer `'...'`, `"..."`, `$'...'` or `$"..."` quotes ONLY when the
// opening quote at `start` stays open all the way to `end - 1`
fn unwrap_quotes_span(entry: &[u8], start: usize, end: usize) -> (usize, usize, bool, bool) {
    let len = end.saturating_sub(start);
    if len >= 3 && entry[start] == b'$' {
        if entry[start + 1] == b'\'' && entry[end - 1] == b'\'' {
            let mut q = start + 2;
            while q < end {
                if entry[q] == b'\\' && q + 1 < end {
                    q += 2;
                } else if entry[q] == b'\'' {
                    return if q == end - 1 {
                        (start + 2, end - 1, true, true)
                    } else {
                        (start, end, false, false)
                    };
                } else {
                    q += 1;
                }
            }
        }
        if entry[start + 1] == b'"' && entry[end - 1] == b'"' {
            let (close, closed) = scan_double_quote_end(&entry[..end], start + 2);
            if closed && close == end - 1 {
                return (start + 2, end - 1, true, false);
            }
        }
    }
    if len >= 2 {
        if entry[start] == b'\'' && entry[end - 1] == b'\'' {
            if entry[start + 1..end - 1].iter().all(|&b| b != b'\'') {
                return (start + 1, end - 1, true, true);
            }
            return (start, end, false, false);
        }
        if entry[start] == b'"' && entry[end - 1] == b'"' {
            let (close, closed) = scan_double_quote_end(&entry[..end], start + 1);
            if closed && close == end - 1 {
                return (start + 1, end - 1, true, false);
            }
        }
    }
    (start, end, false, false)
}

// Value span after the first `=` of a `key=value` argument to `pulumi config set-all --secret`
fn secret_kv_value_span(
    entry: &[u8],
    start: usize,
    end: usize,
) -> Option<(usize, usize, bool, bool)> {
    let (is, ie, outer_q, outer_sq) = unwrap_quotes_span(entry, start, end);
    let eq = entry[is..ie].iter().position(|&b| b == b'=')?;
    let raw_start = is + eq + 1;
    let (vs, ve, inner_q, inner_sq) = unwrap_quotes_span(entry, raw_start, ie);
    let outer_double = outer_q && !outer_sq;
    Some((
        vs,
        ve,
        outer_q || inner_q,
        outer_sq || (inner_sq && !outer_double),
    ))
}

// A `pulumi config set --secret` value that counts as a secret: skips empty, already redacted,
// unquoted raw newlines (not `\\\n` continuations), and (outside single quotes) shell expansions
// (including concatenated `"$A"-"$B"`)
fn is_pulumi_secret(entry: &[u8], vs: usize, ve: usize, quoted: bool, single_quoted: bool) -> bool {
    let val = &entry[vs..ve];
    if val.is_empty() || val == MARK {
        return false;
    }
    if !quoted {
        for (idx, &b) in val.iter().enumerate() {
            if b == b'\n' {
                let is_cont = idx > 0
                    && (val[idx - 1] == b'\\'
                        || (idx > 1 && val[idx - 1] == b'\r' && val[idx - 2] == b'\\'));
                if !is_cont {
                    return false;
                }
            }
        }
    }
    let (check, sq) = if quoted {
        (val, single_quoted)
    } else {
        match first_concat_segment_info(entry, vs, ve) {
            Some(pair) => pair,
            None => return false,
        }
    };
    sq || !matches!(check[0], b'$' | b'`')
}

// ----- Planning -----

// Scans the home folder's (plus $ZDOTDIR's and $HISTFILE's) shell history files without modifying
// them
pub(crate) fn plan(home: Option<&Path>) -> HistoryPlan {
    #[allow(
        unsafe_code,
        reason = "geteuid is a POSIX syscall taking no pointers and returning the effective UID"
    )]
    unsafe extern "C" {
        safe fn geteuid() -> u32;
    }
    let zdotdir = std::env::var_os("ZDOTDIR");
    let histfile = std::env::var_os("HISTFILE");
    plan_at(home, zdotdir.as_deref(), histfile.as_deref(), geteuid())
}

// Normalizes a user-supplied absolute path by stripping trailing slashes while rejecting `.` and
// `..` components (so `lstat` never follows a trailing `/` or `/.` on a symlink)
fn clean_abs_path(raw: &Path) -> Option<PathBuf> {
    if !raw.is_absolute() {
        return None;
    }
    let mut clean = PathBuf::new();
    for part in raw.components() {
        match part {
            Component::ParentDir | Component::CurDir => return None,
            _ => clean.push(part.as_os_str()),
        }
    }
    Some(clean)
}

// On macOS, rewrites the standard top-level OS symlink prefixes (`/tmp`, `/var`, `/etc`) to
// `/private/...` so `symlink_metadata` checks on parents like `/tmp/.hist` stay consistent
#[cfg(target_os = "macos")]
fn resolve_macos_root_prefix(path: PathBuf) -> PathBuf {
    for (alias, real) in [
        ("/tmp", "/private/tmp"),
        ("/var", "/private/var"),
        ("/etc", "/private/etc"),
    ] {
        if let Ok(rest) = path.strip_prefix(alias) {
            return Path::new(real).join(rest);
        }
    }
    path
}

#[cfg(not(target_os = "macos"))]
fn resolve_macos_root_prefix(path: PathBuf) -> PathBuf {
    path
}

// Verifies every strict ancestor of a path outside `home` is a real directory
fn real_ancestors_outside_home(path: &Path) -> bool {
    let root = Path::new("/");
    path.ancestors()
        .skip(1)
        .take_while(|dir| *dir != root)
        .all(|dir| fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()))
}

fn plan_at(
    home: Option<&Path>,
    zdotdir: Option<&OsStr>,
    histfile: Option<&OsStr>,
    euid: u32,
) -> HistoryPlan {
    let Some(home) = home else {
        return HistoryPlan::default();
    };
    let mut warnings = 0;
    let home_meta = match fs::metadata(home) {
        Ok(meta) => meta,
        Err(e) => {
            crate::warn(
                &mut warnings,
                &format!("cannot read {}: {e}", home.display()),
            );
            return HistoryPlan {
                home: Some(home.to_path_buf()),
                files: Vec::new(),
                warnings,
            };
        }
    };
    let home_id = crate::file_id(&home_meta);
    let home_dev = home_meta.dev();

    let mut files = Vec::new();
    let mut seen = HashSet::new();

    scan_root(
        home,
        home,
        home_id,
        true,
        home,
        home_dev,
        &[(".zsh_history", true), (".bash_history", false)],
        &[(".zsh_sessions", true), (".bash_sessions", false)],
        euid,
        &mut seen,
        &mut files,
        &mut warnings,
    );

    if let Some(zdot) = zdotdir.filter(|z| !z.is_empty()) {
        let raw = Path::new(zdot);
        let Some(zpath) = clean_abs_path(raw) else {
            crate::warn(
                &mut warnings,
                &format!(
                    "shell history in ZDOTDIR left alone: ZDOTDIR is not a clean absolute path: {}",
                    raw.display()
                ),
            );
            return finish_with_histfile(
                home, home_id, histfile, euid, &mut seen, &mut files, warnings,
            );
        };
        let under_home = zpath.starts_with(home);
        let zpath = if under_home {
            zpath
        } else {
            resolve_macos_root_prefix(zpath)
        };
        let parents_ok = if under_home {
            zpath == home || crate::real_parents(&zpath, home)
        } else {
            real_ancestors_outside_home(&zpath)
        };
        if !parents_ok {
            crate::warn(
                &mut warnings,
                &format!(
                    "left alone: ZDOTDIR {} has a symbolic link above it",
                    crate::tilde(&zpath, home)
                ),
            );
        } else {
            match fs::symlink_metadata(&zpath) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        crate::warn(
                            &mut warnings,
                            &format!(
                                "left alone: ZDOTDIR {} is a symbolic link",
                                crate::tilde(&zpath, home)
                            ),
                        );
                    } else if !meta.is_dir() {
                        crate::warn(
                            &mut warnings,
                            &format!(
                                "left alone: ZDOTDIR {} is not a folder",
                                crate::tilde(&zpath, home)
                            ),
                        );
                    } else {
                        let zid = crate::file_id(&meta);
                        if zid != home_id {
                            let (root_dir, root_id) = if under_home {
                                (home, home_id)
                            } else {
                                (zpath.as_path(), zid)
                            };
                            scan_root(
                                &zpath,
                                root_dir,
                                root_id,
                                under_home,
                                home,
                                meta.dev(),
                                &[(".zsh_history", true)],
                                &[(".zsh_sessions", true)],
                                euid,
                                &mut seen,
                                &mut files,
                                &mut warnings,
                            );
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    crate::warn(
                        &mut warnings,
                        &format!("cannot read ZDOTDIR {}: {e}", zpath.display()),
                    );
                }
            }
        }
    }

    finish_with_histfile(
        home, home_id, histfile, euid, &mut seen, &mut files, warnings,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_with_histfile(
    home: &Path,
    home_id: (u64, u64),
    histfile: Option<&OsStr>,
    euid: u32,
    seen: &mut HashSet<(u64, u64)>,
    files: &mut Vec<HistoryFile>,
    mut warnings: u32,
) -> HistoryPlan {
    if let Some(hf) = histfile.filter(|h| !h.is_empty()) {
        let raw = Path::new(hf);
        match clean_abs_path(raw) {
            None => {
                crate::warn(
                    &mut warnings,
                    &format!(
                        "HISTFILE left alone: not a clean absolute path: {}",
                        raw.display()
                    ),
                );
            }
            Some(hpath) => {
                let under_home = hpath.starts_with(home);
                let hpath = if under_home {
                    hpath
                } else {
                    resolve_macos_root_prefix(hpath)
                };
                let parents_ok = if under_home {
                    hpath != home && crate::real_parents(&hpath, home)
                } else {
                    real_ancestors_outside_home(&hpath)
                };
                if !parents_ok {
                    crate::warn(
                        &mut warnings,
                        &format!(
                            "left alone: HISTFILE {} has a symbolic link above it",
                            crate::tilde(&hpath, home)
                        ),
                    );
                } else if let Some(parent) = hpath.parent() {
                    match fs::symlink_metadata(parent) {
                        Ok(pmeta) if pmeta.is_dir() => {
                            let (root_dir, root_id) = if under_home {
                                (home.to_path_buf(), home_id)
                            } else {
                                (parent.to_path_buf(), crate::file_id(&pmeta))
                            };
                            let use_zsh_lock =
                                !hpath.file_name().is_some_and(|n| n == ".bash_history");
                            inspect_file(
                                hpath,
                                &root_dir,
                                root_id,
                                under_home,
                                use_zsh_lock,
                                None,
                                home,
                                pmeta.dev(),
                                euid,
                                seen,
                                files,
                                &mut warnings,
                            );
                        }
                        Ok(pmeta) if pmeta.file_type().is_symlink() => {
                            crate::warn(
                                &mut warnings,
                                &format!(
                                    "left alone: HISTFILE {} is inside a symbolic link",
                                    crate::tilde(&hpath, home)
                                ),
                            );
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::NotFound => {}
                        Err(e) => {
                            crate::warn(
                                &mut warnings,
                                &format!("cannot read HISTFILE {}: {e}", hpath.display()),
                            );
                        }
                    }
                }
            }
        }
    }

    HistoryPlan {
        home: Some(home.to_path_buf()),
        files: std::mem::take(files),
        warnings,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_root(
    scan_dir: &Path,
    guard_root: &Path,
    guard_root_id: (u64, u64),
    under_home: bool,
    home: &Path,
    expected_dev: u64,
    top_files: &[(&str, bool)],
    session_dirs: &[(&str, bool)],
    euid: u32,
    seen: &mut HashSet<(u64, u64)>,
    files: &mut Vec<HistoryFile>,
    warnings: &mut u32,
) {
    for &(name, use_zsh_lock) in top_files {
        inspect_file(
            scan_dir.join(name),
            guard_root,
            guard_root_id,
            under_home,
            use_zsh_lock,
            None,
            home,
            expected_dev,
            euid,
            seen,
            files,
            warnings,
        );
    }
    for &(dir_name, use_zsh_lock) in session_dirs {
        let dir = scan_dir.join(dir_name);
        let meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                crate::warn(
                    warnings,
                    &format!("cannot read {}: {e}", crate::tilde(&dir, home)),
                );
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            crate::warn(
                warnings,
                &format!(
                    "left alone: {} is a symbolic link",
                    crate::tilde(&dir, home)
                ),
            );
            continue;
        }
        if !meta.is_dir() {
            crate::warn(
                warnings,
                &format!("left alone: {} is not a folder", crate::tilde(&dir, home)),
            );
            continue;
        }
        if meta.dev() != expected_dev {
            crate::warn(
                warnings,
                &format!(
                    "left alone: {} is on another volume",
                    crate::tilde(&dir, home)
                ),
            );
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                crate::warn(
                    warnings,
                    &format!("cannot read {}: {e}", crate::tilde(&dir, home)),
                );
                continue;
            }
        };
        let mut paths = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => {
                    let name = entry.file_name();
                    let bytes = name.as_bytes();
                    if !bytes.starts_with(b".")
                        && (bytes.ends_with(b".history") || bytes.ends_with(b".historynew"))
                    {
                        paths.push(entry.path());
                    }
                }
                Err(e) => {
                    crate::warn(
                        warnings,
                        &format!("cannot read {}: {e}", crate::tilde(&dir, home)),
                    );
                }
            }
        }
        paths.sort();
        for path in paths {
            inspect_file(
                path,
                guard_root,
                guard_root_id,
                under_home,
                use_zsh_lock,
                Some(dir.clone()),
                home,
                expected_dev,
                euid,
                seen,
                files,
                warnings,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_file(
    path: PathBuf,
    root: &Path,
    root_id: (u64, u64),
    under_home: bool,
    use_zsh_lock: bool,
    group: Option<PathBuf>,
    home: &Path,
    expected_dev: u64,
    euid: u32,
    seen: &mut HashSet<(u64, u64)>,
    files: &mut Vec<HistoryFile>,
    warnings: &mut u32,
) {
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => {
            crate::warn(
                warnings,
                &format!("cannot read {}: {e}", crate::tilde(&path, home)),
            );
            return;
        }
    };
    let shown = crate::tilde(&path, home);
    if meta.file_type().is_symlink() {
        crate::warn(warnings, &format!("left alone: {shown} is a symbolic link"));
        return;
    }
    if !meta.is_file() {
        crate::warn(
            warnings,
            &format!("left alone: {shown} is not a regular file"),
        );
        return;
    }
    if meta.dev() != expected_dev {
        crate::warn(
            warnings,
            &format!("left alone: {shown} is on another volume"),
        );
        return;
    }
    if euid == 0 && meta.uid() != 0 {
        crate::warn(
            warnings,
            &format!("left alone: {shown} belongs to another user; run mclean without sudo"),
        );
        return;
    }
    if meta.len() > MAX_BYTES {
        crate::warn(
            warnings,
            &format!(
                "left alone: {shown} is larger than {}",
                crate::format_size(MAX_BYTES)
            ),
        );
        return;
    }
    let id = crate::file_id(&meta);
    // Mark inode seen before reading so clean files pointed to by both HOME and $HISTFILE are
    // never read and scanned twice
    if !seen.insert(id) {
        return;
    }
    let bytes = match read_bounded(&path, id) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            crate::warn(
                warnings,
                &format!(
                    "left alone: {shown} is larger than {}",
                    crate::format_size(MAX_BYTES)
                ),
            );
            return;
        }
        Err(e) => {
            crate::warn(warnings, &format!("cannot read {shown}: {e}"));
            return;
        }
    };
    let (_, secrets) = redact(&bytes);
    if secrets > 0 {
        files.push(HistoryFile {
            path,
            id,
            root: root.to_path_buf(),
            root_id,
            under_home,
            use_zsh_lock,
            secrets,
            group,
        });
    }
}

// Opens path with O_NOFOLLOW, verifies the open FD's inode matches expected_id, and reads at most
// MAX_BYTES (returning Ok(None) if the file exceeds MAX_BYTES)
fn read_bounded(path: &Path, expected_id: (u64, u64)) -> std::io::Result<Option<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || crate::file_id(&meta) != expected_id {
        return Err(std::io::Error::new(
            ErrorKind::NotFound,
            "file changed while opening",
        ));
    }
    if meta.len() > MAX_BYTES {
        return Ok(None);
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Ok(None);
    }
    Ok(Some(bytes))
}

// ----- Preview -----

fn count_words(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

// Prints the shell history preview. Secret values are never printed.
pub(crate) fn print_plan(plan: &HistoryPlan) {
    let Some(home) = &plan.home else {
        return;
    };
    if plan.files.is_empty() {
        if plan.warnings > 0 {
            out!("Shell history: no AWS or Pulumi secrets found in what could be read");
        } else {
            out!("Shell history: no AWS or Pulumi secrets found");
        }
        return;
    }
    out!("Shell history (AWS and Pulumi secrets are replaced with REDACTED; the commands stay):");
    let mut i = 0;
    while i < plan.files.len() {
        match &plan.files[i].group {
            None => {
                let file = &plan.files[i];
                out!(
                    "Redact {} in {}",
                    count_words(file.secrets, "secret", "secrets"),
                    crate::tilde(&file.path, home)
                );
                i += 1;
            }
            Some(folder) => {
                let mut secrets = 0;
                let mut count = 0;
                while i < plan.files.len() && plan.files[i].group.as_ref() == Some(folder) {
                    secrets += plan.files[i].secrets;
                    count += 1;
                    i += 1;
                }
                out!(
                    "Redact {} in {} in {}",
                    count_words(secrets, "secret", "secrets"),
                    count_words(count, "file", "files"),
                    crate::tilde(folder, home)
                );
            }
        }
    }
}

// ----- Execution -----

struct LockGuard(Option<PathBuf>);

impl LockGuard {
    // Disarms Drop when a parent directory was swapped to a symlink so we never unlink through it
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".LOCK");
    PathBuf::from(os)
}

fn lock_clean_path(lock: &Path) -> PathBuf {
    let mut os = lock.as_os_str().to_os_string();
    os.push(".mclean-clean");
    PathBuf::from(os)
}

fn temp_path(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut name = std::ffi::OsString::from(".");
    if let Some(base) = path.file_name() {
        name.push(base);
    }
    name.push(format!(".mclean-{}", std::process::id()));
    parent.join(name)
}

// Verifies the verified root directory and every parent up to path are still real directories
// (not replaced by symlinks since planning)
fn parents_still_real(file: &HistoryFile) -> bool {
    let root_ok = fs::symlink_metadata(&file.root)
        .is_ok_and(|meta| meta.is_dir() && crate::file_id(&meta) == file.root_id);
    if !root_ok {
        return false;
    }
    if file.under_home {
        crate::real_parents(&file.path, &file.root)
    } else {
        real_ancestors_outside_home(&file.path) && crate::real_parents(&file.path, &file.root)
    }
}

fn skipped_open_error(e: &std::io::Error) -> bool {
    crate::gone(e) || (ELOOP >= 0 && e.raw_os_error() == Some(ELOOP))
}

// Whether a process with pid is dead (kill(pid, 0) returned ESRCH)
#[allow(
    unsafe_code,
    reason = "kill(pid, 0) checks whether pid exists without sending a signal"
)]
fn process_is_dead(pid: i32) -> bool {
    if pid <= 0 {
        return true;
    }
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: kill(pid, 0) sends no signal and only checks whether pid exists
    let rc = unsafe { kill(pid, 0) };
    if rc == 0 {
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(ESRCH)
}

// Reads a lock/sentinel file with O_NOFOLLOW + a 64-byte cap, returning its `(dev, ino)` and dead
// `mclean` PID if it belongs to a dead `mclean` process
fn read_dead_mclean_lock_id(path: &Path) -> Option<(u64, u64)> {
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = opened.metadata().ok()?;
    if !meta.is_file() || meta.len() > 64 {
        return None;
    }
    let id = crate::file_id(&meta);
    let mut buf = Vec::with_capacity(64);
    if opened.take(65).read_to_end(&mut buf).is_err() || buf.len() > 64 {
        return None;
    }
    let content = std::str::from_utf8(&buf).ok()?;
    let rest = content
        .strip_prefix(MCLEAN_LOCK_PREFIX)?
        .strip_suffix('\n')?;
    let pid = rest.trim().parse::<i32>().ok()?;
    process_is_dead(pid).then_some(id)
}

// Removes a stale `.LOCK` file left behind by a crashed/killed `mclean` process. Serializes
// concurrent `mclean` processes via a `.LOCK.mclean-clean` sentinel (which itself recovers if left
// behind by a `SIGKILL`ed `mclean`), reads with O_NOFOLLOW + a 64-byte cap, disarms its guard if
// parents become symlinks, and re-verifies the lock's inode right before unlinking.
fn try_clear_dead_mclean_lock(lock: &Path, file: &HistoryFile) -> bool {
    if !parents_still_real(file) || read_dead_mclean_lock_id(lock).is_none() {
        return false;
    }
    let clean_sentinel = lock_clean_path(lock);
    let open_sentinel = || {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&clean_sentinel)
    };
    let mut sentinel_file = match open_sentinel() {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            // Recover an orphaned `.LOCK.mclean-clean` left behind by a SIGKILLed mclean
            if let Some(sid) = read_dead_mclean_lock_id(&clean_sentinel)
                && parents_still_real(file)
                && fs::symlink_metadata(&clean_sentinel)
                    .is_ok_and(|cur| cur.is_file() && crate::file_id(&cur) == sid)
                && fs::remove_file(&clean_sentinel).is_ok()
                && let Ok(f) = open_sentinel()
            {
                f
            } else {
                return false;
            }
        }
        Err(_) => return false,
    };
    let _ = writeln!(sentinel_file, "{MCLEAN_LOCK_PREFIX}{}", std::process::id());
    drop(sentinel_file);
    let mut clean_guard = LockGuard(Some(clean_sentinel));

    let Some(lock_id) = read_dead_mclean_lock_id(lock) else {
        if !parents_still_real(file) {
            clean_guard.disarm();
        }
        return false;
    };
    if !parents_still_real(file) {
        clean_guard.disarm();
        return false;
    }
    if !fs::symlink_metadata(lock).is_ok_and(|cur| cur.is_file() && crate::file_id(&cur) == lock_id)
    {
        return false;
    }
    fs::remove_file(lock).is_ok()
}

fn acquire_lock(file: &HistoryFile, wait: Duration) -> Result<Option<LockGuard>, std::io::Error> {
    let lock = lock_path(&file.path);
    let deadline = Instant::now() + wait;
    let mut tried_stale_cleanup = false;
    loop {
        if !parents_still_real(file) {
            return Err(std::io::Error::new(
                ErrorKind::NotFound,
                "parent directory changed",
            ));
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock)
        {
            Ok(mut out) => {
                let _ = writeln!(out, "{MCLEAN_LOCK_PREFIX}{}", std::process::id());
                return Ok(Some(LockGuard(Some(lock))));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                if !tried_stale_cleanup && try_clear_dead_mclean_lock(&lock, file) {
                    tried_stale_cleanup = true;
                    continue;
                }
                let now = Instant::now();
                if now >= deadline {
                    return Ok(None);
                }
                thread::sleep(LOCK_POLL.min(deadline - now));
            }
            Err(e) => return Err(e),
        }
    }
}

fn record_rewrite_failure(path: &Path, e: impl std::fmt::Display, outcome: &mut crate::Outcome) {
    err!("Failed to rewrite {}: {e}", path.display());
    outcome
        .history_failures
        .push(format!("{}: {e}", path.display()));
}

// Rewrites every planned history file atomically (holding zsh's .LOCK on zsh history files)
pub(crate) fn execute(plan: &HistoryPlan, outcome: &mut crate::Outcome) {
    execute_with_wait(plan, outcome, LOCK_WAIT);
}

fn execute_with_wait(plan: &HistoryPlan, outcome: &mut crate::Outcome, lock_wait: Duration) {
    let Some(home) = &plan.home else {
        return;
    };
    if !plan.has_work() {
        return;
    }

    let mut summary: Vec<(Option<PathBuf>, PathBuf, usize, usize)> = Vec::new();
    let mut redacted_here: u32 = 0;

    for file in &plan.files {
        let shown = crate::tilde(&file.path, home);
        // Verify parents and target inode BEFORE creating .LOCK so we never touch a swapped path
        if !parents_still_real(file)
            || !fs::symlink_metadata(&file.path)
                .is_ok_and(|meta| meta.is_file() && crate::file_id(&meta) == file.id)
        {
            outcome.skip(&file.path);
            continue;
        }

        let mut guard = if file.use_zsh_lock {
            match acquire_lock(file, lock_wait) {
                Ok(Some(guard)) => Some(guard),
                Ok(None) => {
                    crate::warn(
                        &mut outcome.warnings,
                        &format!(
                            "left alone: {shown} is being written (its .LOCK exists); run mclean again"
                        ),
                    );
                    continue;
                }
                Err(e) if skipped_open_error(&e) => {
                    outcome.skip(&file.path);
                    continue;
                }
                Err(e) => {
                    record_rewrite_failure(&file.path, e, outcome);
                    continue;
                }
            }
        } else {
            None
        };

        let mut done = false;
        let mut changed_every_time = false;
        for attempt in 0..REWRITE_TRIES {
            if !parents_still_real(file) {
                if let Some(g) = &mut guard {
                    g.disarm();
                }
                outcome.skip(&file.path);
                done = true;
                break;
            }
            let opened = match OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW | O_NONBLOCK)
                .open(&file.path)
            {
                Ok(opened) => opened,
                Err(e) if skipped_open_error(&e) => {
                    if !parents_still_real(file)
                        && let Some(g) = &mut guard
                    {
                        g.disarm();
                    }
                    outcome.skip(&file.path);
                    done = true;
                    break;
                }
                Err(e) => {
                    if !parents_still_real(file)
                        && let Some(g) = &mut guard
                    {
                        g.disarm();
                    }
                    record_rewrite_failure(&file.path, e, outcome);
                    done = true;
                    break;
                }
            };
            let meta = match opened.metadata() {
                Ok(meta) => meta,
                Err(e) => {
                    record_rewrite_failure(&file.path, e, outcome);
                    done = true;
                    break;
                }
            };
            if !meta.is_file() || crate::file_id(&meta) != file.id {
                outcome.skip(&file.path);
                done = true;
                break;
            }
            if meta.len() > MAX_BYTES {
                crate::warn(
                    &mut outcome.warnings,
                    &format!(
                        "left alone: {shown} is larger than {}",
                        crate::format_size(MAX_BYTES)
                    ),
                );
                done = true;
                break;
            }
            let before_len = meta.len();
            let before_mtime = crate::mtime(&meta);
            let nlink = meta.nlink();
            let perms = meta.permissions();

            let mut bytes = Vec::with_capacity(usize::try_from(before_len).unwrap_or(0));
            if let Err(e) = opened.take(MAX_BYTES + 1).read_to_end(&mut bytes) {
                record_rewrite_failure(&file.path, e, outcome);
                done = true;
                break;
            }
            if bytes.len() as u64 > MAX_BYTES {
                crate::warn(
                    &mut outcome.warnings,
                    &format!(
                        "left alone: {shown} is larger than {}",
                        crate::format_size(MAX_BYTES)
                    ),
                );
                done = true;
                break;
            }

            let (cleaned, secrets) = redact(&bytes);
            if secrets == 0 {
                done = true;
                break;
            }

            // Re-verify parents after reading/redacting before touching temp path
            if !parents_still_real(file) {
                if let Some(g) = &mut guard {
                    g.disarm();
                }
                outcome.skip(&file.path);
                done = true;
                break;
            }
            let temp = temp_path(&file.path);
            let _ = fs::remove_file(&temp);
            let write_result = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
                .and_then(|mut out_file| {
                    out_file.write_all(&cleaned)?;
                    out_file.set_permissions(perms)?;
                    out_file.sync_all()
                });
            if let Err(e) = write_result {
                if parents_still_real(file) {
                    let _ = fs::remove_file(&temp);
                } else if let Some(g) = &mut guard {
                    g.disarm();
                }
                record_rewrite_failure(&file.path, e, outcome);
                done = true;
                break;
            }

            if !parents_still_real(file) {
                // Never unlink temp or .LOCK through a newly symlinked parent directory
                if let Some(g) = &mut guard {
                    g.disarm();
                }
                outcome.skip(&file.path);
                done = true;
                break;
            }
            let after = match fs::symlink_metadata(&file.path) {
                Ok(meta) => meta,
                Err(e) if crate::gone(&e) => {
                    if parents_still_real(file) {
                        let _ = fs::remove_file(&temp);
                    } else if let Some(g) = &mut guard {
                        g.disarm();
                    }
                    outcome.skip(&file.path);
                    done = true;
                    break;
                }
                Err(e) => {
                    if parents_still_real(file) {
                        let _ = fs::remove_file(&temp);
                    } else if let Some(g) = &mut guard {
                        g.disarm();
                    }
                    record_rewrite_failure(&file.path, e, outcome);
                    done = true;
                    break;
                }
            };
            if !after.is_file() || crate::file_id(&after) != file.id {
                if parents_still_real(file) {
                    let _ = fs::remove_file(&temp);
                } else if let Some(g) = &mut guard {
                    g.disarm();
                }
                outcome.skip(&file.path);
                done = true;
                break;
            }
            if after.len() != before_len || crate::mtime(&after) != before_mtime {
                if parents_still_real(file) {
                    let _ = fs::remove_file(&temp);
                } else if let Some(g) = &mut guard {
                    g.disarm();
                }
                if attempt + 1 == REWRITE_TRIES {
                    changed_every_time = true;
                }
                continue;
            }

            if let Err(e) = fs::rename(&temp, &file.path) {
                if parents_still_real(file) {
                    let _ = fs::remove_file(&temp);
                } else if let Some(g) = &mut guard {
                    g.disarm();
                }
                record_rewrite_failure(&file.path, e, outcome);
                done = true;
                break;
            }

            if nlink > 1 {
                crate::warn(
                    &mut outcome.warnings,
                    &format!(
                        "{shown} had {nlink} hard links; its other link(s) still hold the unredacted file"
                    ),
                );
            }

            let added = u32::try_from(secrets).unwrap_or(u32::MAX);
            outcome.history_secrets = outcome.history_secrets.saturating_add(added);
            outcome.history_files = outcome.history_files.saturating_add(1);
            redacted_here = redacted_here.saturating_add(added);

            match &file.group {
                Some(folder) => {
                    if let Some(last) = summary.last_mut()
                        && last.0.as_ref() == Some(folder)
                    {
                        last.2 += secrets;
                        last.3 += 1;
                    } else {
                        summary.push((Some(folder.clone()), folder.clone(), secrets, 1));
                    }
                }
                None => summary.push((None, file.path.clone(), secrets, 1)),
            }
            done = true;
            break;
        }

        if !done && changed_every_time {
            crate::warn(
                &mut outcome.warnings,
                &format!("left alone: {shown} kept changing while mclean ran; run mclean again"),
            );
        }
    }

    for (group, target, secrets, files_count) in summary {
        match group {
            None => out!(
                "Redacted {} in {}",
                count_words(secrets, "secret", "secrets"),
                crate::tilde(&target, home)
            ),
            Some(_) => out!(
                "Redacted {} in {} in {}",
                count_words(secrets, "secret", "secrets"),
                count_words(files_count, "file", "files"),
                crate::tilde(&target, home)
            ),
        }
    }

    if redacted_here > 0 {
        out!(
            "Note: shells still open write what was typed in them back when they close; run mclean again once they are closed."
        );
        out!(
            "Note: keys that were in the history may also be in backups and local snapshots; rotate them."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{Duration, UNIX_EPOCH};

    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+";
    const ALNUM: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    // Synthesizes a 40-char `[A-Za-z0-9/+]` key (including `/` and `+`) at run time so no
    // key-like literal sits in source
    fn gen_aws_key() -> String {
        (0..40).map(|i| B64[(i * 41 + 21) % 64] as char).collect()
    }

    // Synthesizes an AWS access key ID (`AK`+`IA`... or `AS`+`IA`...) at run time
    fn gen_aws_id(p1: &str, p2: &str) -> String {
        const UPPER: &[u8; 36] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let tail: String = (0..16).map(|i| UPPER[(i * 7 + 3) % 36] as char).collect();
        format!("{p1}{p2}{tail}")
    }

    // Synthesizes a 122-char base64 session token at run time
    fn gen_session_token() -> String {
        let mut s: String = (0..120).map(|i| B64[(i * 37 + 11) % 64] as char).collect();
        s.push_str("==");
        s
    }

    // Synthesizes a `len`-char hex string at run time
    fn gen_hex(len: usize, upper: bool) -> String {
        let digits = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        (0..len).map(|i| digits[(i * 7 + 3) % 16] as char).collect()
    }

    // Synthesizes a Pulumi access token (`pu`+`l-` + 40 hex) at run time
    fn gen_pul(upper: bool) -> String {
        format!("{}{}{}", "pu", "l-", gen_hex(40, upper))
    }

    // Synthesizes a padded base64 payload at run time
    fn gen_b64_pad(len: usize, pad: &str) -> String {
        let mut s: String = (0..len).map(|i| ALNUM[(i * 13 + 7) % 62] as char).collect();
        s.push_str(pad);
        s
    }

    // Synthesizes an alphanumeric placeholder value at run time so no hardcoded secret values sit
    // in test source
    fn gen_val(tag: usize) -> String {
        (0..10)
            .map(|i| ALNUM[(i * 11 + tag * 5 + 3) % 62] as char)
            .collect()
    }

    fn redact_str(input: &str) -> (String, usize) {
        let (bytes, count) = redact(input.as_bytes());
        (String::from_utf8(bytes).unwrap(), count)
    }

    #[test]
    fn redacts_named_aws_and_pulumi_secrets_and_is_idempotent() {
        let key = gen_aws_key();
        let akia = gen_aws_id("AK", "IA");
        let asia = gen_aws_id("AS", "IA");
        let tok = gen_session_token();
        let pul = gen_pul(false);
        let pul_upper = gen_pul(true);
        let r2_key = gen_hex(64, false);
        let v1 = gen_val(1);
        let v2 = gen_val(2);
        let flag_sak = "--secret-access-key";
        let var_pcp = "PULUMI_CONFIG_PASSPHRASE";
        let dollar_bang = format!("${v1}!");
        let bracketed = format!("[{v1}]123");
        let two_lines = format!("{v1}\\\n{v2}");
        let cases = [
            (
                format!("export AWS_SECRET_ACCESS_KEY={key}\n"),
                "export AWS_SECRET_ACCESS_KEY=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("AWS_SECRET_ACCESS_KEY+={key}\n"),
                "AWS_SECRET_ACCESS_KEY+=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("export AWS_SECRET_ACCESS_KEY='{key}'\n"),
                "export AWS_SECRET_ACCESS_KEY='REDACTED'\n".to_string(),
                1,
            ),
            (
                format!("export AWS_SECRET_ACCESS_KEY=\"{key}\"\n"),
                "export AWS_SECRET_ACCESS_KEY=\"REDACTED\"\n".to_string(),
                1,
            ),
            (
                format!(
                    ": 1735480000:0;AWS_ACCESS_KEY_ID={akia} AWS_SECRET_ACCESS_KEY={key} AWS_SESSION_TOKEN={tok} aws sts get-caller-identity\n"
                ),
                format!(
                    ": 1735480000:0;AWS_ACCESS_KEY_ID={akia} AWS_SECRET_ACCESS_KEY=REDACTED AWS_SESSION_TOKEN=REDACTED aws sts get-caller-identity\n"
                ),
                2,
            ),
            (
                format!(
                    ": 1735480000:0;AWS_SECRET_ACCESS_KEY={key}\\\nAWS_ACCESS_KEY_ID={akia}\\\naws s3 ls\n"
                ),
                format!(
                    ": 1735480000:0;AWS_SECRET_ACCESS_KEY=REDACTED\\\nAWS_ACCESS_KEY_ID={akia}\\\naws s3 ls\n"
                ),
                1,
            ),
            (
                format!(
                    "cat <<EOF > .env\\\nAWS_SECRET_ACCESS_KEY={key}\\\nAWS_DEFAULT_REGION=us-east-1\\\nEOF\n"
                ),
                "cat <<EOF > .env\\\nAWS_SECRET_ACCESS_KEY=REDACTED\\\nAWS_DEFAULT_REGION=us-east-1\\\nEOF\n"
                    .to_string(),
                1,
            ),
            (
                format!("R2_SECRET_ACCESS_KEY={key} AWS_SECRET_KEY={key}\n"),
                "R2_SECRET_ACCESS_KEY=REDACTED AWS_SECRET_KEY=REDACTED\n".to_string(),
                2,
            ),
            (
                format!("tool {flag_sak}={key} {flag_sak} {key}\n"),
                format!("tool {flag_sak}=REDACTED {flag_sak} REDACTED\n"),
                2,
            ),
            (
                format!("aws configure set aws_secret_access_key {key}\n"),
                "aws configure set aws_secret_access_key REDACTED\n".to_string(),
                1,
            ),
            (
                format!("aws configure set aws_secret_access_key {r2_key} --profile r2\n"),
                "aws configure set aws_secret_access_key REDACTED --profile r2\n".to_string(),
                1,
            ),
            (
                format!("aws configure set aws_secret_access_key '${v1}'\n"),
                "aws configure set aws_secret_access_key 'REDACTED'\n".to_string(),
                1,
            ),
            (
                format!("aws configure set aws_secret_access_key -{v1}\n"),
                "aws configure set aws_secret_access_key REDACTED\n".to_string(),
                1,
            ),
            (
                format!("aws configure set aws_secret_access_key -- -{v1}\n"),
                "aws configure set aws_secret_access_key -- REDACTED\n".to_string(),
                1,
            ),
            (
                format!("aws configure set profile.prod.aws_secret_access_key \"{key}\"\n"),
                "aws configure set profile.prod.aws_secret_access_key \"REDACTED\"\n".to_string(),
                1,
            ),
            (
                format!("aws configure set aws_session_token {tok}\n"),
                "aws configure set aws_session_token REDACTED\n".to_string(),
                1,
            ),
            (
                format!(
                    "{{\"AccessKeyId\":\"{asia}\",\"SecretAccessKey\":\"{key}\",\"SessionToken\":\"{tok}\"}}\n"
                ),
                format!(
                    "{{\"AccessKeyId\":\"{asia}\",\"SecretAccessKey\":\"REDACTED\",\"SessionToken\":\"REDACTED\"}}\n"
                ),
                2,
            ),
            (
                format!("echo '{{\"SecretAccessKey\": \"{key}\"}}'\n"),
                "echo '{\"SecretAccessKey\": \"REDACTED\"}'\n".to_string(),
                1,
            ),
            (
                format!("echo \"{{\\\"SecretAccessKey\\\":\\\"{key}\\\"}}\"\n"),
                "echo \"{\\\"SecretAccessKey\\\":\\\"REDACTED\\\"}\"\n".to_string(),
                1,
            ),
            // JSON escaped inner quote `\\\"` inside outer double quotes (Round 4 M1)
            (
                format!("echo \"{{\\\"PULUMI_CONFIG_PASSPHRASE\\\":\\\"{v1}\\\\\\\"{v2}\\\"}}\"\n"),
                "echo \"{\\\"PULUMI_CONFIG_PASSPHRASE\\\":\\\"REDACTED\\\"}\"\n".to_string(),
                1,
            ),
            // Backslash-escaped quotes outside outer quotes (Round 4 M1)
            (
                format!("export PULUMI_CONFIG_PASSPHRASE=\\'{v1} && echo \\'hello\\'\n"),
                "export PULUMI_CONFIG_PASSPHRASE=REDACTED && echo \\'hello\\'\n".to_string(),
                1,
            ),
            (
                format!("export PULUMI_CONFIG_PASSPHRASE=\\'{v1}\\'{v2}\n"),
                "export PULUMI_CONFIG_PASSPHRASE=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("aws_secret_access_key = {key}\n"),
                "aws_secret_access_key = REDACTED\n".to_string(),
                1,
            ),
            (
                format!("PULUMI_CONFIG_PASSPHRASE='{v1} {v2}'\n"),
                "PULUMI_CONFIG_PASSPHRASE='REDACTED'\n".to_string(),
                1,
            ),
            (
                format!("export \"PULUMI_CONFIG_PASSPHRASE={v1} {v2}\"\n"),
                "export \"PULUMI_CONFIG_PASSPHRASE=REDACTED\"\n".to_string(),
                1,
            ),
            (
                format!("docker run -e 'PULUMI_CONFIG_PASSPHRASE={v1}; {v2}' myimg\n"),
                "docker run -e 'PULUMI_CONFIG_PASSPHRASE=REDACTED' myimg\n".to_string(),
                1,
            ),
            (
                format!("export PULUMI_CONFIG_PASSPHRASE={v1}\\ {v2}\\!\n"),
                "export PULUMI_CONFIG_PASSPHRASE=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("export PULUMI_CONFIG_PASSPHRASE=$'{v1}\\'{v2}\\nend'\n"),
                "export PULUMI_CONFIG_PASSPHRASE=$'REDACTED'\n".to_string(),
                1,
            ),
            (
                format!("export PULUMI_CONFIG_PASSPHRASE=\"\\\"{v1}\\\"\"\n"),
                "export PULUMI_CONFIG_PASSPHRASE=\"REDACTED\"\n".to_string(),
                1,
            ),
            (
                format!("export PULUMI_CONFIG_PASSPHRASE=$'\\'{v1}'\n"),
                "export PULUMI_CONFIG_PASSPHRASE=$'REDACTED'\n".to_string(),
                1,
            ),
            (
                format!("export {var_pcp}='{dollar_bang}'\n"),
                "export PULUMI_CONFIG_PASSPHRASE='REDACTED'\n".to_string(),
                1,
            ),
            (
                format!("export {var_pcp}=\"\\${v1}\"\n"),
                "export PULUMI_CONFIG_PASSPHRASE=\"REDACTED\"\n".to_string(),
                1,
            ),
            (
                format!("export PULUMI_CONFIG_PASSPHRASE=\\${v1}\n"),
                "export PULUMI_CONFIG_PASSPHRASE=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("export {var_pcp}='{bracketed}'\n"),
                "export PULUMI_CONFIG_PASSPHRASE='REDACTED'\n".to_string(),
                1,
            ),
            (
                format!("export PULUMI_CONFIG_PASSPHRASE=\"{v1}$(echo \"a b\"){v2}\"\n"),
                "export PULUMI_CONFIG_PASSPHRASE=\"REDACTED\"\n".to_string(),
                1,
            ),
            (
                format!("export PULUMI_CONFIG_PASSPHRASE='{v1}'\\''{v2}'\n"),
                "export PULUMI_CONFIG_PASSPHRASE=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("export AWS_SECRET_ACCESS_KEY=\"\"{key}\n"),
                "export AWS_SECRET_ACCESS_KEY=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("export PULUMI_CONFIG_PASSPHRASE={v1}'{v2}'\n"),
                "export PULUMI_CONFIG_PASSPHRASE=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("ssh prod 'export AWS_SECRET_ACCESS_KEY='\\''{key}'\\'''\n"),
                "ssh prod 'export AWS_SECRET_ACCESS_KEY='\\''REDACTED'\\'''\n".to_string(),
                1,
            ),
            (
                format!("MSG=\"$(grep \"foo's\" bar)\" AWS_SECRET_ACCESS_KEY='{key}' aws s3 ls\n"),
                "MSG=\"$(grep \"foo's\" bar)\" AWS_SECRET_ACCESS_KEY='REDACTED' aws s3 ls\n"
                    .to_string(),
                1,
            ),
            // Round 4 H2: unclosed outer `${...` or `"$(` must NOT poison inner balanced secrets
            (
                format!("echo ${{session_token:-foo ${{AWS_SECRET_ACCESS_KEY:={key}}}\n"),
                "echo ${session_token:-foo ${AWS_SECRET_ACCESS_KEY:=REDACTED}\n".to_string(),
                1,
            ),
            (
                format!("echo 'session_token=\"$(bar AWS_SECRET_ACCESS_KEY=\"{v1} {v2}\"'\n"),
                "echo 'session_token=\"$(bar AWS_SECRET_ACCESS_KEY=\"REDACTED\"'\n".to_string(),
                1,
            ),
            (
                format!("echo 'session_token=\"$(bar {var_pcp}=\"{bracketed}\"'\n"),
                "echo 'session_token=\"$(bar PULUMI_CONFIG_PASSPHRASE=\"REDACTED\"'\n".to_string(),
                1,
            ),
            // Round 4 M3 & L1: apostrophe inside `"${...}"` (zsh) and escaped-quote defaults
            (
                format!("echo \"${{PULUMI_CONFIG_PASSPHRASE:-{v1}'{v2}}}\"\n"),
                "echo \"${PULUMI_CONFIG_PASSPHRASE:-REDACTED}\"\n".to_string(),
                1,
            ),
            (
                format!(
                    "MSG=\"${{MSG:-don't}}\" export PULUMI_CONFIG_PASSPHRASE='{v1}'\\''{v2}'\n"
                ),
                "MSG=\"${MSG:-don't}\" export PULUMI_CONFIG_PASSPHRASE=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("ssh prod \"echo \\${{AWS_SECRET_ACCESS_KEY:=\\\"{key}\\\"}}\"\n"),
                "ssh prod \"echo \\${AWS_SECRET_ACCESS_KEY:=\\\"REDACTED\\\"}\"\n".to_string(),
                1,
            ),
            // Round 5 M6 & unclosed `\${` in outer double quotes
            (
                format!(
                    "echo \"{{\\\"PULUMI_CONFIG_PASSPHRASE\\\":\\\"{v1}\\\\\\\\\\\",\\\"host\\\":\\\"prod\\\"}}\"\n"
                ),
                "echo \"{\\\"PULUMI_CONFIG_PASSPHRASE\\\":\\\"REDACTED\\\",\\\"host\\\":\\\"prod\\\"}\"\n"
                    .to_string(),
                1,
            ),
            (
                format!("echo \"\\${{unclosed\" \"AWS_SECRET_ACCESS_KEY={v1}\"\n"),
                "echo \"\\${unclosed\" \"AWS_SECRET_ACCESS_KEY=REDACTED\"\n".to_string(),
                1,
            ),
            (
                format!(": \"${{AWS_SECRET_ACCESS_KEY:={key}}}\"\n"),
                ": \"${AWS_SECRET_ACCESS_KEY:=REDACTED}\"\n".to_string(),
                1,
            ),
            (
                format!(": \"${{AWS_SECRET_ACCESS_KEY:=\"{key}\"}}\"\n"),
                ": \"${AWS_SECRET_ACCESS_KEY:=\"REDACTED\"}\"\n".to_string(),
                1,
            ),
            (
                format!(
                    "echo ${{PULUMI_CONFIG_PASSPHRASE:-'{v1}}}{v2}'}} grep \"AWS_SECRET_ACCESS_KEY=\" \"$HOME/.zsh_history\"\n"
                ),
                "echo ${PULUMI_CONFIG_PASSPHRASE:-'REDACTED'} grep \"AWS_SECRET_ACCESS_KEY=\" \"$HOME/.zsh_history\"\n"
                    .to_string(),
                1,
            ),
            (
                format!("export {var_pcp}=\"${{{var_pcp}:-{v1}}}\"\n"),
                "export PULUMI_CONFIG_PASSPHRASE=\"${PULUMI_CONFIG_PASSPHRASE:-REDACTED}\"\n"
                    .to_string(),
                1,
            ),
            (
                format!("export AWS_SECRET_ACCESS_KEY=\\\n{key}\n"),
                "export AWS_SECRET_ACCESS_KEY=\\\nREDACTED\n".to_string(),
                1,
            ),
            (
                format!("aws configure set aws_secret_access_key \\\n  {key}\n"),
                "aws configure set aws_secret_access_key \\\n  REDACTED\n".to_string(),
                1,
            ),
            (
                format!(": 1735480000:0;export {var_pcp}='{two_lines}'\n"),
                ": 1735480000:0;export PULUMI_CONFIG_PASSPHRASE='REDACTED'\n".to_string(),
                1,
            ),
            (
                format!(": 1735480000:0;export \"{var_pcp}={two_lines}\"\n"),
                ": 1735480000:0;export \"PULUMI_CONFIG_PASSPHRASE=REDACTED\"\n".to_string(),
                1,
            ),
            (
                format!("{{\"pulumiAccessToken\":\"{pul}\",\"pulumiConfigPassphrase\":\"{v1}\"}}\n"),
                "{\"pulumiAccessToken\":\"REDACTED\",\"pulumiConfigPassphrase\":\"REDACTED\"}\n"
                    .to_string(),
                2,
            ),
            (
                format!("export PULUMI_ACCESS_TOKEN={pul}\n"),
                "export PULUMI_ACCESS_TOKEN=REDACTED\n".to_string(),
                1,
            ),
            (
                format!("curl -H \"Authorization: token {pul}\" https://api.pulumi.com\n"),
                "curl -H \"Authorization: token REDACTED\" https://api.pulumi.com\n".to_string(),
                1,
            ),
            (
                format!("curl -H \"Authorization: token {pul_upper}\" https://api.pulumi.com\n"),
                "curl -H \"Authorization: token REDACTED\" https://api.pulumi.com\n".to_string(),
                1,
            ),
            (
                format!("ssh host \"export AWS_SECRET_ACCESS_KEY={v1}\"\n"),
                "ssh host \"export AWS_SECRET_ACCESS_KEY=REDACTED\"\n".to_string(),
                1,
            ),
            (
                format!("ssh host \"PULUMI_CONFIG_PASSPHRASE={v1} pulumi up\"\n"),
                "ssh host \"PULUMI_CONFIG_PASSPHRASE=REDACTED pulumi up\"\n".to_string(),
                1,
            ),
        ];

        for (input, expected, expected_count) in cases {
            let (out, count) = redact_str(&input);
            assert_eq!(out, expected, "input: {input:?}");
            assert_eq!(count, expected_count, "input: {input:?}");
            let (again, count2) = redact_str(&out);
            assert_eq!(again, out, "not idempotent: {out:?}");
            assert_eq!(count2, 0, "second pass found secrets: {out:?}");
        }
    }

    #[test]
    fn redacts_pulumi_config_set_and_aws_cli_secrets() {
        let key = gen_aws_key();
        let v1 = gen_val(3);
        let v2 = gen_val(4);
        let b64_1 = gen_b64_pad(15, "=");
        let b64_2 = gen_b64_pad(14, "==");
        let cases = [
            (
                format!(": 1735480000:0;pulumi config set --secret db:password {v1}\n"),
                ": 1735480000:0;pulumi config set --secret db:password REDACTED\n",
                1,
            ),
            (
                format!(
                    ": 1735480000:0;pulumi config set --secret db:user {v1}\\\npulumi config set --secret db:pass {v2}\n"
                ),
                ": 1735480000:0;pulumi config set --secret db:user REDACTED\\\npulumi config set --secret db:pass REDACTED\n",
                2,
            ),
            (
                format!(
                    ": 1735480000:0;aws ssm put-parameter --name /a --type SecureString --value {v1}\\\naws ssm put-parameter --name /b --type String --value public.example.com\n"
                ),
                ": 1735480000:0;aws ssm put-parameter --name /a --type SecureString --value REDACTED\\\naws ssm put-parameter --name /b --type String --value public.example.com\n",
                1,
            ),
            // Round 4 H4: wrapped base64 `=` / `==` and `key=value` args stay part of command
            (
                format!(
                    "aws secretsmanager create-secret --name my-cert --secret-binary \\\n  {b64_1}\n"
                ),
                "aws secretsmanager create-secret --name my-cert --secret-binary \\\n  REDACTED\n",
                1,
            ),
            (
                format!("pulumi config set-all \\\n  --secret \\\n  db_pass={v1}\n"),
                "pulumi config set-all \\\n  --secret \\\n  db_pass=REDACTED\n",
                1,
            ),
            (
                format!("pulumi config set --secret api:token \\\n  {b64_2}\n"),
                "pulumi config set --secret api:token \\\n  REDACTED\n",
                1,
            ),
            // Round 4 H3 & L2: apostrophes in double quotes before `$(...)` / `` `...` `` and
            // double-quoted backticks with `\"`
            (
                format!("MSG=\"it's $(pulumi config set --secret db:pass {v1})\"\n"),
                "MSG=\"it's $(pulumi config set --secret db:pass REDACTED)\"\n",
                1,
            ),
            (
                format!(
                    "echo \"don't leak $(aws secretsmanager create-secret --name prod/db --secret-string '{v1}')\"\n"
                ),
                "echo \"don't leak $(aws secretsmanager create-secret --name prod/db --secret-string 'REDACTED')\"\n",
                1,
            ),
            (
                format!(
                    "echo \"it's `aws ssm put-parameter --name /p --type SecureString --value {v1}`\"\n"
                ),
                "echo \"it's `aws ssm put-parameter --name /p --type SecureString --value REDACTED`\"\n",
                1,
            ),
            (
                format!(
                    "ARN=\"`aws secretsmanager create-secret --name prod/db --secret-string \\\"{v1} {v2}\\\"`\"\n"
                ),
                "ARN=\"`aws secretsmanager create-secret --name prod/db --secret-string \\\"REDACTED\\\"`\"\n",
                1,
            ),
            // Round 4 M2 & M3: `'\''` splices in `ssh`, multiple commands in one `ParsedCmd`,
            // and apostrophe inside `"${...}"` before `pulumi`
            (
                format!("ssh prod 'pulumi config set --secret db:pass '\\''{v1} {v2}'\\'''\n"),
                "ssh prod 'pulumi config set --secret db:pass '\\''REDACTED'\\'''\n",
                1,
            ),
            (
                format!(
                    "ssh prod 'aws secretsmanager put-secret-value --secret-id prod/db --secret-string '\\''{{\"pass\":\"{v1}\"}}'\\'''\n"
                ),
                "ssh prod 'aws secretsmanager put-secret-value --secret-id prod/db --secret-string '\\''REDACTED'\\'''\n",
                1,
            ),
            (
                format!(
                    ": 1735480000:0;aws-vault exec prod -- pulumi config set --secret db:user {v1}\\\naws-vault exec prod -- pulumi config set --secret db:pass {v2}\n"
                ),
                ": 1735480000:0;aws-vault exec prod -- pulumi config set --secret db:user REDACTED\\\naws-vault exec prod -- pulumi config set --secret db:pass REDACTED\n",
                2,
            ),
            (
                format!(
                    "ssh prod aws secretsmanager create-secret --name a --secret-string {v1} \\; pulumi config set --secret b {v2}\n"
                ),
                "ssh prod aws secretsmanager create-secret --name a --secret-string REDACTED \\; pulumi config set --secret b REDACTED\n",
                2,
            ),
            (
                format!("MSG=\"${{MSG:-don't}}\" pulumi config set --secret db:pass {v1}\n"),
                "MSG=\"${MSG:-don't}\" pulumi config set --secret db:pass REDACTED\n",
                1,
            ),
            (
                format!("pulumi -C infra -s prod config set db:password '{v1} {v2}' --secret\n"),
                "pulumi -C infra -s prod config set db:password 'REDACTED' --secret\n",
                1,
            ),
            (
                format!("pulumi config set \\\n  --secret db:password \\\n  {v1}\n"),
                "pulumi config set \\\n  --secret db:password \\\n  REDACTED\n",
                1,
            ),
            (
                format!("pulumi config set --secret db:password {v1}\\\n{v2}\n"),
                "pulumi config set --secret db:password REDACTED\n",
                1,
            ),
            (
                format!("pulumi config set --secret --event-log out.log db:password {v1}\n"),
                "pulumi config set --secret --event-log out.log db:password REDACTED\n",
                1,
            ),
            (
                format!("pulumi config set \"--secret\" db:pass {v1}\n"),
                "pulumi config set \"--secret\" db:pass REDACTED\n",
                1,
            ),
            (
                format!(
                    "pulumi -s $(git branch --show-current) config set --secret db:password {v1}\n"
                ),
                "pulumi -s $(git branch --show-current) config set --secret db:password REDACTED\n",
                1,
            ),
            (
                format!("pulumi config set --secret db:password $'{v1}\\'{v2}'\n"),
                "pulumi config set --secret db:password $'REDACTED'\n",
                1,
            ),
            (
                format!("pulumi config set --secret db:password '${v1}'\n"),
                "pulumi config set --secret db:password 'REDACTED'\n",
                1,
            ),
            (
                format!("pulumi config set --secret cert '{v1}\\\n{v2}'\n"),
                "pulumi config set --secret cert 'REDACTED'\n",
                1,
            ),
            (
                format!("pulumi config set --secret -- db:password -{v1}\n"),
                "pulumi config set --secret -- db:password REDACTED\n",
                1,
            ),
            (
                format!("pulumi config set --secret 2>/dev/null db:password {v1}\n"),
                "pulumi config set --secret 2>/dev/null db:password REDACTED\n",
                1,
            ),
            (
                format!("pulumi config set --secret db:password <<< '{v1}' # prod db\n"),
                "pulumi config set --secret db:password <<< 'REDACTED' # prod db\n",
                1,
            ),
            (
                format!("echo -n '{v1}' | pulumi config set --secret db:password # prod db\n"),
                "echo -n 'REDACTED' | pulumi config set --secret db:password # prod db\n",
                1,
            ),
            (
                format!("echo {v1} 2>/dev/null {v2} | pulumi config set --secret db:pass\n"),
                "echo REDACTED 2>/dev/null REDACTED | pulumi config set --secret db:pass\n",
                2,
            ),
            (
                format!("echo {v1} $SUFFIX | pulumi config set --secret db:pass\n"),
                "echo REDACTED $SUFFIX | pulumi config set --secret db:pass\n",
                1,
            ),
            (
                format!("echo -- -{v1} | pulumi config set --secret db:password\n"),
                "echo -- REDACTED | pulumi config set --secret db:password\n",
                1,
            ),
            (
                format!("print -r -- '{v1}' | pulumi config set --secret db:password\n"),
                "print -r -- 'REDACTED' | pulumi config set --secret db:password\n",
                1,
            ),
            (
                format!("printf '%s:%s' {v1} {v2} | pulumi config set --secret db:password\n"),
                "printf '%s:%s' REDACTED REDACTED | pulumi config set --secret db:password\n",
                2,
            ),
            (
                format!("pulumi config set-all --secret \"a\"=\"{v1}\"\n"),
                "pulumi config set-all --secret \"a\"=\"REDACTED\"\n",
                1,
            ),
            (
                format!("pulumi config set-all '--secret=db:pass={v1} {v2}'\n"),
                "pulumi config set-all '--secret=db:pass=REDACTED'\n",
                1,
            ),
            (
                format!(
                    "pulumi config set-all --secret a={v1} --secret b='{v1} {v2}' --plaintext c=keepme\n"
                ),
                "pulumi config set-all --secret a=REDACTED --secret b='REDACTED' --plaintext c=keepme\n",
                2,
            ),
            (
                format!("pulumi config set-all --secret 'a={v1} {v2}' --secret=d={v2}\n"),
                "pulumi config set-all --secret 'a=REDACTED' --secret=d=REDACTED\n",
                2,
            ),
            (
                format!("ssh prod 'pulumi config set --secret db:password {v1}'\n"),
                "ssh prod 'pulumi config set --secret db:password REDACTED'\n",
                1,
            ),
            (
                format!("ssh prod \"pulumi config set --secret db:pass \\\"{v1} {v2}\\\"\"\n"),
                "ssh prod \"pulumi config set --secret db:pass \\\"REDACTED\\\"\"\n",
                1,
            ),
            (
                format!(
                    "ssh prod \"aws secretsmanager put-secret-value --secret-id prod/db --secret-string \\\"{v1} {v2}\\\"\"\n"
                ),
                "ssh prod \"aws secretsmanager put-secret-value --secret-id prod/db --secret-string \\\"REDACTED\\\"\"\n",
                1,
            ),
            (
                format!(
                    "ARN=$(aws secretsmanager create-secret --name prod/db --secret-string '{v1}' --query ARN --output text)\n"
                ),
                "ARN=$(aws secretsmanager create-secret --name prod/db --secret-string 'REDACTED' --query ARN --output text)\n",
                1,
            ),
            (
                format!(
                    "OUT=`aws secretsmanager create-secret --name prod/db --secret-string '{v1}'`\n"
                ),
                "OUT=`aws secretsmanager create-secret --name prod/db --secret-string 'REDACTED'`\n",
                1,
            ),
            (
                format!("OUT=$(pulumi config set --secret db:pass {v1})\n"),
                "OUT=$(pulumi config set --secret db:pass REDACTED)\n",
                1,
            ),
            (
                format!("aws-vault exec aws -- pulumi config set --secret db:password {v1}\n"),
                "aws-vault exec aws -- pulumi config set --secret db:password REDACTED\n",
                1,
            ),
            (
                format!("env -C /work/aws pulumi config set --secret db:password {v1}\n"),
                "env -C /work/aws pulumi config set --secret db:password REDACTED\n",
                1,
            ),
            (
                format!("/opt/homebrew/bin/pulumi config set --secret api:key {v1} && echo ok\n"),
                "/opt/homebrew/bin/pulumi config set --secret api:key REDACTED && echo ok\n",
                1,
            ),
            (
                format!(
                    "aws secretsmanager put-secret-value --secret-id $(cat id.txt) --secret-string {v1}\\\n{v2}\n"
                ),
                "aws secretsmanager put-secret-value --secret-id $(cat id.txt) --secret-string REDACTED\n",
                1,
            ),
            (
                format!("aws secretsmanager create-secret --name s '--secret-string=${v1}'\n"),
                "aws secretsmanager create-secret --name s '--secret-string=REDACTED'\n",
                1,
            ),
            (
                format!(
                    "aws secretsmanager create-secret --name my-cert --secret-binary {b64_1}\n"
                ),
                "aws secretsmanager create-secret --name my-cert --secret-binary REDACTED\n",
                1,
            ),
            (
                format!(
                    "aws secretsmanager put-secret-value --secret-id prod/db \"--secret-string={v1}\"\n"
                ),
                "aws secretsmanager put-secret-value --secret-id prod/db \"--secret-string=REDACTED\"\n",
                1,
            ),
            (
                format!(
                    "aws secretsmanager put-secret-value --secret-id prod/db --secret-string '{{\"SecretAccessKey\":\"{key}\"}}'\n"
                ),
                "aws secretsmanager put-secret-value --secret-id prod/db --secret-string 'REDACTED'\n",
                1,
            ),
            (
                format!(
                    "aws ssm put-parameter --name /prod/$(whoami)/pw --type SecureString --value '{v1}' --overwrite\n"
                ),
                "aws ssm put-parameter --name /prod/$(whoami)/pw --type SecureString --value 'REDACTED' --overwrite\n",
                1,
            ),
            (
                format!("aws ssm put-parameter --name /p --type SecureString '--value=${v1}'\n"),
                "aws ssm put-parameter --name /p --type SecureString '--value=REDACTED'\n",
                1,
            ),
            // Round 5 M1 & L4: `--flag=.../aws` / `--flag=.../pulumi` and `--query`
            (
                format!(
                    "aws ssm put-parameter --name=/prod/aws --type SecureString --value {v1}\n"
                ),
                "aws ssm put-parameter --name=/prod/aws --type SecureString --value REDACTED\n",
                1,
            ),
            (
                format!("pulumi config set-all --stack=my-org/pulumi --secret db:pass={v1}\n"),
                "pulumi config set-all --stack=my-org/pulumi --secret db:pass=REDACTED\n",
                1,
            ),
            (
                format!("pulumi config --stack=my-org/pulumi set --secret db:pass {v1}\n"),
                "pulumi config --stack=my-org/pulumi set --secret db:pass REDACTED\n",
                1,
            ),
            (
                format!("aws configure set --profile=prod/aws aws_secret_access_key {v1}\n"),
                "aws configure set --profile=prod/aws aws_secret_access_key REDACTED\n",
                1,
            ),
            (
                format!(
                    "aws --query Version ssm put-parameter --name /p --type SecureString --value {v1}\n"
                ),
                "aws --query Version ssm put-parameter --name /p --type SecureString --value REDACTED\n",
                1,
            ),
            (
                format!(
                    "aws-vault exec aws -- sh -c 'pulumi config set --secret db:password {v1}'\n"
                ),
                "aws-vault exec aws -- sh -c 'pulumi config set --secret db:password REDACTED'\n",
                1,
            ),
        ];

        for (input, expected, expected_count) in cases {
            let (out, count) = redact_str(&input);
            assert_eq!(out, expected, "input: {input:?}");
            assert_eq!(count, expected_count, "input: {input:?}");
            let (again, count2) = redact_str(&out);
            assert_eq!(again, out, "not idempotent: {out:?}");
            assert_eq!(count2, 0, "second pass found secrets: {out:?}");
        }
    }

    #[test]
    fn leaves_non_secrets_references_and_regexes_alone() {
        let akia = gen_aws_id("AK", "IA");
        let sha = gen_hex(40, false);
        let unchanged = [
            "echo $AWS_SECRET_ACCESS_KEY ${AWS_SESSION_TOKEN} ${AWS_SECRET_ACCESS_KEY:-}\n"
                .to_string(),
            "echo ${AWS_SECRET_ACCESS_KEY:?missing key}\n".to_string(),
            "export AWS_SECRET_ACCESS_KEY=\"$OTHER\" AWS_SESSION_TOKEN=$(cat key)\n".to_string(),
            "export \"AWS_SECRET_ACCESS_KEY=$OTHER\"\n".to_string(),
            // Round 4 H5: empty-value shell assignments and trailing comments stay untouched
            "PULUMI_CONFIG_PASSPHRASE= pulumi up\n".to_string(),
            format!("AWS_SECRET_ACCESS_KEY= AWS_ACCESS_KEY_ID={akia} aws s3 ls\n"),
            "AWS_SESSION_TOKEN= aws sts get-caller-identity\n".to_string(),
            "export AWS_SECRET_ACCESS_KEY= # clear key\n".to_string(),
            // Round 4 H4: pasted non-secret command after interactive pulumi config set stays
            ": 1735480000:0;pulumi config set --secret db:pass\\\ngit status\n".to_string(),
            // Round 4 L3: concatenated `$VAR` / `file://` args in Rule C stay untouched
            "pulumi config set --secret db:pass \"$A\"-\"$B\"\n".to_string(),
            "aws secretsmanager create-secret --name prod/db --secret-string \"file://$HOME\"/secret.json\n"
                .to_string(),
            "export PULUMI_CONFIG_PASSPHRASE=\"$(security find-generic-password -s \"My App\" -w)\"\n"
                .to_string(),
            "export AWS_SESSION_TOKEN=\"$(jq -r \".Credentials.SessionToken\" creds.json)\"\n"
                .to_string(),
            "export AWS_SECRET_ACCESS_KEY=\"$A\"-\"$B\"\n".to_string(),
            "export AWS_SECRET_ACCESS_KEY=\"$DIR\"/key\n".to_string(),
            "unset AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN PULUMI_CONFIG_PASSPHRASE\n".to_string(),
            "env | grep PULUMI_CONFIG_PASSPHRASE\n".to_string(),
            "export PULUMI_CONFIG_PASSPHRASE_FILE=/etc/pulumi-pass\n".to_string(),
            "export AWS_SECRET_ACCESS_KEY=\"\" AWS_SESSION_TOKEN=''\n".to_string(),
            "grep \"AWS_SECRET_ACCESS_KEY=\" \"$HOME/.zsh_history\"\n".to_string(),
            "sh -c 'export AWS_SECRET_ACCESS_KEY=' 'arg2'\n".to_string(),
            "jq 'select(.SecretAccessKey == null)' creds.json\n".to_string(),
            "aws sts assume-role | jq '{AccessKeyId: .Credentials.AccessKeyId, SecretAccessKey: .Credentials.SecretAccessKey, SessionToken: .Credentials.SessionToken}'\n"
                .to_string(),
            "python3 -c 'def f(aws_secret_access_key: str): pass'\n".to_string(),
            "mytool --use-session-token=false\n".to_string(),
            "rg 'Creds::SecretAccessKey::new()' src/\n".to_string(),
            "pulumi config set db:password plainValue\n".to_string(),
            "pulumi config set --secret db:password\n".to_string(),
            "pulumi config set --secret db:password \"$DB_PASS\"\n".to_string(),
            "pulumi config set-all --secret \"a\"=\"$SECRET_VAR\"\n".to_string(),
            "echo \"$DB_PASS\" | pulumi config set --secret db:password\n".to_string(),
            "aws secretsmanager create-secret --name s --secret-string file://secret.json\n"
                .to_string(),
            "aws ssm put-parameter --name /prod/host --type String --value example.com\n"
                .to_string(),
            "grep -rhaE \"SECRET_ACCESS_KEY=['\\\"]?[A-Za-z0-9/+]{40}\" ~/.zsh_history ~/.zsh_sessions\n"
                .to_string(),
            "grep -E \"SECRET_ACCESS_KEY='[A-Za-z0-9/+]{40}'\" file\n".to_string(),
            "sed 's/SECRET_ACCESS_KEY=.*/SECRET_ACCESS_KEY=REDACTED/g' file\n".to_string(),
            format!("git show {sha}\n"),
            format!("export AWS_ACCESS_KEY_ID={akia}\n"),
            // Round 5 M3 & M7: pasted zsh empty exports and `$VAR` in outer double + inner single
            ": 1735480000:0;export AWS_SECRET_ACCESS_KEY=\\\nexport AWS_SESSION_TOKEN=\\\naws s3 ls\n"
                .to_string(),
            "aws ssm put-parameter --name /p --type SecureString \"--value='$DB_PASS'\"\n"
                .to_string(),
            "aws secretsmanager create-secret --name s \"--secret-string='$DB_PASS'\"\n"
                .to_string(),
            "pulumi config set-all --secret \"db:pass='$DB_PASS'\"\n".to_string(),
            "pulumi config set-all \"--secret=db:pass='$DB_PASS'\"\n".to_string(),
        ];

        for line in unchanged {
            let (out, count) = redact_str(&line);
            assert_eq!(out, line, "changed unexpectedly: {line:?}");
            assert_eq!(count, 0, "counted unexpectedly: {line:?}");
        }
    }

    #[test]
    fn linear_time_and_no_stack_overflow_on_adversarial_inputs() {
        let cases: [(&str, String, Option<usize>); 19] = [
            (
                "nested double-quote cmd-subst",
                format!("{}secret_access_key=x\n", "\"$(".repeat(50_000)),
                None,
            ),
            (
                "unclosed braced",
                format!("{}\n", "${session_token:-".repeat(30_000)),
                Some(0),
            ),
            (
                "balanced braced $x",
                format!(
                    "{}$x{}\n",
                    "${session_token:-".repeat(30_000),
                    "}".repeat(30_000)
                ),
                Some(0),
            ),
            // Round 4 H1.2: rejected balanced defaults with `.*`
            (
                "balanced braced .*",
                format!(
                    "{}{}\n",
                    "${session_token:-.*".repeat(20_000),
                    "}".repeat(20_000)
                ),
                Some(0),
            ),
            // Round 4 H1.3: rejected balanced `"$(...)"`
            (
                "balanced double cmd-subst",
                format!(
                    "{}{}\n",
                    "session_token=\"$(".repeat(20_000),
                    ")\"".repeat(20_000)
                ),
                Some(0),
            ),
            (
                "whitespace double cmd-subst",
                format!(
                    "echo '{}{}'\n",
                    "session_token \"$(".repeat(20_000),
                    ")\"".repeat(20_000)
                ),
                Some(0),
            ),
            // Round 4 H1.4: no-space rejected unquoted & concatenated `$`
            (
                "no-space unquoted $",
                format!("{}\n", "session_token=$".repeat(30_000)),
                Some(0),
            ),
            (
                "no-space concat $x",
                format!("{}\n", "session_token=\"$x\"".repeat(30_000)),
                Some(0),
            ),
            // Round 4 H1.1: repeated `aws ` and `pulumi config set ` words
            (
                "repeated aws",
                format!("{}\n", "aws ".repeat(30_000)),
                Some(0),
            ),
            (
                "repeated pulumi config set",
                format!("{}\n", "pulumi config set ".repeat(15_000)),
                Some(0),
            ),
            (
                "json array",
                format!("echo '[{}]'\n", "{\"session_token\":\"a\"},".repeat(10_000)),
                Some(10_000),
            ),
            (
                "quoted assigns",
                format!("cmd {}\n", "\"session_token=a\" ".repeat(10_000)),
                Some(10_000),
            ),
            // Round 5 H1–H6: all 6 remaining O(N^2) vectors fixed to O(N)
            (
                "unquoted $ with trailing backslash",
                format!("{}\\x\n", "session_token=$".repeat(50_000)),
                Some(0),
            ),
            (
                "unquoted backslash-w repeat",
                format!("{}\n", "session_token=\\w".repeat(50_000)),
                Some(0),
            ),
            (
                "nested braced double-quoted $x",
                format!(
                    "{}$x{}\n",
                    "${session_token:=\"".repeat(30_000),
                    "\"}".repeat(30_000)
                ),
                Some(0),
            ),
            (
                "nested double-quoted [$(...)",
                format!(
                    "{}{}\n",
                    "session_token=\"[$(".repeat(30_000),
                    ")\"".repeat(30_000)
                ),
                None,
            ),
            (
                "concat .* empty-quote repeat",
                format!("{}\n", "session_token=.*\"\"".repeat(30_000)),
                Some(0),
            ),
            (
                "whole-quoted assign prefix repeat",
                format!(
                    "\"{}{}\"\n",
                    "a".repeat(200_000),
                    "session_token=$".repeat(20_000)
                ),
                Some(0),
            ),
            (
                "aws configure set 3 positionals + flags",
                format!(
                    "aws configure set {} {}\n",
                    "a".repeat(200_000),
                    "-x ".repeat(30_000)
                ),
                Some(0),
            ),
        ];

        for (label, input, expected_count) in cases {
            let start = Instant::now();
            let (_, count) = redact(input.as_bytes());
            let elapsed = start.elapsed();
            if let Some(wanted) = expected_count {
                assert_eq!(count, wanted, "{label}");
            }
            assert!(
                elapsed < Duration::from_secs(2),
                "{label} too slow: {elapsed:?}"
            );
        }
    }

    #[test]
    fn preserves_non_utf8_bytes_and_missing_final_newline() {
        let key = gen_aws_key();
        let mut input = Vec::new();
        input.extend_from_slice(b": 1735480000:0;echo \x83\xa0; export AWS_SECRET_ACCESS_KEY=");
        input.extend_from_slice(key.as_bytes());
        input.extend_from_slice(b"\r\n: 1735480001:0;echo \xff");

        let mut expected = Vec::new();
        expected.extend_from_slice(b": 1735480000:0;echo \x83\xa0; export AWS_SECRET_ACCESS_KEY=REDACTED\r\n: 1735480001:0;echo \xff");

        let (out, count) = redact(&input);
        assert_eq!(out, expected);
        assert_eq!(count, 1);
        let (again, count2) = redact(&out);
        assert_eq!(again, out);
        assert_eq!(count2, 0);
    }

    #[test]
    fn plan_and_execute_rewrite_history_safely() {
        let root = fs::canonicalize(crate::tests::scratch("history-plan-exec")).unwrap();
        let home = root.join("home");
        let zdot = root.join("zdot");
        fs::create_dir_all(home.join(".zsh_sessions")).unwrap();
        fs::create_dir_all(home.join(".bash_sessions")).unwrap();
        fs::create_dir_all(&zdot).unwrap();

        let key = gen_aws_key();
        let pul = gen_pul(false);
        let v1 = gen_val(5);
        let v2 = gen_val(6);
        let zsh = home.join(".zsh_history");
        let bash = home.join(".bash_history");
        let s1 = home.join(".zsh_sessions/A.history");
        let s2 = home.join(".zsh_sessions/B.historynew");
        let clean = home.join(".zsh_sessions/C.history");
        let ignored = home.join(".zsh_sessions/D.session");
        let bs1 = home.join(".bash_sessions/E.history");
        let zhist = zdot.join(".zsh_history");
        let custom_hf = home.join(".custom_hist");

        fs::write(&zsh, format!("export AWS_SECRET_ACCESS_KEY={key}\n")).unwrap();
        fs::set_permissions(&zsh, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&bash, format!("PULUMI_ACCESS_TOKEN={pul}\n")).unwrap();
        fs::write(&s1, format!("pulumi config set --secret k {v1}\n")).unwrap();
        fs::write(&s2, format!("curl -H \"Authorization: token {pul}\"\n")).unwrap();
        fs::write(&clean, "ls -la\n").unwrap();
        fs::write(&ignored, format!("export AWS_SECRET_ACCESS_KEY={key}\n")).unwrap();
        fs::write(&bs1, format!("PULUMI_CONFIG_PASSPHRASE={v2}\n")).unwrap();
        fs::write(&zhist, format!("export AWS_SECRET_ACCESS_KEY={key}\n")).unwrap();
        fs::write(&custom_hf, format!("export AWS_SECRET_ACCESS_KEY={key}\n")).unwrap();

        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        OpenOptions::new()
            .write(true)
            .open(&clean)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let plan = plan_at(
            Some(&home),
            Some(zdot.as_os_str()),
            Some(custom_hf.as_os_str()),
            501,
        );
        assert_eq!(plan.warnings, 0);
        assert_eq!(plan.files.len(), 7);

        let mut outcome = crate::Outcome::default();
        execute_with_wait(&plan, &mut outcome, Duration::from_millis(50));
        assert!(outcome.history_failures.is_empty());
        assert_eq!(outcome.warnings, 0);
        assert_eq!(outcome.history_files, 7);
        assert_eq!(outcome.history_secrets, 7);

        assert_eq!(
            fs::symlink_metadata(&zsh).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert_eq!(
            crate::mtime(&fs::symlink_metadata(&clean).unwrap()),
            (1_700_000_000, 0)
        );
        assert!(fs::read_to_string(&ignored).unwrap().contains(&key));
        assert_eq!(
            fs::read_to_string(&zsh).unwrap(),
            "export AWS_SECRET_ACCESS_KEY=REDACTED\n"
        );
        assert_eq!(
            fs::read_to_string(&bash).unwrap(),
            "PULUMI_ACCESS_TOKEN=REDACTED\n"
        );
        assert_eq!(
            fs::read_to_string(&s1).unwrap(),
            "pulumi config set --secret k REDACTED\n"
        );
        assert_eq!(
            fs::read_to_string(&custom_hf).unwrap(),
            "export AWS_SECRET_ACCESS_KEY=REDACTED\n"
        );
        let again = plan_at(
            Some(&home),
            Some(zdot.as_os_str()),
            Some(custom_hf.as_os_str()),
            501,
        );
        assert!(!again.has_work());
        assert_eq!(again.warnings, 0);

        fs::write(&zsh, format!("export AWS_SECRET_ACCESS_KEY={key}\n")).unwrap();
        let dedup = plan_at(
            Some(&home),
            Some(home.as_os_str()),
            Some(zsh.as_os_str()),
            501,
        );
        assert_eq!(dedup.files.len(), 1);
        assert_eq!(dedup.warnings, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn skips_symlinks_trailing_slash_parent_swaps_and_recovers_dead_mclean_lock() {
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                resolve_macos_root_prefix(PathBuf::from("/tmp/mclean-hist")),
                PathBuf::from("/private/tmp/mclean-hist")
            );
            assert_eq!(
                resolve_macos_root_prefix(PathBuf::from("/var/folders/x")),
                PathBuf::from("/private/var/folders/x")
            );
        }
        let root = fs::canonicalize(crate::tests::scratch("history-guards")).unwrap();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let key = gen_aws_key();

        let target = root.join("real_hist");
        fs::write(&target, format!("export AWS_SECRET_ACCESS_KEY={key}\n")).unwrap();
        symlink(&target, home.join(".zsh_history")).unwrap();
        let plan = plan_at(Some(&home), None, None, 501);
        assert!(!plan.has_work());
        assert_eq!(plan.warnings, 1);
        assert!(fs::read_to_string(&target).unwrap().contains(&key));
        fs::remove_file(home.join(".zsh_history")).unwrap();

        let real_zdot = root.join("real_zdot");
        fs::create_dir_all(&real_zdot).unwrap();
        fs::write(
            real_zdot.join(".zsh_history"),
            format!("export AWS_SECRET_ACCESS_KEY={key}\n"),
        )
        .unwrap();
        symlink(&real_zdot, home.join("link_zdot")).unwrap();
        let trailing_slash = format!("{}/", home.join("link_zdot").display());
        let slash_plan = plan_at(Some(&home), Some(OsStr::new(&trailing_slash)), None, 501);
        assert!(!slash_plan.has_work());
        assert_eq!(slash_plan.warnings, 1);
        let trailing_dot = format!("{}/.", home.join("link_zdot").display());
        let dot_plan = plan_at(Some(&home), Some(OsStr::new(&trailing_dot)), None, 501);
        assert!(!dot_plan.has_work());
        assert_eq!(dot_plan.warnings, 1);

        let ext_real = root.join("ext_real");
        fs::create_dir_all(ext_real.join("sub")).unwrap();
        fs::write(
            ext_real.join("sub/.hist"),
            format!("export AWS_SECRET_ACCESS_KEY={key}\n"),
        )
        .unwrap();
        symlink(&ext_real, root.join("ext_sym")).unwrap();
        let ext_hf = root.join("ext_sym/sub/.hist");
        let ext_plan = plan_at(Some(&home), None, Some(ext_hf.as_os_str()), 501);
        assert!(!ext_plan.has_work());
        assert_eq!(ext_plan.warnings, 1);

        let sub_zdot = home.join("sub/zdot");
        fs::create_dir_all(&sub_zdot).unwrap();
        fs::write(
            sub_zdot.join(".zsh_history"),
            format!("export AWS_SECRET_ACCESS_KEY={key}\n"),
        )
        .unwrap();
        let sub_plan = plan_at(Some(&home), Some(sub_zdot.as_os_str()), None, 501);
        assert_eq!(sub_plan.files.len(), 1);
        let moved_sub = root.join("moved_sub");
        fs::rename(home.join("sub"), &moved_sub).unwrap();
        symlink(&moved_sub, home.join("sub")).unwrap();
        let mut outcome = crate::Outcome::default();
        execute_with_wait(&sub_plan, &mut outcome, Duration::from_millis(50));
        assert_eq!(outcome.skipped, 1);
        assert_eq!(outcome.history_files, 0);
        assert!(
            fs::read_to_string(moved_sub.join("zdot/.zsh_history"))
                .unwrap()
                .contains(&key)
        );
        assert!(!moved_sub.join("zdot/.zsh_history.LOCK").exists());
        fs::remove_file(home.join("sub")).unwrap();

        let zsh = home.join(".zsh_history");
        fs::write(&zsh, format!("export AWS_SECRET_ACCESS_KEY={key}\n")).unwrap();
        if fs::symlink_metadata(&zsh).unwrap().uid() != 0 {
            let root_plan = plan_at(Some(&home), None, None, 0);
            assert!(!root_plan.has_work());
            assert_eq!(root_plan.warnings, 1);
        }

        let plan = plan_at(Some(&home), None, None, 501);
        assert_eq!(plan.files.len(), 1);
        let lock = lock_path(&zsh);
        fs::write(&lock, "999 host\n").unwrap();
        let mut outcome = crate::Outcome::default();
        execute_with_wait(&plan, &mut outcome, Duration::from_millis(50));
        assert_eq!(outcome.history_files, 0);
        assert_eq!(outcome.warnings, 1);
        assert!(fs::read_to_string(&zsh).unwrap().contains(&key));
        fs::remove_file(&lock).unwrap();

        // Stale mclean .LOCK AND orphaned .LOCK.mclean-clean from dead PIDs both recover (L4)
        let sentinel = lock_clean_path(&lock);
        fs::write(&lock, "mclean 999999999\n").unwrap();
        fs::write(&sentinel, "mclean 999999998\n").unwrap();
        let mut outcome = crate::Outcome::default();
        execute_with_wait(&plan, &mut outcome, Duration::from_millis(50));
        assert_eq!(outcome.history_files, 1);
        assert_eq!(outcome.warnings, 0);
        assert_eq!(
            fs::read_to_string(&zsh).unwrap(),
            "export AWS_SECRET_ACCESS_KEY=REDACTED\n"
        );
        assert!(!lock.exists());
        assert!(!sentinel.exists());

        fs::write(&zsh, format!("export AWS_SECRET_ACCESS_KEY={key}\n")).unwrap();
        let hardlink = root.join("other_link");
        fs::hard_link(&zsh, &hardlink).unwrap();
        let hl_plan = plan_at(Some(&home), None, None, 501);
        let mut outcome = crate::Outcome::default();
        execute_with_wait(&hl_plan, &mut outcome, Duration::from_millis(50));
        assert_eq!(outcome.history_files, 1);
        assert_eq!(outcome.warnings, 1);
        assert_eq!(
            fs::read_to_string(&zsh).unwrap(),
            "export AWS_SECRET_ACCESS_KEY=REDACTED\n"
        );
        assert!(fs::read_to_string(&hardlink).unwrap().contains(&key));

        let _ = fs::remove_dir_all(&root);
    }
}
