//! JavaScript / TypeScript analyzer (lane 2).
//!
//! Token- and regex-level analysis of `.js`, `.cjs`, `.mjs` and `.ts` files; no JavaScript
//! parser is used and nothing is evaluated. Each detection kind is reported at most once per
//! file, at its first occurrence. When the file is the target of an npm lifecycle script (it
//! runs on `npm install`), every severity is raised by one level.
//!
//! Comments are ignored: before any detection, a small lexer replaces every comment with spaces
//! (line breaks kept, so offsets, lines and columns do not move). It knows strings, template
//! literals with nested `${..}`, and regex literals, so `'https://..'` and `/[/*]/` are not
//! comments. Whether a `/` starts a regex or divides is decided from the previous token. Where
//! that cannot be decided (a `/` after `}`, `++`, `--`, a postfix `!`, or `of` / `yield` /
//! `await`), or the text is malformed (an unterminated string or block comment, `<!--`, a
//! `-->` line), comment removal stops and the rest of the file is analyzed as it is, so a
//! crafted file cannot hide code inside a fake comment.

use super::rust_build::{normalize_rel_path, secret_path_needle, NeedleStrength, SecretNeedle};
use crate::model::{Analyzer, FileKind, Finding, Location, ScanContext, ScannedFile, Severity};
use crate::rules::{text, RuleMeta};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

pub struct JsAnalyzer;

const EXTENSIONS: [&str; 4] = [".js", ".cjs", ".mjs", ".ts"];

/// How far after an opening parenthesis the argument text of a call is collected.
const MAX_ARGS_BYTES: usize = 500;

/// `_0x....` identifiers needed before a file counts as obfuscated.
const MIN_OBFUSCATED_IDENTS: usize = 20;

struct JsRule {
    id: &'static str,
    severity: Severity,
    title: &'static str,
    description: &'static str,
}

const CHILD_PROCESS: JsRule = JsRule {
    id: "PG-JS-001",
    severity: Severity::Low,
    title: "child_process runs a program",
    description: "The file loads child_process and calls exec, execSync, execFile, spawn or fork, \
                  so it runs programs on the machine. One level higher in an npm lifecycle script.",
};
const HOME_KEY_PATH: JsRule = JsRule {
    id: "PG-JS-010",
    severity: Severity::Medium,
    title: "Home directory combined with a wallet key or credential path",
    description: "The file resolves the user's home directory (os.homedir(), process.env.HOME or \
                  USERPROFILE) and names a wallet key or credential file such as \
                  ~/.config/solana/id.json, ~/.ssh, ~/.aws, the Sui or Aptos keystore or a browser \
                  wallet extension. One level higher in an npm lifecycle script.",
};
const READ_KEY_FILE: JsRule = JsRule {
    id: "PG-JS-011",
    severity: Severity::Medium,
    title: "Wallet key or credential file read",
    description: "readFileSync, readFile or createReadStream is called with a wallet key or \
                  credential path (id.json, .env, .ssh, .aws, keystores, Config.toml) in its \
                  arguments. One level higher in an npm lifecycle script.",
};
const ENV_DUMP: JsRule = JsRule {
    id: "PG-JS-020",
    severity: Severity::Medium,
    title: "Whole environment serialized",
    description: "JSON.stringify(process.env), Object.keys/entries/values(process.env) collect \
                  every environment variable, including tokens and keys. One level higher in an \
                  npm lifecycle script.",
};
const NETWORK: JsRule = JsRule {
    id: "PG-JS-030",
    severity: Severity::Low,
    title: "Network request",
    description: "The file sends network requests (http/https request or get, fetch, axios, \
                  XMLHttpRequest, a Solana RPC `new Connection(`, nodemailer or SMTP). One level \
                  higher in an npm lifecycle script.",
};
const EXFIL_ENDPOINT: JsRule = JsRule {
    id: "PG-JS-031",
    severity: Severity::High,
    title: "Exfiltration endpoint",
    description:
        "The file names a Telegram bot API or Discord webhook URL, or builds a DNS lookup \
                  name by concatenation (DNS exfiltration). One level higher in an npm lifecycle \
                  script.",
};
const OBFUSCATED: JsRule = JsRule {
    id: "PG-JS-040",
    severity: Severity::Medium,
    title: "Obfuscated JavaScript",
    description: "Obfuscator markers: 20 or more _0x.... identifiers, a run of 20 or more \\x.. \
                  escapes, or chained / long String.fromCharCode calls. One level higher in an npm \
                  lifecycle script.",
};
const SECRET_EXFIL: JsRule = JsRule {
    id: "PG-JS-100",
    severity: Severity::Critical,
    title: "Wallet key or credential read and exfiltration in one file",
    description: "The same file reads a wallet key or credential file (PG-JS-010 or PG-JS-011) \
                  and either has an exfiltration channel (a Telegram bot or Discord webhook URL, \
                  nodemailer or SMTP, a DNS lookup of a concatenated name) or, in an npm \
                  lifecycle script, sends any network request: the pattern of an npm key stealer.",
};
const SECRET_NETWORK: JsRule = JsRule {
    id: "PG-JS-101",
    severity: Severity::Medium,
    title: "Wallet key or credential path and network use in one file",
    description: "A file that npm lifecycle scripts do not run reads or names a wallet key or \
                  credential file (PG-JS-010 or PG-JS-011) and sends ordinary network requests \
                  (fetch, axios, http/https, a Solana RPC Connection). Solana CLIs and scripts \
                  do this; check that the key bytes never reach a request.",
};

const ALL_RULES: [&JsRule; 9] = [
    &CHILD_PROCESS,
    &HOME_KEY_PATH,
    &READ_KEY_FILE,
    &ENV_DUMP,
    &NETWORK,
    &EXFIL_ENDPOINT,
    &OBFUSCATED,
    &SECRET_EXFIL,
    &SECRET_NETWORK,
];

/// Metadata of the rules this analyzer reports (for `prebuild-guard rules` and SARIF).
pub fn rules() -> Vec<RuleMeta> {
    ALL_RULES
        .iter()
        .map(|r| RuleMeta::new(r.id, r.severity, r.title, r.description))
        .collect()
}

impl Analyzer for JsAnalyzer {
    fn id(&self) -> &'static str {
        "js"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        file.text.is_some()
            && (matches!(file.kind, FileKind::JavaScript | FileKind::TypeScript)
                || EXTENSIONS.iter().any(|ext| file.rel_path.ends_with(ext)))
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        let Some(src) = file.text else {
            return Vec::new();
        };
        let lifecycle = is_lifecycle_target(file.rel_path, ctx);
        // Detections run on the code without comments; its byte offsets equal those of `src`,
        // so positions and snippets are taken from the original text.
        let code = strip_comments(src);
        let mut hits = detect(&code, lifecycle);
        hits.sort_by_key(|h| (h.offset, h.rule.id));
        hits.into_iter()
            .map(|hit| {
                let (line, column) = text::line_col(src, hit.offset);
                let mut severity = hit.rule.severity;
                let mut message = hit.message;
                if lifecycle {
                    severity = raise(severity);
                    message.push_str(
                        " This file is run by an npm lifecycle script (preinstall, install, \
                         postinstall or prepare), so it runs on `npm install`.",
                    );
                }
                Finding {
                    rule_id: hit.rule.id.to_string(),
                    severity,
                    title: hit.rule.title.to_string(),
                    message,
                    location: Location {
                        path: file.rel_path.to_string(),
                        line: Some(line),
                        column: Some(column),
                    },
                    snippet: Some(text::snippet_at(src, hit.offset)),
                    origin: ctx.origin.clone(),
                }
            })
            .collect()
    }
}

struct Hit {
    rule: &'static JsRule,
    offset: usize,
    message: String,
}

/// A string literal that names a wallet key or credential path.
struct KeyLiteral {
    offset: usize,
    needle: SecretNeedle,
}

fn detect(src: &str, lifecycle: bool) -> Vec<Hit> {
    let mut hits = Vec::new();

    if re_child_process_import().is_match(src) {
        if let Some(c) = re_child_process_call().captures(src) {
            let call = c.get(0).expect("whole match");
            hits.push(Hit {
                rule: &CHILD_PROCESS,
                offset: call.start(),
                message: format!(
                    "Loads child_process and calls {}(), which runs a program on this machine.",
                    &c[1]
                ),
            });
        }
    }

    let secret = home_key_path(src).into_iter().chain(read_key_file(src));
    let secret: Vec<Hit> = secret.collect();
    let first_secret = secret.iter().map(|h| (h.offset, h.message.clone())).min();
    hits.extend(secret);

    if let Some(m) = re_env_dump().find(src) {
        hits.push(Hit {
            rule: &ENV_DUMP,
            offset: m.start(),
            message: format!(
                "Serializes the whole environment ({}), which includes every token and key in it.",
                one_line(m.as_str())
            ),
        });
    }

    let mut network: Option<String> = None;
    if let Some(m) = re_network().find(src) {
        let what = one_line(m.as_str())
            .trim_end_matches('(')
            .trim()
            .to_string();
        network = Some(what.clone());
        hits.push(Hit {
            rule: &NETWORK,
            offset: m.start(),
            message: format!("Sends network requests ({what})."),
        });
    }
    let endpoint = exfil_endpoint(src);
    if let Some((offset, what)) = endpoint.clone() {
        hits.push(Hit {
            rule: &EXFIL_ENDPOINT,
            offset,
            message: format!(
                "Contains {what}, a channel commonly used to send stolen data out of a machine."
            ),
        });
    }

    if let Some(hit) = obfuscation(src) {
        hits.push(hit);
    }

    if let Some((offset, read)) = first_secret {
        let mail = re_mail()
            .find(src)
            .map(|m| (m.start(), format!("a mail transport ({})", m.as_str())));
        let channel = [endpoint, mail]
            .into_iter()
            .flatten()
            .min_by_key(|(o, _)| *o);
        let combo = match (channel, network) {
            (Some((_, how)), _) => Some((
                &SECRET_EXFIL,
                format!(
                    "The same file reads a wallet key or credential file and has an \
                     exfiltration channel: {how}. First read: {read}"
                ),
            )),
            (None, Some(net)) if lifecycle => Some((
                &SECRET_EXFIL,
                format!(
                    "The same file reads a wallet key or credential file and sends network \
                     requests ({net}) while it runs on `npm install`. First read: {read}"
                ),
            )),
            (None, Some(net)) => Some((
                &SECRET_NETWORK,
                format!(
                    "The same file reads or names a wallet key or credential file and sends \
                     ordinary network requests ({net}). Solana CLIs and scripts do this; check \
                     that the key bytes never reach a request. First read: {read}"
                ),
            )),
            (None, None) => None,
        };
        if let Some((rule, message)) = combo {
            hits.push(Hit {
                rule,
                offset,
                message,
            });
        }
    }
    hits
}

/// PG-JS-010: a home-directory reference plus a key-path literal. A strong path counts anywhere
/// in the file; a weak one (`.env`, `Config.toml`, `keystore`) only on a line that also
/// references the home directory.
fn home_key_path(src: &str) -> Option<Hit> {
    let home_lines: HashSet<u32> = re_home()
        .find_iter(src)
        .map(|m| text::line_col(src, m.start()).0)
        .collect();
    if home_lines.is_empty() {
        return None;
    }
    let literals = key_literals(src);
    let chosen = literals
        .iter()
        .find(|l| l.needle.strength == NeedleStrength::Strong)
        .or_else(|| {
            literals
                .iter()
                .find(|l| home_lines.contains(&text::line_col(src, l.offset).0))
        })?;
    Some(Hit {
        rule: &HOME_KEY_PATH,
        offset: chosen.offset,
        message: format!(
            "Resolves the user's home directory and names {}, a wallet key or credential file.",
            chosen.needle.label
        ),
    })
}

/// PG-JS-011: a file-read call whose arguments contain a key-path literal.
fn read_key_file(src: &str) -> Option<Hit> {
    for c in re_read_call().captures_iter(src) {
        let call = c.get(0).expect("whole match");
        let args = call_args(src, call.end() - 1);
        let found = re_string()
            .find_iter(args)
            .find_map(|lit| secret_path_needle(&literal_value(lit.as_str())));
        if let Some(needle) = found {
            return Some(Hit {
                rule: &READ_KEY_FILE,
                offset: call.start(),
                message: format!("Reads {} with {}().", needle.label, &c[1]),
            });
        }
    }
    None
}

/// Every string literal that names a key path, plus `'.config', 'solana'` written as two
/// path components.
fn key_literals(src: &str) -> Vec<KeyLiteral> {
    let mut out: Vec<KeyLiteral> = re_string()
        .find_iter(src)
        .filter_map(|m| {
            secret_path_needle(&literal_value(m.as_str())).map(|needle| KeyLiteral {
                offset: m.start(),
                needle,
            })
        })
        .collect();
    out.extend(re_split_solana_path().find_iter(src).map(|m| KeyLiteral {
        offset: m.start(),
        needle: SecretNeedle {
            label: "the Solana CLI keypair directory (.config/solana)",
            strength: NeedleStrength::Strong,
        },
    }));
    out.sort_by_key(|l| l.offset);
    out
}

/// PG-JS-031: Telegram / Discord webhook URLs, or a DNS lookup of a concatenated name.
fn exfil_endpoint(src: &str) -> Option<(usize, String)> {
    let url = re_exfil_url()
        .find(src)
        .map(|m| (m.start(), format!("the endpoint {}", m.as_str())));
    let dns = re_dns_call().find_iter(src).find_map(|m| {
        let args = call_args(src, m.end() - 1);
        (args.contains('+') || args.contains("${")).then(|| {
            (
                m.start(),
                format!(
                    "a DNS query ({}) whose host name is built by concatenation",
                    one_line(m.as_str()).trim_end_matches('(')
                ),
            )
        })
    });
    [url, dns].into_iter().flatten().min_by_key(|(o, _)| *o)
}

/// PG-JS-040: obfuscator markers.
fn obfuscation(src: &str) -> Option<Hit> {
    let mut markers: Vec<(usize, &str)> = Vec::new();
    let idents: Vec<_> = re_obf_ident().find_iter(src).collect();
    if idents.len() >= MIN_OBFUSCATED_IDENTS {
        markers.push((idents[0].start(), "_0x.... identifiers"));
    }
    if let Some(m) = re_hex_escapes().find(src) {
        markers.push((m.start(), "a long run of \\x.. escapes"));
    }
    let fcc = [re_fcc_chain().find(src), re_fcc_args().find(src)]
        .into_iter()
        .flatten()
        .map(|m| m.start())
        .min();
    if let Some(offset) = fcc {
        markers.push((offset, "String.fromCharCode chains"));
    }
    let offset = markers.iter().map(|(o, _)| *o).min()?;
    let names: Vec<&str> = markers.iter().map(|(_, n)| *n).collect();
    Some(Hit {
        rule: &OBFUSCATED,
        offset,
        message: format!(
            "Obfuscator markers: {}. Obfuscated code hides what it does from review.",
            names.join(", ")
        ),
    })
}

// ---------------------------------------------------------------------------------------------
// Comment removal
// ---------------------------------------------------------------------------------------------

/// What the previous token says about a following `/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prev {
    /// Start of the text, an operator, `(`, `[`, `{`, `,`, `;`: a `/` starts a regex.
    Operator,
    /// An identifier, number, string, template, regex, `)` or `]`: a `/` divides.
    Operand,
    /// A keyword after which an expression starts (`return`, `typeof`, `else`, ...), or the
    /// `)` of `if (..)`, `while (..)`, `for (..)`, `with (..)`: a `/` starts a regex.
    ExpressionStart,
    /// `}`, `++`, `--`, a postfix `!`, `of`, `yield`, `await`: a `/` could be either.
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Brace {
    Block,
    /// The `${` of a template literal.
    Substitution,
}

/// Keywords after which a `/` starts a regex literal.
const EXPRESSION_KEYWORDS: [&str; 11] = [
    "return",
    "typeof",
    "instanceof",
    "in",
    "new",
    "delete",
    "void",
    "throw",
    "case",
    "do",
    "else",
];

/// Words that are keywords in some places and identifiers in others.
const CONTEXTUAL_KEYWORDS: [&str; 3] = ["of", "yield", "await"];

/// Keywords whose parenthesized condition may be followed by a regex statement.
const CONTROL_KEYWORDS: [&str; 4] = ["if", "while", "for", "with"];

/// A copy of `src` in which every comment is replaced by spaces (line breaks kept), so every
/// byte offset, line and column stays the same. See the module documentation for the cases in
/// which removal stops.
fn strip_comments(src: &str) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = b.to_vec();
    let mut prev = Prev::Operator;
    let mut prev_control_keyword = false;
    let mut after_dot = false;
    let mut parens: Vec<bool> = Vec::new();
    let mut braces: Vec<Brace> = Vec::new();
    let mut i = 0;

    if src.starts_with("#!") {
        let end = line_end(b, 0);
        blank(&mut out, 0, end);
        i = end;
    }

    // `continue 'scan` keeps the dot / keyword state of the token just read; every other
    // token clears it at the end of the loop body.
    'scan: while i < n {
        let c = b[i];
        let mut dot = false;
        let mut control = false;
        if let Some(len) = space_len(src, i) {
            i += len;
            continue 'scan;
        }
        match c {
            b'/' => match b.get(i + 1) {
                Some(b'/') => {
                    let end = line_end(b, i);
                    blank(&mut out, i, end);
                    i = end;
                    continue 'scan;
                }
                Some(b'*') => match find(b, i + 2, b"*/") {
                    Some(e) => {
                        blank(&mut out, i, e + 2);
                        i = e + 2;
                        continue 'scan;
                    }
                    None => break 'scan,
                },
                _ => {
                    let regex = match prev {
                        Prev::Operator | Prev::ExpressionStart => true,
                        Prev::Operand => false,
                        Prev::Ambiguous => break 'scan,
                    };
                    // A regex literal ends on its line; without an end it is a division.
                    match regex.then(|| regex_end(src, i)).flatten() {
                        Some(end) => {
                            i = end;
                            prev = Prev::Operand;
                        }
                        None => {
                            i += 1;
                            prev = Prev::Operator;
                        }
                    }
                }
            },
            b'\'' | b'"' => match string_end(b, i) {
                Some(end) => {
                    i = end;
                    prev = Prev::Operand;
                }
                None => break 'scan,
            },
            b'`' => match template_end(b, i + 1) {
                Some((end, true)) => {
                    i = end;
                    prev = Prev::Operand;
                }
                Some((end, false)) => {
                    braces.push(Brace::Substitution);
                    i = end;
                    prev = Prev::Operator;
                }
                None => break 'scan,
            },
            b'{' => {
                braces.push(Brace::Block);
                i += 1;
                prev = Prev::Operator;
            }
            b'}' => match braces.pop() {
                Some(Brace::Substitution) => match template_end(b, i + 1) {
                    Some((end, true)) => {
                        i = end;
                        prev = Prev::Operand;
                    }
                    Some((end, false)) => {
                        braces.push(Brace::Substitution);
                        i = end;
                        prev = Prev::Operator;
                    }
                    None => break 'scan,
                },
                _ => {
                    i += 1;
                    prev = Prev::Ambiguous;
                }
            },
            b'(' => {
                parens.push(prev_control_keyword);
                i += 1;
                prev = Prev::Operator;
            }
            b')' => {
                i += 1;
                prev = if parens.pop().unwrap_or(false) {
                    Prev::ExpressionStart
                } else {
                    Prev::Operand
                };
            }
            b']' => {
                i += 1;
                prev = Prev::Operand;
            }
            b'<' if b[i..].starts_with(b"<!--") => break 'scan,
            b'-' if b[i..].starts_with(b"-->") && only_space_before(&out, i) => break 'scan,
            b'+' | b'-' if b.get(i + 1) == Some(&c) => {
                i += 2;
                prev = Prev::Ambiguous;
            }
            b'!' => {
                i += 1;
                prev = if matches!(prev, Prev::Operand | Prev::Ambiguous) {
                    Prev::Ambiguous
                } else {
                    Prev::Operator
                };
            }
            b'.' if !b.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                i += 1;
                prev = Prev::Operator;
                dot = true;
            }
            _ if c.is_ascii_digit() || c == b'.' => {
                i = number_end(b, i + 1);
                prev = Prev::Operand;
            }
            _ if is_word_byte(c) || c == b'#' => {
                let end = word_end(src, i + 1);
                let word = &src[i..end];
                i = end;
                prev = if after_dot {
                    Prev::Operand
                } else if EXPRESSION_KEYWORDS.contains(&word) {
                    Prev::ExpressionStart
                } else if CONTEXTUAL_KEYWORDS.contains(&word) {
                    Prev::Ambiguous
                } else {
                    Prev::Operand
                };
                control = !after_dot && CONTROL_KEYWORDS.contains(&word);
            }
            _ => {
                i += 1;
                prev = Prev::Operator;
            }
        }
        after_dot = dot;
        prev_control_keyword = control;
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

/// Replace `out[from..to]` by spaces, keeping line breaks.
fn blank(out: &mut [u8], from: usize, to: usize) {
    for byte in &mut out[from..to] {
        if *byte != b'\n' && *byte != b'\r' {
            *byte = b' ';
        }
    }
}

/// Whether a JavaScript line terminator starts at `i`: LF, CR, U+2028 or U+2029.
fn is_line_terminator(b: &[u8], i: usize) -> bool {
    matches!(b[i], b'\n' | b'\r') || matches!(b.get(i..i + 3), Some([0xE2, 0x80, 0xA8 | 0xA9]))
}

/// The offset of the line terminator that ends the line containing `i` (or the text length).
fn line_end(b: &[u8], i: usize) -> usize {
    (i..b.len())
        .find(|&j| is_line_terminator(b, j))
        .unwrap_or(b.len())
}

fn find(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    b.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// Whether only spaces and tabs (and removed comments) precede offset `i` on its line.
fn only_space_before(out: &[u8], i: usize) -> bool {
    out[..i]
        .iter()
        .rev()
        .take_while(|&&c| c != b'\n' && c != b'\r')
        .all(|&c| c == b' ' || c == b'\t')
}

/// The byte length of the whitespace or line terminator at `i`, if there is one. Unicode white
/// space (no-break space, U+2028, the byte order mark, ...) counts, as it does for JavaScript.
fn space_len(src: &str, i: usize) -> Option<usize> {
    let b = src.as_bytes();
    match b[i] {
        b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => Some(1),
        c if c >= 0x80 => src
            .get(i..)?
            .chars()
            .next()
            .filter(|ch| ch.is_whitespace() || *ch == '\u{feff}')
            .map(char::len_utf8),
        _ => None,
    }
}

/// Identifier bytes; non-ASCII bytes count (Unicode identifiers) unless they are white space.
fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c == b'\\' || c >= 0x80
}

/// The end of the identifier (or regex flags) that continues at `i`.
fn word_end(src: &str, mut i: usize) -> usize {
    let b = src.as_bytes();
    while i < b.len() && is_word_byte(b[i]) && space_len(src, i).is_none() {
        i += 1;
    }
    i
}

/// The end of the number literal that continues at `i` (`1.5e3`, `0xff`, `1_000n`).
fn number_end(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
        i += 1;
    }
    i
}

/// The end of the string literal opening at `i`; None when the line ends first.
fn string_end(b: &[u8], i: usize) -> Option<usize> {
    let quote = b[i];
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            // An escape; `\` + CRLF continues the string on the next line.
            b'\\' if b.get(j + 1..j + 3) == Some(b"\r\n") => j += 3,
            b'\\' => j += 2,
            c if c == quote => return Some(j + 1),
            b'\n' | b'\r' => return None,
            _ => j += 1,
        }
    }
    None
}

/// Scan template text from `j`: Some((end, true)) after the closing backtick, Some((end, false))
/// after a `${`, None at the end of the text.
fn template_end(b: &[u8], mut j: usize) -> Option<(usize, bool)> {
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'`' => return Some((j + 1, true)),
            b'$' if b.get(j + 1) == Some(&b'{') => return Some((j + 2, false)),
            _ => j += 1,
        }
    }
    None
}

/// The end of the regex literal opening at `i` (after its flags); None when the line ends first.
fn regex_end(src: &str, i: usize) -> Option<usize> {
    let b = src.as_bytes();
    let mut j = i + 1;
    let mut in_class = false;
    while j < b.len() {
        if is_line_terminator(b, j) {
            return None;
        }
        match b[j] {
            b'\\' => {
                if j + 1 < b.len() && is_line_terminator(b, j + 1) {
                    return None;
                }
                j += 2;
                continue;
            }
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => return Some(word_end(src, j + 1)),
            _ => {}
        }
        j += 1;
    }
    None
}

/// The text between the parenthesis at byte `open` and its matching closing parenthesis, at
/// most [`MAX_ARGS_BYTES`] long.
fn call_args(src: &str, open: usize) -> &str {
    let start = open + 1;
    let limit = floor_boundary(src, (start + MAX_ARGS_BYTES).min(src.len()));
    let mut depth = 1usize;
    for (i, b) in src.as_bytes()[start..limit].iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return &src[start..start + i];
                }
            }
            _ => {}
        }
    }
    &src[start..limit]
}

/// The value of a quoted literal: quotes removed and `\\` / `\/` unescaped.
fn literal_value(lit: &str) -> String {
    let inner = lit.get(1..lit.len().saturating_sub(1)).unwrap_or("");
    inner.replace("\\\\", "\\").replace("\\/", "/")
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn floor_boundary(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn is_lifecycle_target(rel_path: &str, ctx: &ScanContext) -> bool {
    let me = normalize_rel_path(rel_path);
    ctx.lifecycle_script_targets
        .iter()
        .any(|t| normalize_rel_path(t) == me)
}

fn raise(s: Severity) -> Severity {
    match s {
        Severity::Info => Severity::Low,
        Severity::Low => Severity::Medium,
        Severity::Medium => Severity::High,
        Severity::High | Severity::Critical => Severity::Critical,
    }
}

macro_rules! cached_regex {
    ($name:ident, $pattern:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pattern).expect("valid built-in regex"))
        }
    };
}

cached_regex!(
    re_child_process_import,
    r#"(?:\brequire\s*\(\s*|\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)['"`](?:node:)?child_process['"`]"#
);
cached_regex!(
    re_child_process_call,
    r"\b(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\("
);
cached_regex!(
    re_string,
    r#"'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`"#
);
cached_regex!(
    re_split_solana_path,
    r#"\.config['"`]\s*,\s*['"`]solana['"`]"#
);
cached_regex!(
    re_home,
    r#"\bhomedir\s*\(\s*\)|\bprocess\s*\.\s*env\s*(?:\.\s*(?:HOME|USERPROFILE|APPDATA|LOCALAPPDATA)\b|\[\s*['"`](?:HOME|USERPROFILE|APPDATA|LOCALAPPDATA)['"`]\s*\])"#
);
cached_regex!(
    re_read_call,
    r"\b(readFileSync|readFile|createReadStream|readJsonSync|readJson)\s*\("
);
cached_regex!(
    re_env_dump,
    r"\bJSON\s*\.\s*stringify\s*\(\s*process\s*\.\s*env\s*[,)]|\bObject\s*\.\s*(?:keys|entries|values)\s*\(\s*process\s*\.\s*env\s*\)"
);
cached_regex!(
    re_network,
    r"\bhttps?\s*\.\s*(?:request|get)\s*\(|\bfetch\s*\(|\baxios\b|\bXMLHttpRequest\b|\bnew\s+Connection\s*\(|\bnodemailer\b|(?i:\bsmtp\b)"
);
cached_regex!(re_mail, r"\bnodemailer\b|(?i:\bsmtp\b)");
cached_regex!(
    re_exfil_url,
    r"(?i)api\.telegram\.org|discord(?:app)?\.com/api/webhooks"
);
cached_regex!(
    re_dns_call,
    r"\bdns\s*\.\s*(?:promises\s*\.\s*)?(?:resolve[0-9A-Za-z]*|lookup)\s*\("
);
cached_regex!(re_obf_ident, r"\b_0x[0-9a-fA-F]{4,}\b");
cached_regex!(re_hex_escapes, r"(?:\\x[0-9a-fA-F]{2}){20,}");
cached_regex!(
    re_fcc_chain,
    r"(?:String\s*\.\s*fromCharCode\s*\([^()]*\)\s*\+\s*){3,}String\s*\.\s*fromCharCode"
);
cached_regex!(
    re_fcc_args,
    r"String\s*\.\s*fromCharCode\s*\(\s*(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\s*,\s*(?:0[xX][0-9a-fA-F]+|[0-9]+)){7,}"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_args_stops_at_the_matching_parenthesis() {
        let src = "f(a(b), 'c') + g(x)";
        assert_eq!(call_args(src, 1), "a(b), 'c'");
        let long = format!("f({}", "x".repeat(MAX_ARGS_BYTES + 50));
        assert_eq!(call_args(&long, 1).len(), MAX_ARGS_BYTES);
        let multibyte = format!("f({}", "é".repeat(MAX_ARGS_BYTES));
        assert!(call_args(&multibyte, 1).len() <= MAX_ARGS_BYTES);
    }

    #[test]
    fn comments_become_spaces_and_offsets_stay() {
        let src = "a /* é\n */ b // c\r\nd = '//' + `/*${x}*/` + /\\/*/;";
        let out = strip_comments(src);
        assert_eq!(out.len(), src.len());
        // `/* é` is five bytes (é is two), so `a ` is followed by five spaces.
        assert_eq!(
            out,
            "a      \n    b     \r\nd = '//' + `/*${x}*/` + /\\/*/;"
        );
        assert_eq!(
            strip_comments("#!/usr/bin/env node\nx"),
            "                   \nx"
        );
        // Removal stops at an ambiguous slash; the rest stays as it is.
        let ambiguous = "f() {} /x/ // kept";
        assert_eq!(strip_comments(ambiguous), ambiguous);
    }

    #[test]
    fn literal_values_are_unquoted_and_unescaped() {
        assert_eq!(literal_value("'a\\\\b'"), "a\\b");
        assert_eq!(literal_value("\"x\\/y\""), "x/y");
        assert_eq!(literal_value("`t`"), "t");
    }

    #[test]
    fn severities_rise_by_one_level() {
        assert_eq!(raise(Severity::Info), Severity::Low);
        assert_eq!(raise(Severity::Medium), Severity::High);
        assert_eq!(raise(Severity::Critical), Severity::Critical);
    }

    #[test]
    fn lifecycle_paths_are_normalized() {
        let ctx = ScanContext {
            root: ".".into(),
            origin: crate::model::Origin::Repository,
            proc_macro_dirs: Vec::new(),
            lifecycle_script_targets: vec!["./a/b.js".into(), "c\\d.js".into()],
            build_time_files: Vec::new(),
        };
        assert!(is_lifecycle_target("a/b.js", &ctx));
        assert!(is_lifecycle_target("c/d.js", &ctx));
        assert!(!is_lifecycle_target("a/c.js", &ctx));
    }
}
