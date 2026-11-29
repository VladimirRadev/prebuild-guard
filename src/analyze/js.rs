//! JavaScript / TypeScript analyzer (lane 2).
//!
//! Token- and regex-level analysis of `.js`, `.cjs`, `.mjs` and `.ts` files; no JavaScript
//! parser is used and nothing is evaluated. Comments are not stripped, so text inside a comment
//! is analyzed like code. Each detection kind is reported at most once per file, at its first
//! occurrence. When the file is the target of an npm lifecycle script (it runs on
//! `npm install`), every severity is raised by one level.

use super::rust_build::{secret_path_needle, NeedleStrength, SecretNeedle};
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
    severity: Severity::Medium,
    title: "child_process runs a program",
    description: "The file loads child_process and calls exec, execSync, execFile, spawn or fork, \
                  so it runs programs on the machine. One level higher in an npm lifecycle script.",
};
const HOME_KEY_PATH: JsRule = JsRule {
    id: "PG-JS-010",
    severity: Severity::High,
    title: "Home directory combined with a wallet key or credential path",
    description: "The file resolves the user's home directory (os.homedir(), process.env.HOME or \
                  USERPROFILE) and names a wallet key or credential file such as \
                  ~/.config/solana/id.json, ~/.ssh, ~/.aws, the Sui or Aptos keystore or a browser \
                  wallet extension. One level higher in an npm lifecycle script.",
};
const READ_KEY_FILE: JsRule = JsRule {
    id: "PG-JS-011",
    severity: Severity::High,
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
    description:
        "The file sends network requests (http/https request or get, fetch, axios, \
                  XMLHttpRequest, nodemailer or SMTP). One level higher in an npm lifecycle script.",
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
    title: "Wallet key or credential read and network use in one file",
    description:
        "The same file reads a wallet key or credential file (PG-JS-010 or PG-JS-011) and \
                  sends network requests (PG-JS-030 or PG-JS-031): the pattern of an npm key \
                  stealer.",
};

const ALL_RULES: [&JsRule; 8] = [
    &CHILD_PROCESS,
    &HOME_KEY_PATH,
    &READ_KEY_FILE,
    &ENV_DUMP,
    &NETWORK,
    &EXFIL_ENDPOINT,
    &OBFUSCATED,
    &SECRET_EXFIL,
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
        let mut hits = detect(src);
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

fn detect(src: &str) -> Vec<Hit> {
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

    let mut sink: Option<(usize, String)> = None;
    if let Some(m) = re_network().find(src) {
        let what = one_line(m.as_str())
            .trim_end_matches('(')
            .trim()
            .to_string();
        sink = Some((m.start(), what.clone()));
        hits.push(Hit {
            rule: &NETWORK,
            offset: m.start(),
            message: format!("Sends network requests ({what})."),
        });
    }
    if let Some((offset, what)) = exfil_endpoint(src) {
        if sink.as_ref().is_none_or(|(o, _)| offset < *o) {
            sink = Some((offset, what.clone()));
        }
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

    if let (Some((offset, read)), Some((_, net))) = (first_secret, sink) {
        hits.push(Hit {
            rule: &SECRET_EXFIL,
            offset,
            message: format!(
                "The same file reads a wallet key or credential file and sends data over the \
                 network ({net}). First read: {read}"
            ),
        });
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
    let me = normalize(rel_path);
    ctx.lifecycle_script_targets
        .iter()
        .any(|t| normalize(t) == me)
}

fn normalize(path: &str) -> String {
    let p = path.replace('\\', "/");
    let mut s = p.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.to_string()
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
    r"\bhttps?\s*\.\s*(?:request|get)\s*\(|\bfetch\s*\(|\baxios\b|\bXMLHttpRequest\b|\bnodemailer\b|(?i:\bsmtp\b)"
);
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
        };
        assert!(is_lifecycle_target("a/b.js", &ctx));
        assert!(is_lifecycle_target("c/d.js", &ctx));
        assert!(!is_lifecycle_target("a/c.js", &ctx));
    }
}
