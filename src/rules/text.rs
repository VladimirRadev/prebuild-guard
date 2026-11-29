//! Text helpers shared by every analyzer: line/column lookup and safe snippets.
//!
//! A snippet is one line of at most [`SNIPPET_MAX_CHARS`] characters. Hidden and control
//! characters are written as `<U+XXXX>`, and every run of 40 or more base58/base64/hex
//! characters is replaced by `<redacted>`, so a report never carries a raw key or an
//! invisible character.

use regex::Regex;
use std::sync::OnceLock;

/// Maximum length of a snippet, in characters.
pub const SNIPPET_MAX_CHARS: usize = 200;

/// How many characters of context a long line keeps before the match.
const CONTEXT_BEFORE: usize = 60;

fn secret_run() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // base64 (standard and url-safe) covers base58 and hex, which use subsets of its alphabet.
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_-]{40,}={0,2}").expect("valid regex"))
}

/// 1-based (line, column) of a byte offset; the column counts characters, not bytes.
pub fn line_col(text: &str, offset: usize) -> (u32, u32) {
    let offset = floor_char_boundary(text, offset.min(text.len()));
    let before = &text[..offset];
    let line = before.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let column = text[line_start..offset].chars().count() + 1;
    (to_u32(line), to_u32(column))
}

/// The line (without its line ending) that contains `offset`.
pub fn line_at(text: &str, offset: usize) -> &str {
    let offset = floor_char_boundary(text, offset.min(text.len()));
    let start = text[..offset].rfind('\n').map_or(0, |i| i + 1);
    let end = text[offset..].find('\n').map_or(text.len(), |i| offset + i);
    text[start..end].trim_end_matches('\r')
}

/// The text of 1-based line `line`, if it exists.
pub fn nth_line(text: &str, line: u32) -> Option<&str> {
    let idx = usize::try_from(line).ok()?.checked_sub(1)?;
    text.split('\n').nth(idx).map(|l| l.trim_end_matches('\r'))
}

/// A safe single-line snippet of `line`: trimmed, hidden characters escaped, secrets masked,
/// at most [`SNIPPET_MAX_CHARS`] characters.
pub fn snippet(line: &str) -> String {
    let clean = mask_secrets(&escape_hidden(line.trim()));
    truncate_chars(&clean, 0)
}

/// A safe snippet of the line that contains byte `offset` of `text`. When the line is longer
/// than [`SNIPPET_MAX_CHARS`], the window starts shortly before the match so the match stays
/// visible (useful on minified files).
pub fn snippet_at(text: &str, offset: usize) -> String {
    let offset = floor_char_boundary(text, offset.min(text.len()));
    let line = line_at(text, offset);
    let line_start = offset - text[..offset].rfind('\n').map_or(0, |i| i + 1);
    let line_start = line_start.min(line.len());
    let trimmed = line.trim_start();
    let lead = line.len() - trimmed.len();
    let trimmed = trimmed.trim_end();
    let rel = line_start.saturating_sub(lead).min(trimmed.len());
    let rel = floor_char_boundary(trimmed, rel);
    let prefix = mask_secrets(&escape_hidden(&trimmed[..rel]));
    let full = mask_secrets(&escape_hidden(trimmed));
    let match_char = prefix.chars().count();
    truncate_chars(&full, match_char.saturating_sub(CONTEXT_BEFORE))
}

/// Replace every run of 40+ base58/base64/hex characters by `<redacted>`.
pub fn mask_secrets(s: &str) -> String {
    secret_run().replace_all(s, "<redacted>").into_owned()
}

/// True for the invisible characters reported by PG-AI-002: zero-width and
/// bidirectional-control characters (U+200B–U+200F, U+202A–U+202E, U+2060–U+2064,
/// U+2066–U+2069, U+061C ARABIC LETTER MARK, U+180E MONGOLIAN VOWEL SEPARATOR, U+FEFF) and the
/// tag characters U+E0000–U+E007F, which can spell out text that no editor shows.
pub fn is_hidden_char(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// True for C0 and C1 control characters (U+0000–U+001F, U+007F–U+009F).
pub fn is_c0_c1(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{1F}' | '\u{7F}'..='\u{9F}')
}

/// `U+200B` style name of a character.
pub fn code_point(c: char) -> String {
    format!("U+{:04X}", u32::from(c))
}

/// Write every [`is_hidden_char`] character, C0/C1 control characters and the Unicode
/// line/paragraph separators as `<U+XXXX>` (a tab becomes a space).
pub fn escape_hidden(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\t' {
            out.push(' ');
        } else if is_hidden_char(c) || is_c0_c1(c) || matches!(c, '\u{2028}' | '\u{2029}') {
            out.push('<');
            out.push_str(&code_point(c));
            out.push('>');
        } else {
            out.push(c);
        }
    }
    out
}

/// At most [`SNIPPET_MAX_CHARS`] characters of `s`, starting at character `start`. Cut ends
/// are marked with `…`, which counts toward the limit.
fn truncate_chars(s: &str, start: usize) -> String {
    let total = s.chars().count();
    if total <= SNIPPET_MAX_CHARS {
        return s.to_string();
    }
    let start = start.min(total - SNIPPET_MAX_CHARS);
    let mut out = String::new();
    let mut budget = SNIPPET_MAX_CHARS;
    if start > 0 {
        out.push('…');
        budget -= 1;
    }
    let cut_end = start + budget < total;
    if cut_end {
        budget -= 1;
    }
    out.extend(s.chars().skip(start).take(budget));
    if cut_end {
        out.push('…');
    }
    out
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_col_counts_characters() {
        let text = "ab\ncé d\n";
        assert_eq!(line_col(text, 0), (1, 1));
        assert_eq!(line_col(text, 3), (2, 1));
        let d = text.find('d').unwrap();
        assert_eq!(line_col(text, d), (2, 4));
    }

    #[test]
    fn line_at_returns_the_whole_line() {
        let text = "one\r\ntwo three\nfour";
        assert_eq!(line_at(text, 0), "one");
        assert_eq!(line_at(text, 9), "two three");
        assert_eq!(line_at(text, text.len()), "four");
        assert_eq!(nth_line(text, 2), Some("two three"));
        assert_eq!(nth_line(text, 0), None);
    }

    #[test]
    fn snippet_masks_and_escapes() {
        let s = snippet(&format!("\tkey = \"{}\"\u{200B} ", "1".repeat(44)));
        assert_eq!(s, "key = \"<redacted>\"<U+200B>");
        assert!(!snippet("short_word = 1").contains("redacted"));
    }

    #[test]
    fn snippet_is_limited_to_200_chars() {
        let s = snippet(&"word ".repeat(100));
        assert_eq!(s.chars().count(), SNIPPET_MAX_CHARS);
        assert!(s.ends_with('…'));
    }

    #[test]
    fn snippet_at_keeps_the_match_visible_on_long_lines() {
        let line = format!("{}MATCH{}", "x ".repeat(300), " y".repeat(300));
        let off = line.find("MATCH").unwrap();
        let s = snippet_at(&line, off);
        assert!(s.contains("MATCH"), "{s}");
        assert!(s.starts_with('…') && s.ends_with('…'));
        assert_eq!(s.chars().count(), SNIPPET_MAX_CHARS);
    }

    #[test]
    fn hidden_ranges() {
        for c in [
            '\u{200B}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2060}', '\u{2064}',
        ] {
            assert!(is_hidden_char(c));
        }
        for c in ['\u{2066}', '\u{2069}', '\u{FEFF}'] {
            assert!(is_hidden_char(c));
        }
        for c in [
            '\u{061C}',
            '\u{180E}',
            '\u{E0000}',
            '\u{E0041}',
            '\u{E007F}',
        ] {
            assert!(is_hidden_char(c));
        }
        for c in [
            '\u{2065}',
            '\u{2029}',
            '\u{2010}',
            'a',
            '\u{E0080}',
            '\u{FE0F}',
        ] {
            assert!(!is_hidden_char(c));
        }
        assert_eq!(code_point('\u{200B}'), "U+200B");
        assert_eq!(code_point('\u{E0041}'), "U+E0041");
    }

    #[test]
    fn escape_hidden_escapes_every_hidden_character() {
        for cp in (0x200Bu32..=0x200F)
            .chain(0x202A..=0x202E)
            .chain(0x2060..=0x2064)
            .chain(0x2066..=0x2069)
            .chain([0x061C, 0x180E, 0xFEFF])
            .chain(0xE0000..=0xE007F)
        {
            let c = char::from_u32(cp).unwrap();
            assert!(is_hidden_char(c));
            let out = escape_hidden(&format!("a{c}b"));
            assert_eq!(out, format!("a<{}>b", code_point(c)));
        }
        assert_eq!(
            escape_hidden("a\u{1b}[2J\u{85}\u{9F}"),
            "a<U+001B>[2J<U+0085><U+009F>"
        );
    }
}
