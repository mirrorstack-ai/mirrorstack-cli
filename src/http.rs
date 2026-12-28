//! Shared reqwest Client builder. Centralizes the User-Agent string so
//! every outbound request labels itself as the CLI — the platform's
//! session list (and any audit log) can then render "MirrorStack CLI"
//! instead of falling through to a generic browser-UA parser.

use std::io::{self, Read};
use std::time::Duration;

use reqwest::blocking::{Client, ClientBuilder, Response};

/// Cap on response bodies we'll deserialize. The platform's success
/// payloads are sub-1 KB; 64 KiB is generous slack for error envelopes
/// and protects against a hostile endpoint trying to OOM the CLI.
const MAX_RESPONSE_BYTES: u64 = 64 * 1024;

/// User-Agent shape: `mirrorstack-cli/<version> (<os>; <arch>)`.
/// Mirrors the convention of curl, gh CLI, brew, etc.
fn user_agent() -> String {
    format!(
        "mirrorstack-cli/{} ({}; {})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
}

/// Construct a reqwest blocking Client with the CLI's User-Agent and a
/// caller-supplied timeout. Use this everywhere we make HTTP calls so
/// the UA stays consistent.
pub fn client(timeout: Duration) -> reqwest::Result<Client> {
    builder(timeout).build()
}

/// Same as [`client`] but returns the builder so callers can layer on
/// additional config before `.build()`. Currently unused — exposed so
/// the seam is obvious for future commands.
pub fn builder(timeout: Duration) -> ClientBuilder {
    Client::builder().timeout(timeout).user_agent(user_agent())
}

/// Server text without control characters; newlines and tabs stay.
pub fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

/// The first `chars` characters of server text, made printable. Counts
/// characters: a byte position can fall inside one.
pub fn printable_start(text: &str, chars: usize) -> String {
    printable(&text.chars().take(chars).collect::<String>())
}

/// Pretty JSON for the terminal. `serde_json` escapes only what is below
/// U+0020; the control characters from U+007F to U+009F are escaped here. They
/// occur only inside strings, so the result is the same JSON.
pub fn printable_json<T: serde::Serialize>(value: &T) -> serde_json::Result<String> {
    let json = serde_json::to_string_pretty(value)?;
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if ('\u{7f}'..='\u{9f}').contains(&c) {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// Read a response body into memory with a hard size cap. Truncated
/// bodies are returned as-is — the caller's parse step fails loudly
/// rather than silently misinterpreting a partial document. Each
/// caller maps the io::Error into its own error type.
pub fn read_capped(resp: Response) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    resp.take(MAX_RESPONSE_BYTES).read_to_end(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_cut_server_value_counts_characters() {
        // Not a real checksum: a character of two bytes across the cut.
        let got = super::printable_start("abcdefghijk\u{e9}\u{1b}[2J", 14);
        assert_eq!(got, "abcdefghijk\u{e9}[");
        assert_eq!(
            super::printable_start("abcdefghijk\u{e9}", 12),
            "abcdefghijk\u{e9}"
        );
    }

    use super::*;

    #[test]
    fn server_text_loses_its_control_characters() {
        let text = "a\u{1b}[2Jb\rc\u{8}d\u{7}e\u{9b}f\n\tg";
        assert_eq!(printable(text), "a[2Jbcdef\n\tg");
    }

    #[test]
    fn printed_json_escapes_every_control_character() {
        let value = serde_json::json!({"name": "a\u{1b}b\u{7f}c\u{80}d\u{9b}e\u{9f}f é"});
        let json = printable_json(&value).unwrap();
        assert!(
            !json.chars().any(|c| c.is_control() && c != '\n'),
            "{json:?}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap(),
            value
        );
    }

    #[test]
    fn user_agent_matches_expected_shape() {
        let ua = user_agent();
        assert!(ua.starts_with("mirrorstack-cli/"), "got {ua}");
        assert!(ua.contains('('), "expected (os; arch) in {ua}");
    }
}
