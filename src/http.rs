//! Shared reqwest Client builder. Centralizes the User-Agent string so
//! every outbound request labels itself as the CLI — the platform's
//! session list (and any audit log) can then render "MirrorStack CLI"
//! instead of falling through to a generic browser-UA parser.

use std::io::{self, Read};
use std::time::Duration;

use reqwest::blocking::{Client, ClientBuilder, Response};
use serde::de::DeserializeOwned;
use serde_json::Value;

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

/// Server text made safe to print: control characters are dropped, so it cannot
/// move the cursor, rewrite earlier lines or send the terminal escape
/// sequences. Newlines and tabs stay.
pub fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

/// A raw response body as printable text.
pub fn server_text(body: &[u8]) -> String {
    printable(&String::from_utf8_lossy(body))
}

/// [`serde_json::from_slice`] for a server response: every string in it is made
/// [`printable`] first, so no caller can print one that is not.
pub fn server_json<T: DeserializeOwned>(body: &[u8]) -> serde_json::Result<T> {
    serde_json::from_value(printable_value(serde_json::from_slice(body)?))
}

/// [`printable`] applied to every string and key of a JSON value.
pub fn printable_value(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(printable(&text)),
        Value::Array(items) => Value::Array(items.into_iter().map(printable_value).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (printable(&key), printable_value(value)))
                .collect(),
        ),
        other => other,
    }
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
    use super::*;

    #[test]
    fn server_text_loses_its_control_characters() {
        let text = "a\u{1b}[2Jb\rc\u{8}d\u{7}e\u{9b}f\n\tg";
        assert_eq!(printable(text), "a[2Jbcdef\n\tg");
        assert_eq!(server_text(b"x\x1b]0;t\x07y"), "x]0;ty");

        let body = serde_json::json!({"message": "\u{1b}[31mred\r", "list": [{"\u{7}k": "v\u{7}"}], "n": 1});
        let clean: Value = server_json(body.to_string().as_bytes()).unwrap();
        assert_eq!(
            clean,
            serde_json::json!({"message": "[31mred", "list": [{"k": "v"}], "n": 1})
        );
    }

    #[test]
    fn user_agent_matches_expected_shape() {
        let ua = user_agent();
        assert!(ua.starts_with("mirrorstack-cli/"), "got {ua}");
        assert!(ua.contains('('), "expected (os; arch) in {ua}");
    }
}
