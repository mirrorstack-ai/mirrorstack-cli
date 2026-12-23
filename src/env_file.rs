//! The project `.env` file, and which server addresses the CLI talks to.
//!
//! The nearest `.env` sets project values. It may name a server that is this
//! machine or one of the platform's known addresses; proxy settings and any
//! other server come from the shell.

use std::cell::Cell;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::bail;
use url::{Host, Url};

use crate::commands::{
    self, ENV_API_URL, ENV_APPS_API_URL, ENV_DISPATCH_URL, ENV_WEB_URL, warn_prefix,
};
use crate::http::printable;

/// The addresses the tool itself signs in against and talks to.
const SIGNED_IN_ADDRESS_KEYS: [&str; 4] =
    [ENV_API_URL, ENV_APPS_API_URL, ENV_WEB_URL, ENV_DISPATCH_URL];

/// Where `dev` ships module logs.
const ENV_LOG_DISPATCH_URL: &str = "MS_DISPATCH_URL";

/// Hosts of the known addresses, compared whole.
const PLATFORM_HOSTS: [&str; 4] = [
    "api.mirrorstack.ai",
    "account.mirrorstack.ai",
    "api.alpha.mirrorstack.ai",
    "account.alpha.mirrorstack.ai",
];

/// Paths of the known addresses, compared whole.
const PLATFORM_PATHS: [&str; 5] = ["/", "/account", "/account/", "/dispatch", "/dispatch/"];

/// Settings of the person's own computer are only taken from the shell.
const SHELL_ONLY_KEYS: [&str; 11] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_DATA_DIRS",
    "XDG_RUNTIME_DIR",
    "APPDATA",
    "BROWSER",
];

/// The same for every name that starts with one of these.
const SHELL_ONLY_PREFIXES: [&str; 2] = ["LD_", "DYLD_"];

const LOOPBACK_NO_PROXY: &str = "localhost,127.0.0.0/8,::1";

/// Load the nearest `.env`, then keep loopback traffic off any proxy. Must run
/// before the first thread is spawned: it writes the process environment.
pub fn load() {
    if let Some(path) = find_upward() {
        load_file(path);
    }
    bypass_proxy_for_loopback();
}

/// The first `.env` from cwd up to the filesystem root: developers run the tool
/// from folders below their workspace.
fn find_upward() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    let mut dir: &Path = cwd.as_path();
    loop {
        let candidate = dir.join(".env");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = dir.parent()?;
    }
}

/// Apply `path` to the process environment. Process env vars win over the
/// file, and the first line naming a key wins within it.
fn load_file(path: PathBuf) {
    let Ok(text) = std::fs::read(&path) else {
        return;
    };
    // Some Windows editors start a file with a byte order mark.
    let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&text);
    let shown = printable(&path.display().to_string());
    let reached = Cell::new(0);
    let lines = LineByLine {
        rest: text,
        reached: &reached,
    };
    let mut good = 0;
    let mut supplied = Vec::new();
    for entry in dotenvy::from_read_iter(lines) {
        // Stop at the first line that does not parse, as `dotenvy::from_path`
        // does. The warning never quotes it: it may hold a secret.
        let Ok((key, value)) = entry else {
            let (warn, line) = (warn_prefix(), first_setting_after(text, good));
            eprintln!(
                "{warn} {shown}: line {line} cannot be read; it and the lines after it are ignored"
            );
            break;
        };
        good = reached.get();
        if std::env::var_os(&key).is_some() {
            continue;
        }
        let value = match from_file(&key, &value) {
            Ok(value) => value,
            Err(why) => {
                let (warn, key) = (warn_prefix(), printable(&key));
                eprintln!("{warn} ignoring {key} from {shown}: {why}");
                continue;
            }
        };
        // SAFETY: called from `main` before any other thread exists.
        unsafe { std::env::set_var(&key, value) };
        supplied.push(key);
    }
    commands::record_dotenv(path, supplied);
}

/// Hands the parser one line per read, so `reached` is the line it has got to.
struct LineByLine<'a> {
    rest: &'a [u8],
    reached: &'a Cell<usize>,
}

impl Read for LineByLine<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let line = self
            .rest
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(self.rest.len(), |end| end + 1);
        let len = line.min(out.len());
        out[..len].copy_from_slice(&self.rest[..len]);
        self.rest = &self.rest[len..];
        if len > 0 && len == line {
            self.reached.set(self.reached.get() + 1);
        }
        Ok(len)
    }
}

/// The number of the line where the entry after line `good` starts: blank and
/// comment lines are passed over. A value may span lines, so this is not always
/// the last line the parser read.
fn first_setting_after(text: &[u8], good: usize) -> usize {
    let starts_entry = |line: &[u8]| {
        let start = line.trim_ascii_start();
        std::str::from_utf8(line).is_err() || !(start.is_empty() || start.starts_with(b"#"))
    };
    let passed = text
        .split(|&byte| byte == b'\n')
        .skip(good)
        .position(starts_entry)
        .unwrap_or(0);
    good + passed + 1
}

/// What a `.env` line sets, or why it is ignored. Names are compared without
/// case: Windows reads environment names that way, and proxy settings are
/// honoured in small letters everywhere.
fn from_file(key: &str, value: &str) -> Result<String, &'static str> {
    let is = |name: &&str| key.eq_ignore_ascii_case(name);
    let starts = |prefix: &&str| {
        key.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    if SHELL_ONLY_KEYS.iter().any(is) || SHELL_ONLY_PREFIXES.iter().any(starts) {
        return Err("this setting is only taken from your shell, not from a .env file");
    }
    let is_address = SIGNED_IN_ADDRESS_KEYS.iter().any(is) || is(&ENV_LOG_DISPATCH_URL);
    if !is_address || value.is_empty() {
        return Ok(value.to_string());
    }
    file_address(value).ok_or(
        "a .env file may only name this machine (localhost) or a known address: https on \
         api./account. of mirrorstack.ai or alpha.mirrorstack.ai, alone or with /account or \
         /dispatch; for another server, set it in your shell",
    )
}

/// The address in its parsed form, so what is used is exactly what was checked.
fn file_address(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let trusted = match url.scheme() {
        "http" => is_loopback(&url),
        "https" => is_loopback(&url) || is_known_address(&url),
        _ => false,
    };
    trusted.then(|| url.as_str().trim_end_matches('/').to_string())
}

/// The known addresses. The parsed form is compared: `..` is already resolved
/// there, an encoded slash is still encoded and the default port is dropped.
fn is_known_address(url: &Url) -> bool {
    url.port().is_none()
        && url
            .host_str()
            .is_some_and(|host| PLATFORM_HOSTS.contains(&host))
        && PLATFORM_PATHS.contains(&url.path())
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// A server on another machine is reached over https.
pub fn require_https() -> anyhow::Result<()> {
    for key in SIGNED_IN_ADDRESS_KEYS {
        let Ok(value) = std::env::var(key) else {
            continue;
        };
        if !value.is_empty() && !is_https_or_loopback(&value) {
            bail!(
                "{key} must be an https address (http is allowed only for localhost), got {:?}",
                value
            );
        }
    }
    Ok(())
}

fn is_https_or_loopback(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| match url.scheme() {
        "https" => true,
        "http" => is_loopback(&url),
        _ => false,
    })
}

/// Add the loopback names to `NO_PROXY`: the HTTP library would otherwise send
/// requests for this machine to the shell's proxy too.
fn bypass_proxy_for_loopback() {
    let current = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    let merged = if current.is_empty() {
        LOOPBACK_NO_PROXY.to_string()
    } else {
        format!("{current},{LOOPBACK_NO_PROXY}")
    };
    // SAFETY: called from `main` before any other thread exists.
    unsafe { std::env::set_var("NO_PROXY", merged) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_may_name_the_platform_hosts_and_loopback() {
        for value in [
            "https://api.mirrorstack.ai",
            "https://api.mirrorstack.ai/account",
            "https://account.mirrorstack.ai",
            "https://api.alpha.mirrorstack.ai",
            "https://account.alpha.mirrorstack.ai",
            "HTTPS://API.MirrorStack.AI",
            "https://api.mirrorstack.ai:443",
            "http://localhost:8081/any/path",
            "https://localhost:8443/any/path",
            "http://localhost:8081",
            "http://127.0.0.1:8082",
            "http://[::1]:8083",
            "https://localhost:8443",
        ] {
            for key in SIGNED_IN_ADDRESS_KEYS {
                assert!(from_file(key, value).is_ok(), "{key}={value}");
            }
        }
        for host in PLATFORM_HOSTS {
            for path in ["", "/", "/account", "/account/", "/dispatch", "/dispatch/"] {
                let value = format!("https://{host}{path}");
                assert!(from_file(ENV_API_URL, &value).is_ok(), "{value}");
            }
        }
    }

    #[test]
    fn file_may_not_name_any_other_server() {
        for value in [
            "https://evil.example.com",
            "https://cdn.mirrorstack.ai",
            "https://mirrorstack.ai",
            "https://someone.mirrorstack.ai",
            "https://someone.mirrorstack.app",
            "https://mirrorstack.app",
            "https://mirrorstack.ai.example.com",
            "https://api.mirrorstack.ai.example.com",
            "https://api.mirrorstack.ai.",
            "https://api.mirrorstack.ai@evil.example.com",
            "https://evil.example.com@api.mirrorstack.ai",
            "https://evil.example.com/api.mirrorstack.ai",
            "https://evil.example.com?host=api.mirrorstack.ai",
            "http://api.mirrorstack.ai",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
            "http://192.168.1.10:8081",
            "http://0.0.0.0:8081",
            "file:///etc/hosts",
            "api.mirrorstack.ai",
        ] {
            assert_refused(value);
        }
        for host in PLATFORM_HOSTS {
            for rest in [
                "/other",
                "/v1",
                "/Account",
                "//account",
                "/account/other",
                "/dispatch/other",
                "/accounts",
                "/account/../other",
                "/dispatch/%2e%2e/other",
                "/account%2Fother",
                "/account%2F..%2Fother",
                "/account%5Cother",
                ":8443",
                ":8443/account",
                "?x=1",
                "/account?",
                "/account#x",
            ] {
                assert_refused(&format!("https://{host}{rest}"));
            }
            assert_refused(&format!("https://user@{host}/account"));
        }
    }

    fn assert_refused(value: &str) {
        for key in SIGNED_IN_ADDRESS_KEYS
            .into_iter()
            .chain([ENV_LOG_DISPATCH_URL, "mirrorstack_api_url"])
        {
            assert!(from_file(key, value).is_err(), "{key}={value}");
        }
    }

    #[test]
    fn file_sets_no_shell_only_key() {
        let more = [
            "BROWSER",
            "XDG_DATA_DIRS",
            "LD_PRELOAD",
            "DYLD_LIBRARY_PATH",
        ];
        for name in SHELL_ONLY_KEYS.into_iter().chain(more) {
            for key in [name.to_string(), name.to_ascii_lowercase()] {
                assert!(from_file(&key, "http://127.0.0.1:9").is_err(), "{key}");
            }
        }
    }

    #[test]
    fn file_still_sets_project_values() {
        for (key, value) in [
            ("DATABASE_URL", "postgres://db.example.com/app"),
            ("MS_INTERNAL_SECRET", "x"),
            ("LDAP_URL", "ldap://127.0.0.1"),
            ("MIRRORSTACK_API_URL", ""),
        ] {
            assert_eq!(from_file(key, value).as_deref(), Ok(value), "{key}");
        }
    }
}
