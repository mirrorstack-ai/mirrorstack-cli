//! The project `.env` file, and which server addresses the CLI talks to.
//!
//! The nearest `.env` sets project values. It may name a server that is this
//! machine or one of the platform's own; proxy settings and any other server
//! come from the shell.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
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

/// Whole host names a `.env` may point the CLI at, compared exactly.
const PLATFORM_HOSTS: [&str; 4] = [
    "api.mirrorstack.ai",
    "account.mirrorstack.ai",
    "api.alpha.mirrorstack.ai",
    "account.alpha.mirrorstack.ai",
];

const PROXY_KEYS: [&str; 4] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];

/// Keys that move the folder holding the stored sign-in.
const CONFIG_DIR_KEYS: [&str; 3] = ["HOME", "XDG_CONFIG_HOME", "APPDATA"];

const LOOPBACK_NO_PROXY: &str = "localhost,127.0.0.0/8,::1";

/// Load the nearest `.env`, then keep loopback traffic off any proxy. Must run
/// before the first thread is spawned: it writes the process environment.
pub fn load() {
    if let Some(path) = find_upward() {
        load_file(path);
    }
    bypass_proxy_for_loopback();
}

/// Walk from cwd up to the filesystem root looking for the first `.env`.
///
/// Why upward search and not just `dotenvy::dotenv()`: developers run
/// `mirrorstack` from many places inside their workspace — meta-repo root,
/// a module subdirectory, a scaffold target. The cwd-only behavior surprised
/// users by silently missing the workspace `.env` that lived one or two
/// dirs up.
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
    let Ok(lines) = dotenvy::from_path_iter(&path) else {
        return;
    };
    let mut supplied = Vec::new();
    // Stop at the first line that does not parse, as `dotenvy::from_path` does.
    for (key, value) in lines.map_while(Result::ok) {
        if std::env::var_os(&key).is_some() {
            continue;
        }
        let value = match from_file(&key, &value) {
            FromFile::Take(value) => value,
            FromFile::Ignore(why) => {
                eprintln!(
                    "{} ignoring {} from {}: {why}",
                    warn_prefix(),
                    printable(&key),
                    path.display()
                );
                continue;
            }
        };
        // SAFETY: called from `main` before any other thread exists.
        unsafe { std::env::set_var(&key, value) };
        supplied.push(key);
    }
    commands::record_dotenv(path, supplied);
}

enum FromFile {
    Take(String),
    Ignore(&'static str),
}

/// Names are compared without case: Windows reads environment names that way,
/// and proxy settings are honoured in small letters everywhere.
fn from_file(key: &str, value: &str) -> FromFile {
    let is = |name: &&str| key.eq_ignore_ascii_case(name);
    if PROXY_KEYS.iter().any(is) {
        return FromFile::Ignore(
            "proxy settings are only taken from your shell, not from a .env file",
        );
    }
    if CONFIG_DIR_KEYS.iter().any(is) {
        return FromFile::Ignore(
            "where your sign-in is kept is only taken from your shell, not from a .env file",
        );
    }
    let is_address = SIGNED_IN_ADDRESS_KEYS.iter().any(is) || is(&ENV_LOG_DISPATCH_URL);
    if !is_address || value.is_empty() {
        return FromFile::Take(value.to_string());
    }
    match file_address(value) {
        Some(address) => FromFile::Take(address),
        None => FromFile::Ignore(
            "a .env file may only name this machine (localhost) or an https address of \
             api./account. on mirrorstack.ai or alpha.mirrorstack.ai; for another server, set it \
             in your shell",
        ),
    }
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
        "https" => {
            is_loopback(&url)
                || url
                    .host_str()
                    .is_some_and(|host| PLATFORM_HOSTS.contains(&host))
        }
        _ => false,
    };
    trusted.then(|| url.as_str().trim_end_matches('/').to_string())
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
pub fn require_https() -> Result<()> {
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

    fn taken(key: &str, value: &str) -> Option<String> {
        match from_file(key, value) {
            FromFile::Take(value) => Some(value),
            FromFile::Ignore(_) => None,
        }
    }

    #[test]
    fn file_may_name_the_platform_hosts_and_loopback() {
        for value in [
            "https://api.mirrorstack.ai",
            "https://api.mirrorstack.ai/account",
            "https://account.mirrorstack.ai",
            "https://api.alpha.mirrorstack.ai",
            "https://account.alpha.mirrorstack.ai",
            "HTTPS://API.MirrorStack.AI",
            "http://localhost:8081",
            "http://127.0.0.1:8082",
            "http://[::1]:8083",
            "https://localhost:8443",
        ] {
            for key in SIGNED_IN_ADDRESS_KEYS {
                assert!(taken(key, value).is_some(), "{key}={value}");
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
            for key in SIGNED_IN_ADDRESS_KEYS
                .into_iter()
                .chain([ENV_LOG_DISPATCH_URL, "mirrorstack_api_url"])
            {
                assert!(taken(key, value).is_none(), "{key}={value}");
            }
        }
    }

    #[test]
    fn file_sets_neither_a_proxy_nor_the_sign_in_folder() {
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
            "Https_Proxy",
            "HOME",
            "XDG_CONFIG_HOME",
            "APPDATA",
        ] {
            assert!(taken(key, "http://127.0.0.1:9").is_none(), "{key}");
        }
    }

    #[test]
    fn file_still_sets_project_values() {
        for (key, value) in [
            ("DATABASE_URL", "postgres://db.example.com/app"),
            ("MS_INTERNAL_SECRET", "x"),
            ("MIRRORSTACK_API_URL", ""),
        ] {
            assert_eq!(taken(key, value).as_deref(), Some(value), "{key}");
        }
    }

    #[test]
    fn plain_http_is_only_for_this_machine() {
        for value in [
            "https://staging.example.com",
            "http://localhost:8081",
            "http://127.0.0.1:8081",
            "http://[::1]:8081",
        ] {
            assert!(is_https_or_loopback(value), "{value}");
        }
        for value in [
            "http://api.mirrorstack.ai",
            "http://staging.example.com",
            "ftp://localhost",
            "not an address",
        ] {
            assert!(!is_https_or_loopback(value), "{value}");
        }
    }
}
