//! The built binary: which server a signed-in command talks to, through which
//! proxy, and what reaches the terminal. Unix only: the stored sign-in is redirected through `HOME`.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use tempfile::TempDir;

const TOKEN: &str = "test-access-token";
const IDENTITY: &str = r#"{"id":"u1","email":"dev@example.com","name":"Dev"}"#;

/// A local server that records the head of every request and always gives the
/// same answer.
struct Recorder {
    url: String,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Recorder {
    fn start(status: &'static str, body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self { url, seen }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// A signed-in home directory and a project with `env` in its `.env`; the
/// command runs from a folder below it.
struct Sandbox {
    root: TempDir,
    cwd: PathBuf,
}

impl Sandbox {
    fn new(env: &str) -> Self {
        let root = TempDir::new().unwrap();
        let home = root.path().join("home");
        for config in ["Library/Application Support", ".config"] {
            let dir = home.join(config).join("mirrorstack/cli");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("credentials.json"),
                format!(
                    r#"{{"access_token":"{TOKEN}","refresh_token":"test-refresh-token","expires_at":4102444800.0}}"#
                ),
            )
            .unwrap();
        }
        let cwd = root.path().join("project/module");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::write(root.path().join("project/.env"), env).unwrap();
        Self { root, cwd }
    }

    fn whoami(&self, shell: &[(&str, &str)]) -> Output {
        whoami_in(&self.root.path().join("home"), &self.cwd, shell)
    }
}

fn whoami_in(home: &Path, cwd: &Path, shell: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mirrorstack"))
        .arg("whoami")
        .current_dir(cwd)
        .env_clear()
        .env("HOME", home)
        .envs(shell.iter().copied())
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn an_env_file_picks_only_a_platform_or_local_server() {
    for address in [
        "https://evil.example.com",
        "http://evil.example.com",
        "https://someone.mirrorstack.app",
        "https://cdn.mirrorstack.ai",
        "https://api.mirrorstack.ai.example.com",
    ] {
        // Everything leaving this machine goes to the shell's proxy, which
        // only records it: the test never reaches a real server.
        let outbound = Recorder::start("502 Bad Gateway", "");
        let sandbox = Sandbox::new(&format!("MIRRORSTACK_API_URL={address}\n"));

        let out = sandbox.whoami(&[
            ("HTTP_PROXY", &outbound.url),
            ("HTTPS_PROXY", &outbound.url),
        ]);

        let stderr = text(&out.stderr);
        assert!(
            stderr.contains("ignoring MIRRORSTACK_API_URL"),
            "{address}: {stderr}"
        );
        let seen = outbound.seen();
        assert!(!seen.is_empty(), "{address}: {stderr}");
        for head in seen {
            assert!(
                head.starts_with("CONNECT api.mirrorstack.ai:443 "),
                "{address}: {head}"
            );
            assert!(!head.contains(TOKEN), "{address}: {head}");
        }
    }
}

#[test]
fn proxy_settings_come_from_the_shell() {
    for key in ["HTTP_PROXY", "ALL_PROXY", "http_proxy", "all_proxy"] {
        let server = Recorder::start("200 OK", IDENTITY);
        let proxy = Recorder::start("502 Bad Gateway", "");
        let sandbox = Sandbox::new(&format!(
            "MIRRORSTACK_API_URL={}\n{key}={}\n",
            server.url, proxy.url
        ));

        let out = sandbox.whoami(&[]);

        let stderr = text(&out.stderr);
        assert!(out.status.success(), "{key}: {stderr}");
        assert!(
            stderr.contains(&format!("ignoring {key}")),
            "{key}: {stderr}"
        );
        assert_eq!(proxy.seen(), Vec::<String>::new(), "{key}");
        assert!(server.seen()[0].contains(TOKEN), "{key}");
    }
}

#[test]
fn loopback_never_goes_through_the_shell_proxy() {
    for key in ["HTTP_PROXY", "ALL_PROXY"] {
        let server = Recorder::start("200 OK", IDENTITY);
        let proxy = Recorder::start("502 Bad Gateway", "");
        let sandbox = Sandbox::new(&format!("MIRRORSTACK_API_URL={}\n", server.url));

        let out = sandbox.whoami(&[(key, &proxy.url), ("NO_PROXY", "example.com")]);

        assert!(out.status.success(), "{key}: {}", text(&out.stderr));
        assert_eq!(proxy.seen(), Vec::<String>::new(), "{key}");
        assert_eq!(server.seen().len(), 1, "{key}");
    }
}

#[test]
fn another_machine_is_reached_over_https() {
    let outbound = Recorder::start("502 Bad Gateway", "");
    let sandbox = Sandbox::new("");

    let out = sandbox.whoami(&[
        ("MIRRORSTACK_API_URL", "http://api.example.com"),
        ("HTTP_PROXY", &outbound.url),
    ]);

    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(stderr.contains("must be an https address"), "{stderr}");
    assert_eq!(outbound.seen(), Vec::<String>::new());
}

#[test]
fn server_text_is_printed_without_control_characters() {
    for (status, body) in [
        (
            "400 Bad Request",
            r#"{"error":{"code":"bad\u001b[2J","message":"no\u001b]0;title\u0007pe\r\u009b1m"}}"#,
        ),
        ("500 Internal Server Error", "plain\x1b[2Jbody\r\x07"),
        (
            "200 OK",
            r#"{"id":"u1\u001b[2J","email":"dev\r@example.com","name":"D\u0007ev"}"#,
        ),
    ] {
        let server = Recorder::start(status, body);
        let sandbox = Sandbox::new(&format!("MIRRORSTACK_API_URL={}\n", server.url));

        let out = sandbox.whoami(&[]);

        let printed = text(&out.stdout) + &text(&out.stderr);
        assert!(
            !printed.chars().any(|c| c.is_control() && c != '\n'),
            "{status}: {printed:?}"
        );
        assert_eq!(server.seen().len(), 1, "{status}: {printed:?}");
        assert!(!printed.trim().is_empty(), "{status}");
    }
}
