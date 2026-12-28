//! Fan-in livereload beat for `dev --all` (T162).
//!
//! Every web-enabled module's esbuild watcher serves its own livereload SSE
//! on a private port (`LR_PORT`). The console shell (web-applications
//! `useDevLivereload`) opens exactly ONE `EventSource` — the host-published
//! `:9089`, i.e. the runner's `:8089` — so before this module only the FIRST
//! module's rebuilds ever reached the browser; a UI change in any other
//! module needed a hard reload (owner 09-15).
//!
//! This hub binds that well-known port itself, follows each module's SSE
//! (reconnecting while the module's watcher is still starting), and re-emits
//! one unnamed `data:` message per observed beat to every connected browser.
//! Unnamed on purpose: `EventSource.onmessage` only fires for those. Beats are
//! carried by the esbuild stream, so they reach the browser the same way the
//! module's own beat always did — the hub adds no new network path.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::commands::warn_prefix;
use crate::http::printable_start;

const RETRY: Duration = Duration::from_secs(1);
/// Keeps idle connections observable: a dead browser socket fails the next
/// write, which is how its subscriber is dropped.
const KEEPALIVE: Duration = Duration::from_secs(15);

type Subscribers = Arc<Mutex<Vec<Sender<String>>>>;

/// Page addresses already refused and said, so each is said once.
type Refused = Mutex<HashSet<String>>;
/// Bounds that set and the lines it prints.
const REFUSED_MAX: usize = 16;

/// Bind the hub on `port` (0 = ephemeral, tests) and follow each
/// `(slug, module_lr_port)` upstream. Returns the bound address.
pub(super) fn spawn(
    port: u16,
    upstreams: Vec<(String, u16)>,
    stop: Arc<AtomicBool>,
) -> Result<SocketAddr> {
    let listener = TcpListener::bind((super::listen_ip(super::in_container()), port))
        .with_context(|| format!("dev: bind livereload hub on :{port}"))?;
    let bound = listener
        .local_addr()
        .context("dev: livereload local addr")?;
    let subs: Subscribers = Arc::new(Mutex::new(Vec::new()));

    for (slug, lr_port) in upstreams {
        let (subs, stop) = (subs.clone(), stop.clone());
        thread::spawn(move || follow(&slug, lr_port, &subs, &stop));
    }
    let accept_subs = subs.clone();
    let refused = Arc::new(Refused::default());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let (subs, refused) = (accept_subs.clone(), refused.clone());
            thread::spawn(move || {
                let say = |line: &str| eprintln!("{} {line}", warn_prefix());
                let _ = serve_client(stream, &subs, &refused, &say);
            });
        }
    });
    Ok(bound)
}

/// Send `message` (already a full SSE frame) to every live subscriber.
fn broadcast(subs: &Subscribers, message: &str) {
    subs.lock()
        .unwrap()
        .retain(|tx| tx.send(message.to_string()).is_ok());
}

/// Hold one module's SSE open for the life of the session; every blank line
/// that closes a block containing a `data:` field is one beat.
fn follow(slug: &str, lr_port: u16, subs: &Subscribers, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", lr_port)) {
            let req = b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n";
            if s.write_all(req).is_ok() {
                let mut seen_data = false;
                for line in BufReader::new(s).lines() {
                    let Ok(line) = line else { break };
                    if line.starts_with("data:") {
                        seen_data = true;
                    } else if line.is_empty() && seen_data {
                        seen_data = false;
                        broadcast(subs, &format!("data: {slug}\n\n"));
                    }
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                }
            }
        }
        thread::sleep(RETRY);
    }
}

/// The web consoles that may read the stream: ours (`apps.mirrorstack.ai`, or
/// `apps.<name>.mirrorstack.ai` for an organization or a stage), and one that
/// runs on the developer's own machine.
fn console_origin(origin: &str) -> bool {
    let named = origin
        .strip_prefix("https://apps.")
        .and_then(|rest| rest.strip_suffix(".mirrorstack.ai"))
        .is_some_and(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    named
        || origin == "https://apps.mirrorstack.ai"
        || url::Url::parse(origin)
            .is_ok_and(|u| matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
}

fn serve_client(
    mut client: TcpStream,
    subs: &Subscribers,
    refused: &Refused,
    say: &dyn Fn(&str),
) -> std::io::Result<()> {
    // Drain the request head; the path is irrelevant (the console opens `/`).
    let mut reader = BufReader::new(client.try_clone()?);
    let mut origin = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("origin")
        {
            origin = Some(value.trim().to_string());
        }
    }
    // A browser names the page in `Origin` on a cross-origin read. No header
    // means no web page is asking (curl), so there is nothing to allow.
    let allow = match origin {
        Some(o) if !console_origin(&o) => {
            // The page does not say why it stopped reloading, so the tool does.
            let first = {
                let mut seen = refused.lock().unwrap();
                seen.len() < REFUSED_MAX && seen.insert(o.clone())
            };
            if first {
                say(&format!(
                    "livereload: refused a page from {}; it will not reload by itself after a rebuild",
                    printable_start(&o, 100)
                ));
            }
            return client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
        Some(o) => format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"),
        None => String::new(),
    };
    client.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\
{allow}Connection: keep-alive\r\n\r\n: livereload hub\n\n"
        )
        .as_bytes(),
    )?;
    let (tx, rx) = channel::<String>();
    subs.lock().unwrap().push(tx);
    loop {
        let out = rx.recv_timeout(KEEPALIVE);
        let frame = match out {
            Ok(m) => m,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => ": keepalive\n\n".to_string(),
            Err(_) => break,
        };
        if client.write_all(frame.as_bytes()).is_err() {
            break;
        }
    }
    let _ = client.shutdown(Shutdown::Both);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// A fake module watcher: accepts one connection, then emits `beats`
    /// blocks (the second one with an esbuild-style named event).
    fn fake_module(beats: Vec<&'static str>) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
                .unwrap();
            thread::sleep(Duration::from_millis(400));
            for b in beats {
                s.write_all(b.as_bytes()).unwrap();
                thread::sleep(Duration::from_millis(100));
            }
            thread::sleep(Duration::from_secs(5));
        });
        port
    }

    fn read_until(c: &mut TcpStream, needle: &str) -> String {
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = String::new();
        let mut buf = [0u8; 256];
        while !got.contains(needle) {
            let n = c.read(&mut buf).expect("read before needle");
            assert!(n > 0, "closed early: {got}");
            got.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        got
    }

    #[test]
    fn a_beat_from_any_module_reaches_the_one_browser_stream() {
        let a = fake_module(vec![]);
        let b = fake_module(vec!["event: change\ndata: {\"added\":[]}\n\n"]);
        let stop = Arc::new(AtomicBool::new(false));
        let hub = spawn(
            0,
            vec![("first".into(), a), ("second".into(), b)],
            stop.clone(),
        )
        .unwrap()
        .port();

        let mut c = TcpStream::connect(("127.0.0.1", hub)).unwrap();
        c.write_all(
            b"GET / HTTP/1.1\r\nHost: localhost\r\nOrigin: https://apps.mirrorstack.ai\r\n\r\n",
        )
        .unwrap();
        let got = read_until(&mut c, "data: second\n\n");
        assert!(got.starts_with("HTTP/1.1 200 OK"), "got {got}");
        assert!(
            got.contains("Access-Control-Allow-Origin: https://apps.mirrorstack.ai\r\n"),
            "got {got}"
        );
        assert!(
            !got.contains("data: first"),
            "only the module that built beats: {got}"
        );
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_comment_only_block_is_not_a_beat() {
        let a = fake_module(vec![": hello\n\n", "data: x\n\n"]);
        let stop = Arc::new(AtomicBool::new(false));
        let hub = spawn(0, vec![("m".into(), a)], stop.clone())
            .unwrap()
            .port();
        let mut c = TcpStream::connect(("127.0.0.1", hub)).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let got = read_until(&mut c, "data: m\n\n");
        assert_eq!(got.matches("data: m").count(), 1, "got {got}");
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_foreign_website_gets_no_reload_stream() {
        let stop = Arc::new(AtomicBool::new(false));
        let hub = spawn(0, vec![], stop.clone()).unwrap().port();
        let mut c = TcpStream::connect(("127.0.0.1", hub)).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nOrigin: https://evil.example\r\n\r\n")
            .unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = String::new();
        // The hub closes a refused connection, so this read ends by itself.
        c.read_to_string(&mut got).unwrap();
        assert!(got.starts_with("HTTP/1.1 403 "), "got {got}");
        assert!(!got.contains("Access-Control-Allow-Origin"), "got {got}");
        assert!(!got.contains("text/event-stream"), "got {got}");
    }

    #[test]
    fn a_refused_page_is_named_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (subs, refused) = (Subscribers::default(), Refused::default());
        let said = std::cell::RefCell::new(Vec::new());
        let say = |line: &str| said.borrow_mut().push(line.to_string());
        for _ in 0..2 {
            let mut c = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            c.write_all(b"GET / HTTP/1.1\r\nOrigin: https://apps.studio.example\r\n\r\n")
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            serve_client(stream, &subs, &refused, &say).unwrap();
        }
        let said = said.into_inner();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("https://apps.studio.example"), "{said:?}");
    }

    #[test]
    fn only_our_console_and_a_local_one_may_read() {
        for ours in [
            "https://apps.mirrorstack.ai",
            "https://apps.alpha.mirrorstack.ai",
            "https://apps.studio-tw.mirrorstack.ai",
            "http://localhost:3001",
            "http://127.0.0.1:3000",
            "http://[::1]:3001",
        ] {
            assert!(console_origin(ours), "{ours}");
        }
        for other in [
            "https://evil.example",
            "https://apps.mirrorstack.ai.evil.example",
            "http://apps.mirrorstack.ai",
            "http://apps.studio-tw.mirrorstack.ai",
            "https://apps..mirrorstack.ai",
            "https://apps.a.b.mirrorstack.ai",
            "https://apps.a.mirrorstack.ai.evil.example",
            "https://apps.a.mirrorstack.ai:444",
            "https://apps.evil.example",
            "http://localhost.evil.example",
            "null",
        ] {
            assert!(!console_origin(other), "{other}");
        }
    }

    #[test]
    fn both_listeners_stand_on_loopback_outside_a_container() {
        assert_eq!(
            super::super::listen_ip(false),
            std::net::Ipv4Addr::LOCALHOST
        );
        assert_eq!(
            super::super::listen_ip(true),
            std::net::Ipv4Addr::UNSPECIFIED
        );
        let expected = super::super::listen_ip(super::super::in_container());
        let stop = Arc::new(AtomicBool::new(false));
        let hub = spawn(0, vec![], stop.clone()).unwrap();
        let proxy = super::super::proxy::spawn(0, Default::default()).unwrap();
        assert_eq!(hub.ip(), expected);
        assert_eq!(proxy.ip(), expected);
        stop.store(true, Ordering::Relaxed);
    }
}
