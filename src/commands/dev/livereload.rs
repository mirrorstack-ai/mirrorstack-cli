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

use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

const RETRY: Duration = Duration::from_secs(1);
/// Keeps idle connections observable: a dead browser socket fails the next
/// write, which is how its subscriber is dropped.
const KEEPALIVE: Duration = Duration::from_secs(15);

type Subscribers = Arc<Mutex<Vec<Sender<String>>>>;

/// Bind the hub on `port` (0 = ephemeral, tests) and follow each
/// `(slug, module_lr_port)` upstream. Returns the bound port.
pub(super) fn spawn(
    port: u16,
    upstreams: Vec<(String, u16)>,
    stop: Arc<AtomicBool>,
) -> Result<u16> {
    let listener = TcpListener::bind(("0.0.0.0", port))
        .with_context(|| format!("dev: bind livereload hub on :{port}"))?;
    let bound = listener
        .local_addr()
        .context("dev: livereload local addr")?
        .port();
    let subs: Subscribers = Arc::new(Mutex::new(Vec::new()));

    for (slug, lr_port) in upstreams {
        let (subs, stop) = (subs.clone(), stop.clone());
        thread::spawn(move || follow(&slug, lr_port, &subs, &stop));
    }
    let accept_subs = subs.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let subs = accept_subs.clone();
            thread::spawn(move || {
                let _ = serve_client(stream, &subs);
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

fn serve_client(mut client: TcpStream, subs: &Subscribers) -> std::io::Result<()> {
    // Drain the request head; the path is irrelevant (the console opens `/`).
    let mut reader = BufReader::new(client.try_clone()?);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    // The console is served from https://apps.mirrorstack.ai and reads this
    // from http://localhost, so the stream must be CORS-readable.
    client.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\
Access-Control-Allow-Origin: *\r\nConnection: keep-alive\r\n\r\n: livereload hub\n\n",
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
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", hub)).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let got = read_until(&mut c, "data: second\n\n");
        assert!(got.starts_with("HTTP/1.1 200 OK"), "got {got}");
        assert!(got.contains("Access-Control-Allow-Origin: *"), "got {got}");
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
        let hub = spawn(0, vec![("m".into(), a)], stop.clone()).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", hub)).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let got = read_until(&mut c, "data: m\n\n");
        assert_eq!(got.matches("data: m").count(), 1, "got {got}");
        stop.store(true, Ordering::Relaxed);
    }
}
