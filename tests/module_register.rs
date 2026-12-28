//! The built binary: `module register` ends with an error when a module it
//! should have registered was not. Unix only: the stored sign-in is redirected
//! through `HOME`.
#![cfg(unix)]

use std::process::Command;

use mockito::Matcher;
use tempfile::TempDir;

// The answers are the platform's own (api-platform origin/main):
// `internal/shared/httputil/respond.go` for the error envelope and the 500,
// `internal/applications/handler/modules.go` (Create) for the taken slug.
const TAKEN: &str =
    r#"{"error":{"code":"slug_taken","message":"slug already taken for this owner"}}"#;
const NOT_FOUND: &str = r#"{"error":{"code":"not_found","message":"module not found"}}"#;
const INTERNAL: &str = r#"{"error":{"code":"internal_error","message":"internal error"}}"#;
const IDENTITY: &str = r#"{"id":"u1","email":"dev@example.com","name":"Dev","slug":"dev"}"#;

#[test]
fn a_failed_registration_ends_the_command_with_an_error() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("home");
    for config in ["Library/Application Support", ".config"] {
        let dir = home.join(config).join("mirrorstack/cli");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("credentials.json"),
            r#"{"access_token":"test-access-token","refresh_token":"test-refresh-token","expires_at":4102444800.0}"#,
        )
        .unwrap();
    }

    // One module for each way a registration can fail.
    let workspace = root.path().join("workspace");
    let mut go_work = String::from("go 1.26\n\nuse (\n");
    for (dir, main) in [
        ("unreadable", "package main\n"),
        ("bad-slug", "package main\n// Slug: \"Bad_Slug\"\n"),
        ("taken", "package main\n// Slug: \"taken-mod\"\n"),
        ("down", "package main\n// Slug: \"down-mod\"\n"),
    ] {
        std::fs::create_dir_all(workspace.join(dir)).unwrap();
        std::fs::write(workspace.join(dir).join("main.go"), main).unwrap();
        go_work.push_str(&format!("\t./{dir}\n"));
    }
    go_work.push_str(")\n");
    std::fs::write(workspace.join("go.work"), go_work).unwrap();

    let mut server = mockito::Server::new();
    let _me = server
        .mock("GET", "/v1/auth/me")
        .with_body(IDENTITY)
        .create();
    let slug = |slug: &str| Matcher::PartialJsonString(format!(r#"{{"slug":"{slug}"}}"#));
    let taken = server
        .mock("POST", "/v1/modules")
        .match_body(slug("taken-mod"))
        .with_status(409)
        .with_body(TAKEN)
        .create();
    // Taken and not among the caller's own modules: somebody else has it.
    let _lookup = server
        .mock("GET", "/v1/modules/taken-mod")
        .with_status(404)
        .with_body(NOT_FOUND)
        .create();
    let down = server
        .mock("POST", "/v1/modules")
        .match_body(slug("down-mod"))
        .with_status(500)
        .with_body(INTERNAL)
        .create();

    let out = Command::new(env!("CARGO_BIN_EXE_mirrorstack"))
        .args(["module", "register", "--yes"])
        .current_dir(&workspace)
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .env("MIRRORSTACK_API_URL", server.url())
        .env("MIRRORSTACK_APPS_API_URL", server.url())
        .env("NO_PROXY", "127.0.0.1,localhost")
        .output()
        .unwrap();

    taken.assert();
    down.assert();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    let last = stderr.trim_end().lines().last().unwrap_or_default();
    assert!(
        last.contains("4 module(s) were not registered: unreadable, Bad_Slug, taken-mod, down-mod"),
        "{stderr}"
    );
}
