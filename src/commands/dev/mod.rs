//! `mirrorstack dev` — run modules locally.
//!
//! Two modes:
//!   - **Outer** (host, default): `docker compose up` — all services
//!     including Go modules run inside Docker.
//!   - **Inner** (`--all`, inside runner container): the full dev runner.
//!     Per module: build + run with polling hot-reload (see `reload`),
//!     deterministic internal ports from 18080 (go.work order), a
//!     per-module platform-token file, esbuild web watchers with
//!     livereload ports from 8089, and the #36 log shipper tapping
//!     stdout/stderr. A `/_m/<slug>/*` reverse proxy (see `proxy`)
//!     multiplexes them on one port. This is what the compose runner
//!     calls; it replaces ms-app-modules' scripts/dev-runner.sh +
//!     dev-proxy.go.
//!
//! Tunnel registration always happens on the host side (outer mode).
//!
//! Tunnel mode exposes modules to remote callers (via dispatch's Leaf-1
//! 307), so each module MUST enforce Internal-scope auth rather than
//! bypass it. Two cooperating mechanisms make that happen:
//!   - Per-module `.secret/ms-platform-token-<slug>` files carry the
//!     dispatch-minted `stk_*` service token from each tunnel's register
//!     ack. The runner points each module's MS_PLATFORM_TOKEN_FILE at its
//!     own file (see docs/platform-module-auth.md). This is the primary
//!     platform→module auth path.
//!   - A per-module MS_INTERNAL_SECRET, minted here and sent on that module's
//!     register frame, keeps the SDK's legacy InternalAuth fallback enforcing
//!     (not bypassing) while dispatch round-trips the value. A compose-level
//!     env var reaches every module and therefore cannot identify the caller;
//!     each value instead crosses into the runner through its module's own
//!     `.secret/ms-internal-secret-<slug>` file.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, IsTerminal, Read};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Args;
use console::style;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::TryRngCore;
use rand::rngs::OsRng;
use reqwest::blocking::Client;

use super::{
    DEFAULT_APPS_API_BASE, DEFAULT_DISPATCH_BASE, ENV_APPS_API_URL, ENV_DISPATCH_URL, ok_mark,
    resolve_base, session_expired, warn_prefix,
};
use crate::http::printable;
use crate::{api, credentials, http};

pub(crate) mod client;
mod cron;
mod livereload;
mod log_shipper;
pub(crate) mod module_meta;
pub(crate) mod preview;
mod proxy;
pub(crate) mod release_session;
mod reload;
mod share;
mod supervisor;
mod tunnel;
pub(crate) mod workspace;

const COMPOSE_UP_ARGS: [&str; 4] = ["compose", "up", "--build", "--force-recreate"];

// MS_INTERNAL_SECRET is deliberately absent: append_passthrough_env runs after
// module_process_envs, and Command::env is last-wins. Forwarding a shared
// compose value here would overwrite the module's own caller credential and
// restore ambiguous authentication across co-located modules.
const PASSTHROUGH_ENV: [&str; 16] = [
    "REDIS_URL",
    "AWS_ENDPOINT_URL",
    "AWS_REGION",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    // Storage SDK plane. These are deliberately explicit: `env_clear()`
    // prevents compose's MinIO configuration from reaching a module unless
    // the runner forwards every key the SDK consumes. Without them a module
    // silently presigns against AWS's default endpoint instead of local S3.
    "S3_BUCKET",
    "S3_REGION",
    "S3_ENDPOINT",
    "S3_PUBLIC_ENDPOINT",
    "S3_STS_ENDPOINT",
    "S3_STS_ROLE_ARN",
    "CDN_BASE_URL",
    // Platform plane. `env_clear()` in `start_module` means anything not
    // named here never reaches the module, and the SDK's dispatch fallback
    // is a local port that a tunnel session does not run. Dropping
    // MS_DISPATCH_URL breaks every ms.Call/Emit/Notify request.
    "MS_DISPATCH_URL",
    "MS_PUBLIC_BASE_URL",
    "MS_PLATFORM_BROKER_BASE",
    "MS_PLATFORM_ASSERTION_PUBLIC_KEY",
];

#[derive(clap::Subcommand)]
pub enum DevCommand {
    /// Stop the dev stack (`docker compose down`). Data volumes are kept
    /// unless --volumes is given.
    Down(DownArgs),
}

#[derive(Args)]
pub struct DownArgs {
    /// Also remove named volumes: wipes the dev Postgres data, so the next
    /// `mirrorstack dev` boots a fresh database.
    #[arg(long, short = 'v')]
    volumes: bool,
}

#[derive(Args)]
pub struct DevArgs {
    #[command(subcommand)]
    command: Option<DevCommand>,
    /// Working directory containing go.work.
    #[arg(long, global = true)]
    dir: Option<PathBuf>,
    /// Open WSS tunnels so deployed callers can reach local modules. Declared
    /// module clients are built and published automatically; --shared is not
    /// required for them.
    #[arg(long)]
    tunnel: bool,
    /// Base URL for tunnel routing. Default: http://localhost:9080.
    #[arg(long)]
    local_url: Option<String>,
    /// Pick a free host port for the runner instead of failing when 9080 is
    /// taken, and register the tunnel's local_url with that port. The chosen
    /// port reaches compose as `MS_DEV_PORT` (publish it as
    /// `"127.0.0.1:${MS_DEV_PORT:-9080}:8080"`, for this machine only).
    /// Cannot be combined with --local-url.
    #[arg(long, conflicts_with = "local_url")]
    auto_port: bool,
    /// Run all registered modules directly (used inside Docker runner).
    #[arg(long)]
    all: bool,
    /// Fire each module's declared crons locally, for this app.
    ///
    /// 🔴 `mirrorstack dev` invokes NO crons otherwise. A dev-mount install
    /// falls between both platform drivers — the EventBridge driver excludes
    /// it by design, and dispatch's in-process ticker runs only in its
    /// non-Lambda branch — so a declared `ms.Cron` never runs once and nothing
    /// logs it. The queue simply grows.
    ///
    /// It takes the app UUID because the runner has NO app binding of its own:
    /// it runs modules, and the platform decides which apps mount them. Crons
    /// are app-scoped (`X-MS-App-ID`, without which the handler refuses with
    /// "outbox dispatch requires trusted app context"), so the app cannot be
    /// inferred here and is not guessed.
    #[arg(long, value_name = "APP_UUID")]
    cron_app: Option<String>,
    /// Make the dev tunnel reachable by every member of the chosen app —
    /// not just this sandbox or dev device. The chosen app is an app where
    /// the module's route-local switch is on (Dev tab). A remote end user
    /// also needs the module's web bundle, so --shared publishes each
    /// module's built web bundle to the CDN too. Only meaningful with
    /// --tunnel; in local-only mode this has no effect (a warning says so).
    /// Off by default — today's behavior.
    #[arg(long)]
    shared: bool,
    /// Deprecated alias for --shared, kept for one release.
    #[arg(long, hide = true)]
    share: bool,
    /// Watch module sources and rebuild/restart on change (used with
    /// --all). On by default so the compose runner hot-reloads; pass
    /// --watch=false for a one-shot run.
    #[arg(
        long,
        num_args = 0..=1,
        default_value_t = true,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    watch: bool,
    /// Skip the co-located contribution/slot cross-check at boot. Also honored via MS_SKIP_CAPABILITY_CHECK=1.
    #[arg(long)]
    skip_capability_check: bool,
}

const DEFAULT_LOCAL_URL: &str = "http://localhost";
pub(crate) const DEFAULT_MODULE_PORT: u16 = 9080;

// Inner-runner port layout, matching the retired dev-runner.sh: modules
// bind sequentially from 18080 in go.work order, esbuild livereload
// servers from 8090 (per web-enabled module), the livereload hub fans their
// beats into the ONE stream the console listens on (:8089, host-published as
// 9089), and the dev-proxy multiplexes the modules on 8080 (host 9080).
pub(crate) const INTERNAL_PORT_BASE: u16 = 18080;
/// The console's single `EventSource` target (host 9089). Owned by the hub.
const LR_HUB_PORT: u16 = 8089;
const LR_PORT_BASE: u16 = LR_HUB_PORT + 1;
pub(crate) const PROXY_PORT_DEFAULT: u16 = 8080;

/// Where the runner's dev-proxy and livereload hub listen. In a container they
/// must take every interface or the published ports reach nothing; on a bare
/// machine only that machine may connect.
fn listen_ip(in_container: bool) -> Ipv4Addr {
    if in_container {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::LOCALHOST
    }
}

/// Docker writes `/.dockerenv` into its containers, Podman `/run/.containerenv`.
fn in_container() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

/// Route prefix multiplexing modules on one port. The proxy parses it off
/// incoming targets and tunnel registration embeds it in each module's
/// local_url — dispatch forwards to exactly what was registered, so the
/// two must agree.
pub(crate) const MODULE_ROUTE_PREFIX: &str = "/_m/";

/// Per-module platform-token file. The name is a host↔container contract:
/// the outer run writes it into `.secret/` next to go.work, and the inner
/// runner points each module's MS_PLATFORM_TOKEN_FILE at it through the
/// `.:/modules` bind mount.
pub(crate) fn platform_token_file(root: &Path, slug: &str) -> PathBuf {
    root.join(".secret")
        .join(format!("ms-platform-token-{slug}"))
}

/// Per-module internal-secret file. Like the platform-token file above, this
/// is a host↔container contract carried by the `.:/modules` bind mount.
pub(crate) fn internal_secret_file(root: &Path, slug: &str) -> PathBuf {
    root.join(".secret")
        .join(format!("ms-internal-secret-{slug}"))
}

pub(crate) fn read_internal_secret(root: &Path, slug: &str) -> Option<String> {
    std::fs::read_to_string(internal_secret_file(root, slug))
        .ok()
        .map(|secret| secret.trim().to_string())
        .filter(|secret| !secret.is_empty())
}

/// THE precedence rule for one module's internal secret, kept in one place
/// because both consumers (the runner's module env + log shipper, and the
/// capability probe's request headers) must apply it identically.
///
/// The per-slug file is authoritative, and its mere PRESENCE also disables the
/// `legacy` fallback: a per-module credential that failed to read must never
/// silently degrade to a value several co-located modules could present, since
/// that shared value is exactly what dispatch rejects as an ambiguous caller
/// identity. `legacy` is the runner's own `MS_INTERNAL_SECRET` env — a shared
/// infrastructure value the non-tunnel local-platform compose stack still
/// sets, honored only when this module has no file of its own.
pub(crate) fn resolve_internal_secret(
    root: &Path,
    slug: &str,
    legacy: Option<&str>,
) -> Option<String> {
    if internal_secret_file(root, slug).exists() {
        return read_internal_secret(root, slug);
    }
    legacy.map(str::to_string)
}

/// Test helper for the per-module internal-secret file contract. Production
/// tunnel startup publishes this file atomically with its token and receipt.
#[cfg(test)]
fn write_internal_secret(file: &Path, secret: &str, slug: &str) -> Result<()> {
    std::fs::write(file, secret)
        .with_context(|| format!("dev: write internal secret file for {slug}"))
}

fn capability_skip_file(root: &Path) -> PathBuf {
    root.join(".secret").join("ms-skip-capability-check")
}

/// Owns every background task and durable file published by one outer dev
/// run after tunnel registration starts.
///
/// This guard is installed before the first per-module credential/receipt is
/// written. Consequently every `?` after that point follows the same teardown
/// order: stop publishers/watchers, close raw or supervised tunnels, then let
/// the ownership-aware release store remove this run's receipt and credentials.
/// The capability marker is removed last. `shutdown` is explicit on the happy
/// path so its tunnel verdict can be reported; `Drop` is the fail-safe for
/// partial install, marker, compose-spawn, and compose-wait failures.
struct OuterSessionTeardown {
    opened_tunnels: Option<OpenedTunnels>,
    supervisors: Option<supervisor::SupervisorSet>,
    share: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)>,
    publisher: Option<client::PublisherHandle>,
    releases: Option<Arc<release_session::ReleaseSessionStore>>,
    capability_marker: Option<PathBuf>,
}

impl OuterSessionTeardown {
    fn new(releases: Option<Arc<release_session::ReleaseSessionStore>>) -> Self {
        Self {
            opened_tunnels: None,
            supervisors: None,
            share: None,
            publisher: None,
            releases,
            capability_marker: None,
        }
    }

    fn releases(&self) -> Option<&Arc<release_session::ReleaseSessionStore>> {
        self.releases.as_ref()
    }

    fn tunnel_verdict(&self) -> (Vec<String>, usize) {
        match &self.supervisors {
            Some(set) => (set.dead_slugs(), set.len()),
            None => (Vec::new(), 0),
        }
    }

    fn shutdown(&mut self) {
        if let Some(publisher) = self.publisher.take() {
            publisher.shutdown();
        }
        if let Some((stop, handle)) = self.share.take() {
            stop.store(true, Ordering::SeqCst);
            let _ = handle.join();
        }

        // `opened_tunnels` is populated during the credential/receipt install
        // loop and moved into `supervisors` only after every module succeeds.
        // An error midway through that loop must explicitly close all already
        // registered sockets before their runtime is dropped.
        if let Some(opened) = self.opened_tunnels.take() {
            for session in &opened.sessions {
                session.handle.shutdown();
            }
            opened.runtime.block_on(async {
                tokio::time::sleep(Duration::from_millis(200)).await;
            });
        }
        if let Some(set) = self.supervisors.take() {
            set.shutdown();
        }

        // The watcher and supervisors carry Arc clones of this store. Stop
        // them first so no reconnect/share write can race the final
        // ownership-aware compare/delete.
        if let Some(store) = self.releases.take() {
            store.close_all();
        }
        if let Some(path) = self.capability_marker.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for OuterSessionTeardown {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// How often the supervisor polls module sources for changes — matches the
/// shell runner's air `poll_interval = 2000`.
const REBUILD_POLL: Duration = Duration::from_millis(2000);
/// How often the supervisor checks the stop flag and child liveness.
const SUPERVISE_TICK: Duration = Duration::from_millis(200);

pub fn run(args: DevArgs) -> Result<()> {
    let cwd = args
        .dir
        .clone()
        .unwrap_or_else(|| std::env::current_dir().expect("cwd"));

    if let Some(DevCommand::Down(down)) = &args.command {
        return run_down(&cwd, down.volumes);
    }

    if !cwd.join("go.work").exists() {
        return Err(anyhow!(
            "{} has no go.work. Run from a module workspace or pass --dir.",
            cwd.display()
        ));
    }

    if args.all {
        run_inner(&cwd, &args)
    } else {
        run_outer(&cwd, &args)
    }
}

// ── Outer mode: host runs `docker compose up` ───────────────────────

#[derive(Debug)]
struct WorkspaceMetadata {
    parsed: Vec<(workspace::WorkspaceModule, module_meta::ModuleMeta)>,
    missing_main: Vec<workspace::WorkspaceModule>,
}

fn read_workspace_metadata(
    root: &Path,
    modules: &[workspace::WorkspaceModule],
) -> Result<WorkspaceMetadata> {
    let mut parsed = Vec::with_capacity(modules.len());
    let mut missing_main = Vec::new();
    for module in modules {
        let main_go = module.abs_dir.join("main.go");
        match std::fs::metadata(&main_go) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing_main.push(module.clone());
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("dev: inspect {}", main_go.display()));
            }
            Ok(_) => {}
        }
        let meta = module_meta::read_module_meta(&module.abs_dir, root)
            .with_context(|| format!("dev: validate module {}", module.dir.display()))?;
        parsed.push((module.clone(), meta));
    }
    Ok(WorkspaceMetadata {
        parsed,
        missing_main,
    })
}

/// `--shared` effective flag: true if either `--shared` or its deprecated
/// `--share` alias was given.
fn effective_shared(args: &DevArgs) -> bool {
    args.shared || args.share
}

/// `--shared` (and its `--share` alias) only mean something for a prod
/// dev-tunnel: a remote viewer can't reach the dev's localhost, so the
/// tunnel must be scoped to the app and the bundle must go to the CDN. In
/// local-only mode the browser IS on the dev's machine and the localhost
/// bundle serves fine, so this warns rather than errors.
fn shared_needs_tunnel_warning(shared: bool, tunnel: bool) -> bool {
    shared && !tunnel
}

fn run_outer(root: &Path, args: &DevArgs) -> Result<()> {
    // --share is --shared's hidden alias for one release (see DevArgs); print
    // the migration notice once, up front, regardless of --tunnel.
    if args.share {
        eprintln!(
            "{} --share is now --shared; --share will be removed in a later release.",
            warn_prefix()
        );
    }
    let shared = effective_shared(args);

    // A workspace has one compose project and one bind-mounted control plane.
    // Hold this through compose teardown so concurrent outer invocations can
    // never consume each other's tunnel/client markers or credentials.
    let _workspace_lock = client::lock_workspace(root)?;
    let all_modules = workspace::discover_dev_modules(root)?;
    let metadata = read_workspace_metadata(root, &all_modules)?;

    let mut ready = Vec::new();
    let mut skipped = Vec::new();
    skipped.extend(metadata.missing_main.into_iter().map(|module| {
        (
            module.dir.display().to_string(),
            "no main.go — add it to make this go.work entry a module",
        )
    }));
    for (module, meta) in metadata.parsed {
        if meta.id.is_empty() {
            skipped.push((
                module.dir.display().to_string(),
                "no ID — if the slug was renamed, use `mirrorstack app module rename`; register is only for a brand-new module",
            ));
        } else {
            ready.push(module);
        }
    }

    eprintln!(
        "{} found {} modules in go.work ({} ready, {} skipped)",
        ok_mark(),
        style(all_modules.len()).cyan().bold(),
        ready.len(),
        skipped.len()
    );
    for m in &ready {
        eprintln!("  {} {}", style("✓").green(), m.dir.display());
    }
    for (dir, reason) in &skipped {
        eprintln!(
            "  {} {} ({})",
            style("–").yellow(),
            dir,
            style(reason).dim()
        );
    }

    for dir in modules_missing_from_go_work(root, &all_modules) {
        eprintln!(
            "{} {dir} has a go.mod but is not in go.work — add ./{dir} to run it",
            warn_prefix()
        );
    }

    if ready.is_empty() {
        return Err(anyhow!(
            "no registered modules to run. Run `mirrorstack app module register` first."
        ));
    }

    // --auto-port: resolve the host port once, before anything registers a
    // local_url, so the tunnel and compose agree on it.
    let auto_port = if args.auto_port {
        let port = pick_free_port(DEFAULT_MODULE_PORT)?;
        eprintln!("{} --auto-port: runner on host port {port}", ok_mark());
        Some(port)
    } else {
        None
    };
    let auto_local_url = auto_port.map(|p| format!("{DEFAULT_LOCAL_URL}:{p}"));

    if shared_needs_tunnel_warning(shared, args.tunnel) {
        eprintln!(
            "{} --shared has no effect without --tunnel: local-only dev serves the bundle from localhost.",
            warn_prefix()
        );
    }

    // Every outer run starts compose, client or not: refuse a missing runner
    // binary here, before tunnels open, instead of letting Docker bind an
    // empty directory over `/usr/local/bin/mirrorstack`.
    client::preflight_compose_runner(root)?;

    // Compose files created before the outer/inner split commonly hardcode
    // `mirrorstack dev --all --watch`. Publish the host's explicit choice over
    // the bind-mounted control directory so both `--watch` and
    // `--watch=false` survive that compatibility command unchanged.
    let _watch_mode = client::WatchModeGuard::publish(root, args.watch)?;

    // Declaring a client opts a tunnel run into the host/runner publication
    // handshake. The marker is written before compose starts so the inner
    // runner can build with its Node toolchain; local-only dev never creates
    // it and keeps the existing module-only behavior.
    let client_run = if args.tunnel {
        client::ClientRun::prepare(root, &ready)?
    } else {
        client::disable(root)?;
        None
    };
    let previous_runner_instances = match client_run.as_ref() {
        Some(_) => client::existing_runner_instances(root)?,
        None => Default::default(),
    };

    // Per-module platform-token and internal-secret files. Each tunnel session gets its OWN
    // dispatch-minted service token, so each module process must read the
    // token for ITS session. The old behavior wrote a single shared file
    // (only the first module's token), which authenticated whichever module
    // registered first and 401'd every other module on every
    // platform-initiated call (lifecycle install, manifest read, dev-tunnel
    // API). The files land in `root/.secret/` and reach the runner through
    // the `.:/modules` bind mount; the inner runner (`run_inner`) points
    // each module's MS_PLATFORM_TOKEN_FILE at `.secret/ms-platform-token-<slug>`.
    // One MS_INTERNAL_SECRET per module, minted only in tunnel mode. The files
    // are published with the matching tunnel token and release receipt after
    // registration, before compose starts and reads them.
    let internal_secrets = if args.tunnel {
        std::fs::create_dir_all(root.join(".secret"))
            .context("dev: create .secret directory for tunnel credentials")?;
        let slugs: Vec<_> = ready
            .iter()
            .map(|m| m.dir.file_name().unwrap().to_string_lossy())
            .collect();
        mint_internal_secrets(slugs.iter().map(|slug| slug.as_ref()))?
    } else {
        HashMap::new()
    };

    // Shared with both the tunnel supervisors (which fill it on every
    // successful reconnect) and the --share watcher (which drains it). Built
    // unconditionally so the supervisor never has to care whether --share is
    // on; with the watcher absent nothing drains it and it stays a handful of
    // slugs.
    let share_invalidator = Arc::new(supervisor::ShareInvalidator::default());
    let client_sessions = Arc::new(supervisor::SessionTracker::default());
    let release_sessions = if args.tunnel {
        Some(Arc::new(release_session::ReleaseSessionStore::new(root)?))
    } else {
        None
    };
    let mut teardown = OuterSessionTeardown::new(release_sessions);

    // Register tunnels before compose so auth failures surface early.
    if args.tunnel {
        let opened = open_tunnels(
            root,
            &ready,
            args.local_url.as_deref().or(auto_local_url.as_deref()),
            &internal_secrets,
            shared,
        )?;
        teardown.opened_tunnels = Some(opened);

        // `open_tunnels` builds sessions and targets together, so zip is aligned.
        {
            let opened = teardown
                .opened_tunnels
                .as_ref()
                .expect("newly opened tunnel set");
            let releases = teardown.releases().expect("tunnel release-session store");
            for (target, session) in opened.targets.iter().zip(opened.sessions.iter()) {
                client_sessions.seed(&target.slug, &session.handle.session_id);
                let internal_secret = internal_secrets
                    .get(&target.slug)
                    .expect("opened tunnel has its minted internal secret");
                let internal_secret_path = internal_secret_file(root, &target.slug);
                releases.install_with_token(
                    release_session::SessionOpen {
                        slug: &target.slug,
                        module_id: &target.module_id,
                        session_id: &session.handle.session_id,
                        local_url: &target.local_url,
                        module_dir: &target.module_dir,
                        watch: args.watch,
                        share: shared,
                    },
                    release_session::SessionCredentials {
                        token_file: &target.token_file,
                        platform_token: &session.handle.service_token,
                        internal_secret_file: &internal_secret_path,
                        internal_secret,
                    },
                )?;
                eprintln!(
                    "{} published tunnel credentials for {} → {}",
                    ok_mark(),
                    style(&target.slug).cyan(),
                    style(target.token_file.display()).dim()
                );
            }
        }

        // From here on each module's tunnel is supervised: a server close no
        // longer ends the session for good, and a module that cannot be
        // brought back says so instead of idling quietly.
        let releases = teardown
            .releases()
            .expect("tunnel release-session store")
            .clone();
        let OpenedTunnels {
            sessions,
            targets,
            runtime,
            dispatch_base,
            creds,
        } = teardown
            .opened_tunnels
            .take()
            .expect("published tunnel set");
        teardown.supervisors = Some(supervisor::spawn(
            runtime,
            sessions,
            targets,
            supervisor::ReconnectCtx {
                dispatch_base,
                // One copy for every supervisor: the platform rotates the
                // refresh token, so parallel refreshes would invalidate each
                // other's.
                creds: supervisor::SharedCredentials::new(creds),
                share: share_invalidator.clone(),
                clients: client_sessions.clone(),
                releases,
            },
        ));
    }

    // Compose files in existing module workspaces predate this flag and do
    // not forward arbitrary host env. A bind-mounted marker crosses the same
    // host→runner boundary as platform tokens without rewriting user compose.
    let skip_file = capability_skip_file(root);
    if args.skip_capability_check {
        // Register ownership before the first fallible filesystem operation;
        // even a partial marker write is removed by the lifecycle guard.
        teardown.capability_marker = Some(skip_file);
        std::fs::create_dir_all(root.join(".secret"))
            .context("dev: create .secret directory for capability-check marker")?;
        std::fs::write(
            teardown
                .capability_marker
                .as_ref()
                .expect("owned capability marker"),
            b"1",
        )
        .context("dev: write capability-check marker for inner runner")?;
    }

    // With --shared on a live tunnel, spin up the host-side bundle watcher.
    // It's the only process holding the user access token (credentials.json,
    // never mounted into the runner) AND able to read each module's built
    // web/dist/index.js (via the compose bind mount) AND aware of the tunnel
    // session registration whose bundleUrl the confirm step updates — so the
    // upload belongs here, not in the container (see share.rs). Best-effort:
    // a share failure never blocks the tunnel.
    teardown.share = if args.tunnel && shared {
        let targets = build_share_targets(root, &ready, args.watch);
        if targets.is_empty() {
            eprintln!(
                "{} --shared: no module ships a web bundle — nothing to share",
                warn_prefix()
            );
            None
        } else {
            let apps_base = resolve_base(ENV_APPS_API_URL, DEFAULT_APPS_API_BASE);
            let stop = Arc::new(AtomicBool::new(false));
            let handle = share::spawn_watcher(
                apps_base,
                targets,
                stop.clone(),
                share_invalidator.clone(),
                client_sessions.clone(),
                teardown
                    .releases()
                    .expect("tunnel release-session store")
                    .clone(),
            );
            Some((stop, handle))
        }
    } else {
        None
    };

    eprintln!("{} starting docker compose…", ok_mark());
    let mut compose = Command::new("docker");
    compose
        // The outer workspace lock dies with this process, but containers can
        // survive a crash. A fresh runner must consume this run's new pointer.
        .args(COMPOSE_UP_ARGS)
        .current_dir(root)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    // A compose-level MS_INTERNAL_SECRET would reach EVERY module and cannot
    // serve as a per-caller identity credential. The inner runner instead
    // reads each module's `.secret/ms-internal-secret-<slug>` file.
    if args.skip_capability_check {
        compose.env("MS_SKIP_CAPABILITY_CHECK", "1");
    }
    if let Some(port) = auto_port {
        compose.env("MS_DEV_PORT", port.to_string());
    }

    let mut compose_child = compose.spawn().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            anyhow!("`docker` not found on PATH. Install Docker Desktop before running dev.")
        }
        _ => anyhow!("dev: docker compose up: {e}"),
    })?;

    // Initial publication is a startup gate: a declared client must be
    // installable before this tunnel is reported healthy. Start the publisher
    // first so each confirmed target becomes supervised immediately, even
    // while a later target is still building. The runner handshake prevents a
    // stale bind-mounted `.mirrorstack-linux` from turning that wait into the
    // generic ten-minute build timeout.
    let apps_base = resolve_base(ENV_APPS_API_URL, DEFAULT_APPS_API_BASE);
    let mut client_error = None;
    let client_publisher = match client_run.as_ref() {
        Some(run) => {
            match client::await_runner(run, &mut compose_child, root, &previous_runner_instances)
                .and_then(|()| {
                    let publisher = client::spawn_publisher(
                        run.run_id().to_string(),
                        client_sessions.clone(),
                        apps_base.clone(),
                    )?;
                    match client::publish_initial(
                        run,
                        &client_sessions,
                        &mut compose_child,
                        &apps_base,
                        &publisher,
                    ) {
                        Ok(()) => Ok(publisher),
                        Err(error) => {
                            publisher.shutdown();
                            Err(error)
                        }
                    }
                }) {
                Ok(publisher) => Some(publisher),
                Err(error) => {
                    client_error = Some(error);
                    if let Err(stop_error) = stop_compose(root) {
                        eprintln!(
                            "{} graceful compose teardown failed: {stop_error:#}",
                            warn_prefix()
                        );
                        let _ = compose_child.kill();
                    }
                    None
                }
            }
        }
        None => None,
    };
    teardown.publisher = client_publisher;

    let compose_status = compose_child
        .wait()
        .context("dev: wait for docker compose")?;

    // Snapshot the supervision verdict before tearing it down — `shutdown`
    // consumes the set.
    let (dead_slugs, tunnel_count) = teardown.tunnel_verdict();
    teardown.shutdown();

    if let Some(error) = client_error {
        return Err(error);
    }

    let compose = if compose_status.success() {
        Ok(())
    } else {
        Err(anyhow!(
            "docker compose exited with status {}",
            compose_status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".into())
        ))
    };
    session_result(compose, &dead_slugs, tunnel_count)
}

/// What the session ends with. One that lost a tunnel did not do what was
/// asked, however clean compose's own exit was: exit non-zero so scripts and CI
/// see it. A compose failure stays the error; the lost tunnels are still said.
fn session_result(compose: Result<()>, dead_slugs: &[String], tunnel_count: usize) -> Result<()> {
    if dead_slugs.is_empty() {
        return compose;
    }
    let lost = anyhow!(
        "dev: {} of {tunnel_count} tunnel(s) went permanently offline this session: {}. Routed calls to them returned 503 tunnel_offline and their ms.Emit returned 403 unknown_sender. Re-run `mirrorstack dev --tunnel`.",
        dead_slugs.len(),
        dead_slugs.join(", ")
    );
    match compose {
        Ok(()) => Err(lost),
        Err(error) => {
            eprintln!("{} {lost}", warn_prefix());
            Err(error)
        }
    }
}

/// Build the `--share` watcher's target list from the ready modules: one
/// entry per web-bundle-shipping module, carrying its slug, catalog id, and
/// the host path to its built bundle. Modules that ship no web bundle
/// (`ShareTarget::for_module` returns None) or whose id can't be resolved
/// (shouldn't happen — `open_tunnels` already resolved every id) are skipped.
fn build_share_targets(
    root: &Path,
    ready: &[workspace::WorkspaceModule],
    watch: bool,
) -> Vec<share::ShareTarget> {
    let mut targets = Vec::new();
    for m in ready {
        let slug = m.dir.file_name().unwrap().to_string_lossy().to_string();
        let Ok(module_id) = module_meta::read_module_id(&m.abs_dir, root) else {
            continue;
        };
        if let Some(t) = share::ShareTarget::for_module(&m.abs_dir, slug, module_id, watch) {
            targets.push(t);
        }
    }
    targets
}

// ── Inner mode: inside Docker, run modules directly ─────────────────

/// Everything one module's supervisor thread needs to build, run, watch,
/// and restart its process.
struct ModuleSpec {
    slug: String,
    /// Absolute module directory (build cwd and process cwd).
    dir: PathBuf,
    /// Where `go build -o` drops the binary (temp dir, per slug).
    bin: PathBuf,
    /// Env set on the module process (PORT, MS_PLATFORM_TOKEN_FILE, infra).
    envs: Vec<(String, String)>,
    /// #36 log shipper sink; None → terminal only.
    sink: Option<log_shipper::LogSink>,
    watch: bool,
    stop: Arc<AtomicBool>,
    /// App UUID for local cron firing, from --cron-app. None = disabled,
    /// which is the default and the pre-existing behaviour.
    cron_app: Option<String>,
    /// The module's internal port, so the ticker can reach its cron routes.
    port: u16,
}

fn run_inner(root: &Path, args: &DevArgs) -> Result<()> {
    let watch = client::effective_watch(root, args.watch)?;
    let all_modules = workspace::discover_dev_modules(root)?;
    let metadata = read_workspace_metadata(root, &all_modules)?;

    // Ready modules carry their platform id so the shipper sink below
    // doesn't have to re-parse main.go per module.
    let mut ready = Vec::new();
    for module in metadata.missing_main {
        eprintln!(
            "{} skipping {} (no main.go)",
            warn_prefix(),
            module.dir.display()
        );
    }
    for (module, meta) in metadata.parsed {
        if meta.id.is_empty() {
            eprintln!(
                "{} skipping {} (no ID)",
                warn_prefix(),
                module.dir.display()
            );
        } else {
            ready.push((module, meta.id));
        }
    }

    if ready.is_empty() {
        return Err(anyhow!("no registered modules to run"));
    }

    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://mirrorstack:mirrorstack@postgres:5432/ms_app_modules?sslmode=disable".into()
    });

    // Dev log shipping: tap each module's stdout/stderr and POST batches to
    // dispatch's ingest, which authenticates the session selected by that
    // module's ID against THAT module's own InternalSecret — so the shipper's
    // credential is per-module too, not a shared infrastructure value. See
    // `resolve_internal_secret` for the file-over-env precedence.
    let log_dispatch_url = std::env::var("MS_DISPATCH_URL").unwrap_or_default();
    let legacy_internal_secret = std::env::var("MS_INTERNAL_SECRET")
        .ok()
        .filter(|secret| !secret.is_empty());
    let module_internal_secrets: HashMap<String, String> = ready
        .iter()
        .filter_map(|(m, _)| {
            let slug = m.dir.file_name().unwrap().to_string_lossy().to_string();
            let secret = resolve_internal_secret(root, &slug, legacy_internal_secret.as_deref())?;
            Some((slug, secret))
        })
        .collect();
    if log_dispatch_url.is_empty() || module_internal_secrets.is_empty() {
        eprintln!(
            "{} log shipping disabled (MS_DISPATCH_URL unset or no module internal secret resolved) — the dev console Logcat will stay empty",
            warn_prefix()
        );
    }
    let log_client = http::client(Duration::from_secs(5)).ok();

    eprintln!(
        "{} starting {} {}{}",
        ok_mark(),
        ready.len(),
        if ready.len() == 1 {
            "module"
        } else {
            "modules"
        },
        if watch { " (hot-reload)" } else { "" }
    );

    let stop = Arc::new(AtomicBool::new(false));
    let client_modules: Vec<_> = ready.iter().map(|(module, _)| module.clone()).collect();
    let client_builders = client::build_in_runner(root, &client_modules, watch, stop.clone())?;
    let web_children: Arc<Mutex<Vec<Child>>> = Arc::new(Mutex::new(Vec::new()));
    let mut supervisors = Vec::new();
    let mut routes: HashMap<String, u16> = HashMap::new();
    let mut lr_port = LR_PORT_BASE;
    let mut lr_upstreams: Vec<(String, u16)> = Vec::new();

    for (i, (m, module_id)) in ready.iter().enumerate() {
        let slug = m.dir.file_name().unwrap().to_string_lossy().to_string();
        // Deterministic internal port: go.work order, from 18080.
        let port = INTERNAL_PORT_BASE + u16::try_from(i).expect("module count fits u16");
        routes.insert(slug.clone(), port);

        let internal_secret = module_internal_secrets.get(&slug);
        let sink = log_client.as_ref().and_then(|client| {
            internal_secret.and_then(|secret| {
                log_shipper::spawn(
                    client.clone(),
                    log_dispatch_url.clone(),
                    module_id.clone(),
                    secret.clone(),
                )
            })
        });

        // Each module reads its OWN per-session platform token — dispatch
        // mints a distinct service token per tunnel, so a shared file would
        // authenticate only the first module and 401 the rest. The files
        // are written by the outer run (host) and arrive via the bind mount.
        let token_file = platform_token_file(root, &slug);

        // `module_id` is what read_module_meta sourced from the workspace
        // root's .env (its MS_MODULE_ID_<SLUG> keyed entry) — pass the plain
        // value through to the spawned process (see module_process_envs) so
        // the module's own os.Getenv("MS_MODULE_ID") at runtime resolves.
        // The <SLUG> suffix is a root-.env bookkeeping detail; it never
        // reaches the child process.
        let mut envs: Vec<(String, String)> = module_process_envs(
            &db_url,
            port,
            module_id,
            token_file.is_file().then_some(token_file.as_path()),
            internal_secret.map(String::as_str),
        );
        // Pass through shared infrastructure and platform-plane values from
        // compose. MS_INTERNAL_SECRET is deliberately excluded: this runs
        // after module_process_envs, so Command::env's last-wins behavior
        // would let a stale shared value override the module's own secret and
        // make the caller identity ambiguous again.
        append_passthrough_env(&mut envs);

        eprintln!("  {} {} on internal :{}", style("✓").green(), slug, port);

        let spec = ModuleSpec {
            slug: slug.clone(),
            dir: m.abs_dir.clone(),
            bin: std::env::temp_dir().join(format!("ms-dev-{slug}")),
            envs,
            sink,
            watch,
            stop: stop.clone(),
            cron_app: args.cron_app.clone(),
            port,
        };
        supervisors.push(thread::spawn(move || supervise_module(spec)));

        let web_dir = m.abs_dir.join("web");
        if let Some(pipeline) = web_pipeline(&web_dir, watch) {
            if watch {
                eprintln!(
                    "  {} {} web watcher (livereload :{})",
                    style("✓").green(),
                    slug,
                    lr_port
                );
            } else {
                eprintln!("  {} {} web build (one-shot)", style("✓").green(), slug);
            }
            if watch {
                lr_upstreams.push((slug.clone(), lr_port));
            }
            spawn_web_builder(
                slug,
                web_dir,
                pipeline,
                lr_port,
                watch,
                web_children.clone(),
                stop.clone(),
            );
            lr_port += 1;
        }
    }

    // The /_m/<slug> multiplexer on the runner's single exposed port.
    let proxy_port = std::env::var("PROXY_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(PROXY_PORT_DEFAULT);
    if !lr_upstreams.is_empty() {
        // Best-effort: a taken :8089 only costs the browser auto-reload.
        match livereload::spawn(LR_HUB_PORT, lr_upstreams, stop.clone()) {
            Ok(addr) => eprintln!(
                "{} livereload hub on :{} (all web modules)",
                ok_mark(),
                addr.port()
            ),
            Err(e) => eprintln!("{} livereload hub unavailable: {e:#}", style("!").yellow()),
        }
    }
    let route_count = routes.len();
    let check_routes = routes.clone();
    let proxy_port = proxy::spawn(proxy_port, routes)?;
    eprintln!(
        "{} dev-proxy listening on :{} ({} routes)",
        ok_mark(),
        proxy_port.port(),
        route_count
    );

    // Installed BEFORE the contribution check so a Ctrl-C during its readiness
    // wait is buffered on the channel and breaks the loop immediately below,
    // instead of killing the process with the module children still running.
    let (tx, rx) = mpsc::channel::<()>();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .context("dev: install ctrl-c handler")?;

    // A failed check falls straight through to the shared teardown below and
    // its error becomes this function's — dev must not keep serving a
    // workspace whose contributions cannot land.
    let contribution_result = check_contributions(root, &check_routes, args, &rx);
    if matches!(contribution_result, Ok(CheckOutcome::Complete)) {
        // Wait for Ctrl-C, or for every supervisor to finish (a supervisor
        // only returns on its own in one-shot mode, after its module exits).
        loop {
            if supervisors.iter().all(|h| h.is_finished()) {
                break;
            }
            match rx.recv_timeout(SUPERVISE_TICK) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }
    }

    // Tear down the whole tree: supervisors kill their module children,
    // then the esbuild watchers go.
    stop.store(true, Ordering::SeqCst);
    for h in supervisors {
        let _ = h.join();
    }
    for h in client_builders {
        let _ = h.join();
    }
    for child in web_children.lock().unwrap().iter_mut() {
        kill_wait(child);
    }
    // All shipper senders die with the supervisors and the forwarder
    // threads (EOF on the killed children's pipes); give the shipper
    // threads a beat to hit their Disconnected branch and flush the
    // final batch before the process exits.
    thread::sleep(Duration::from_millis(300));

    contribution_result.map(|_| ())
}

fn capability_check_skipped(flag: bool, env: Option<&str>) -> bool {
    flag || env.is_some_and(|value| {
        let value = value.trim();
        !value.is_empty() && value != "0" && !value.eq_ignore_ascii_case("false")
    })
}

/// How long boot waits for every module to serve its manifest. Generous enough
/// to cover the first cold `go build` of a workspace, short enough that a
/// module that will never answer (auth failing closed, a crash loop) does not
/// stall dev indefinitely.
const CONTRIBUTION_CHECK_BUDGET: Duration = Duration::from_secs(20);

/// Cross-check every co-located module's declared `ContributesTo` against the
/// hosts' declared `Provide` slots, and fail boot when a contribution targets a
/// slot its resolvable host does not declare. Until this existed the failure
/// mode was silence: the host's reader returns an empty list for "typo'd slot"
/// exactly as it does for "not installed".
#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckOutcome {
    Complete,
    Interrupted,
}

fn check_contributions(
    root: &Path,
    routes: &HashMap<String, u16>,
    args: &DevArgs,
    rx: &mpsc::Receiver<()>,
) -> Result<CheckOutcome> {
    use crate::commands::module::capabilities::index::{self, Resolved, Tier};
    use crate::commands::module::capabilities::{resolve, wire::Manifest};

    let skip_env = std::env::var("MS_SKIP_CAPABILITY_CHECK").ok();
    if capability_check_skipped(args.skip_capability_check, skip_env.as_deref())
        || capability_skip_file(root).is_file()
    {
        return Ok(CheckOutcome::Complete);
    }
    // A token file is written only by outer tunnel setup. Without one the
    // SDK cannot authenticate this internal route, so polling merely spends
    // the entire boot budget on a state that cannot become ready.
    if !routes
        .keys()
        .any(|slug| platform_token_file(root, slug).is_file())
    {
        eprintln!(
            "{} contribution check skipped (no dev tunnel platform token)",
            warn_prefix()
        );
        return Ok(CheckOutcome::Complete);
    }
    let client = http::client(Duration::from_secs(2))?;
    let deadline = Instant::now() + CONTRIBUTION_CHECK_BUDGET;
    let mut pending = routes.clone();
    let mut resolved = Vec::new();
    let mut last_reason: HashMap<String, String> = HashMap::new();
    while !pending.is_empty() && Instant::now() < deadline {
        match rx.try_recv() {
            Ok(()) | Err(mpsc::TryRecvError::Disconnected) => {
                return Ok(CheckOutcome::Interrupted);
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
        let probes: Vec<_> = pending
            .iter()
            .map(|(slug, port)| (slug.clone(), *port))
            .collect();
        for (slug, port) in probes {
            let url = format!("http://127.0.0.1:{port}{}", resolve::MANIFEST_PATH);
            let Ok(response) = resolve::request_headers(client.get(url), root, &slug).send() else {
                continue;
            };
            if !response.status().is_success() {
                // 503 here is the SDK failing closed on an unreadable
                // MS_PLATFORM_TOKEN_FILE — a plain (non-tunnel) `dev` leaves
                // modules in exactly that state, so record it for the warning.
                last_reason.insert(
                    slug,
                    format!("HTTP {} on :{port}", response.status().as_u16()),
                );
                continue;
            }
            match response.json::<Manifest>() {
                Ok(manifest) => {
                    let keys: Vec<_> = manifest.versions.keys().cloned().collect();
                    let version =
                        module_meta::latest_version(&keys).unwrap_or_else(|| "unknown".into());
                    resolved.push(Resolved {
                        slug: if manifest.slug.is_empty() {
                            slug.clone()
                        } else {
                            manifest.slug.clone()
                        },
                        id: manifest.id.clone(),
                        version: version.trim_start_matches('v').into(),
                        tier: Tier::L,
                        manifest,
                    });
                    pending.remove(&slug);
                }
                Err(error) => {
                    last_reason.insert(slug, format!("manifest did not parse: {error}"));
                }
            }
        }
        if !pending.is_empty() {
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Ok(CheckOutcome::Interrupted);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }

    // An unreachable module is never fatal: it may still be compiling, and a
    // capability check must not be the thing that stops a dev session.
    for slug in pending.keys() {
        let reason = last_reason
            .get(slug)
            .map_or_else(|| "no response".into(), |reason| printable(reason));
        eprintln!(
            "{} contribution check skipped {slug} ({reason})",
            warn_prefix()
        );
    }
    if resolved.is_empty() {
        return Ok(CheckOutcome::Complete);
    }

    let report = printable_report(&resolved);
    // A contribution into a host outside this workspace is legal in dev — the
    // install-time gate is what checks those.
    for diagnostic in report
        .diagnostics
        .iter()
        .filter(|d| d.code == "host_unresolvable")
    {
        eprintln!("{} {}", warn_prefix(), diagnostic.detail);
    }
    for diagnostic in report
        .diagnostics
        .iter()
        .filter(|d| d.code == "payload_mismatch")
    {
        eprintln!(
            "{} {} {}",
            warn_prefix(),
            style(&diagnostic.module).cyan().bold(),
            diagnostic.detail
        );
    }

    let failures: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.severity == index::Severity::Error && d.code == "slot_unknown")
        .collect();
    if !failures.is_empty() {
        eprintln!();
        for diagnostic in &failures {
            eprintln!(
                "{} {} {}",
                style("error:").red().bold(),
                style(&diagnostic.module).cyan().bold(),
                diagnostic.detail
            );
        }
        eprintln!(
            "  {}",
            style(
                "fix the slot name (or declare it on the host with ms.Provide); \
                 pass --skip-capability-check to boot anyway"
            )
            .dim()
        );
        eprintln!();
        return Err(anyhow!(
            "contribution check failed: {} contribution(s) target a slot their host does not declare",
            failures.len()
        ));
    }

    let unfilled: Vec<_> = report
        .slots
        .iter()
        .filter(|slot| slot.filled_by.is_empty())
        .collect();
    eprintln!(
        "{} contributions checked — {} of {} host slots filled",
        ok_mark(),
        report.slots.len() - unfilled.len(),
        report.slots.len()
    );
    // The coverage report: unfilled slots are legal, but they had been
    // invisible, so name them.
    for slot in unfilled {
        eprintln!(
            "  {} {}/{} {}",
            style("○").yellow(),
            slot.host,
            slot.key,
            style("unfilled").dim()
        );
    }
    Ok(CheckOutcome::Complete)
}

/// The contribution report as `dev` prints it: modules write these names and
/// texts, so they lose their control characters after being compared.
fn printable_report(
    resolved: &[crate::commands::module::capabilities::index::Resolved],
) -> crate::commands::module::capabilities::index::Report {
    let mut report = crate::commands::module::capabilities::index::classify(resolved);
    for diagnostic in &mut report.diagnostics {
        diagnostic.module = printable(&diagnostic.module);
        diagnostic.detail = printable(&diagnostic.detail);
    }
    for slot in &mut report.slots {
        slot.host = printable(&slot.host);
        slot.key = printable(&slot.key);
    }
    report
}

/// Own one module's build → run → watch → restart loop.
///
/// Mirrors the air config the shell runner generated: build with
/// `go build -buildvcs=false -o <bin> .`, run the binary from the module
/// dir, poll sources every 2s (see `reload` for why polling), rebuild and
/// restart on change, and keep the old process running when a rebuild
/// fails. Every (re)start re-taps stdout/stderr into the forwarder +
/// shipper so logs keep flowing across restarts.
fn supervise_module(spec: ModuleSpec) {
    let label: &'static str = Box::leak(spec.slug.clone().into_boxed_str());
    let mut sig = spec.watch.then(|| reload::scan(&spec.dir));
    let mut child = if build_module(&spec, label) {
        start_module(&spec, label)
    } else {
        None
    };
    let mut last_scan = Instant::now();

    // 🔴 Opt-in: without --cron-app this is None and nothing changes. The
    // runner has no app binding of its own, and a cron is app-scoped, so the
    // app cannot be inferred — see DevArgs::cron_app.
    let mut ticker = spec.cron_app.as_ref().map(|app| {
        let token = spec
            .envs
            .iter()
            .find(|(key, _)| key == "MS_PLATFORM_TOKEN_FILE")
            .and_then(|(_, path)| std::fs::read_to_string(path).ok())
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty());
        cron::Ticker::new(app.clone(), spec.slug.clone(), spec.port, token)
    });

    loop {
        if spec.stop.load(Ordering::SeqCst) {
            break;
        }

        if let Some(ticker) = ticker.as_mut()
            && child.is_some()
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            for (name, outcome) in ticker.tick(now) {
                match outcome {
                    Ok(()) => eprintln!("  {} cron {}/{}", style("✓").green(), label, name),
                    // Never fatal: a cron that cannot run must not take the
                    // developer's module down with it.
                    Err(error) => eprintln!(
                        "  {} cron {}/{} failed: {error}",
                        warn_prefix(),
                        label,
                        name
                    ),
                }
            }
        }

        if let Some(c) = child.as_mut()
            && let Ok(Some(status)) = c.try_wait()
        {
            eprintln!(
                "{} module {} exited ({})",
                warn_prefix(),
                label,
                status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".into())
            );
            child = None;
        }

        // One-shot mode ends with the module; watch mode keeps polling so
        // the next edit revives a crashed (or never-built) module.
        if !spec.watch && child.is_none() {
            return;
        }

        if let Some(prev) = sig.as_mut()
            && last_scan.elapsed() >= REBUILD_POLL
        {
            last_scan = Instant::now();
            let next = reload::scan(&spec.dir);
            if *prev != next {
                *prev = next;
                eprintln!("{} {} changed — rebuilding…", ok_mark(), label);
                if build_module(&spec, label) {
                    if let Some(mut old) = child.take() {
                        kill_wait(&mut old);
                    }
                    child = start_module(&spec, label);
                }
            }
        }

        thread::sleep(SUPERVISE_TICK);
    }

    if let Some(mut c) = child {
        kill_wait(&mut c);
    }
}

/// How long a child gets after SIGTERM before it is SIGKILLed.
const TERMINATE_GRACE: Duration = Duration::from_secs(5);

/// Stop a child process and reap it: SIGTERM first so a module's
/// `signal.Notify` shutdown hooks run and in-flight DB writes finish, then
/// SIGKILL if it is still alive after [`TERMINATE_GRACE`]. Windows has no
/// SIGTERM, so it kills straight away.
fn kill_wait(c: &mut Child) {
    terminate_wait(c, TERMINATE_GRACE);
}

fn terminate_wait(c: &mut Child, grace: Duration) {
    #[cfg(unix)]
    {
        // SAFETY: plain kill(2) on a pid this process spawned and has not yet
        // reaped, so it cannot have been recycled.
        let sent = unsafe { libc::kill(c.id() as libc::pid_t, libc::SIGTERM) } == 0;
        if sent {
            let deadline = Instant::now() + grace;
            while Instant::now() < deadline {
                match c.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) => thread::sleep(Duration::from_millis(50)),
                    Err(_) => break,
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = grace;
    let _ = c.kill();
    let _ = c.wait();
}

/// `mirrorstack dev down [--volumes]`: the explicit teardown. Ctrl-C already
/// runs the data-preserving form; --volumes is the clean-slate form.
fn run_down(root: &Path, volumes: bool) -> Result<()> {
    if find_compose_file(root).is_none() {
        eprintln!(
            "{} no docker-compose.yml in {} — nothing to stop (run from the module workspace or pass --dir)",
            warn_prefix(),
            root.display()
        );
        return Ok(());
    }
    let status = Command::new("docker")
        .args(compose_down_args(volumes))
        .current_dir(root)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                anyhow!(
                    "`docker` not found on PATH. Install Docker Desktop before running dev down."
                )
            }
            _ => anyhow!("dev down: run docker compose down: {e}"),
        })?;
    if !status.success() {
        return Err(anyhow!("docker compose down exited with {status}"));
    }
    eprintln!(
        "{} dev stack stopped{}",
        ok_mark(),
        if volumes { " and volumes removed" } else { "" }
    );
    Ok(())
}

fn compose_down_args(volumes: bool) -> Vec<&'static str> {
    let mut args = vec!["compose", "down", "--remove-orphans"];
    if volumes {
        args.push("--volumes");
    }
    args
}

fn find_compose_file(root: &Path) -> Option<PathBuf> {
    [
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ]
    .iter()
    .map(|name| root.join(name))
    .find(|p| p.is_file())
}

/// First free TCP port at or above `preferred`'s own slot: `preferred` itself
/// when it is free (so the common case stays 9080), otherwise an OS-assigned
/// ephemeral one. Binds the wildcard address because that is what Docker
/// publishes on.
fn pick_free_port(preferred: u16) -> Result<u16> {
    use std::net::TcpListener;
    if TcpListener::bind(("0.0.0.0", preferred)).is_ok() {
        return Ok(preferred);
    }
    let listener = TcpListener::bind(("0.0.0.0", 0)).context("dev: find a free port")?;
    Ok(listener.local_addr().context("dev: read free port")?.port())
}

/// Directories next to `go.work` that hold a `go.mod` but are not `use`d by
/// it. Drift here is silent otherwise: a module merged without its go.work
/// entry just never appears in the list (video-core, users-roles).
fn modules_missing_from_go_work(root: &Path, used: &[workspace::WorkspaceModule]) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut missing: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("go.mod").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| !name.starts_with('.') && name != "node_modules")
        .filter(|name| {
            !used
                .iter()
                .any(|m| m.dir == Path::new(name) || m.abs_dir == root.join(name))
        })
        .collect();
    missing.sort();
    missing
}

/// Stop the compose project through Docker so the `compose up` frontend can
/// run its own shutdown path. Killing that frontend directly can leave the
/// runner, database, and network alive after a client startup failure.
fn stop_compose(root: &Path) -> Result<()> {
    let status = Command::new("docker")
        .args(["compose", "down", "--remove-orphans"])
        .current_dir(root)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .context("dev: run docker compose down")?;
    if status.success() {
        Ok(())
    } else {
        Err(anyhow!("docker compose down exited with {status}"))
    }
}

/// Base env vars every spawned module process gets: local DB, its
/// deterministic internal port, its per-session platform-token file path,
/// its per-module internal secret when configured,
/// and a PLAIN `MS_MODULE_ID` (the same per-environment value tunnel
/// registration used, resolved from the workspace root's `.env` under this
/// module's `MS_MODULE_ID_<SLUG>` key) so the module's own
/// `os.Getenv("MS_MODULE_ID")` resolves. The `<SLUG>` suffix is a root-.env
/// lookup convention only — this function deliberately injects the
/// unsuffixed name, since each child process only ever sees its own single
/// module's environment. Isolated as a pure function so the value list is
/// unit-testable without spinning up workspace discovery / docker / a real
/// child process.
fn module_process_envs(
    db_url: &str,
    port: u16,
    module_id: &str,
    token_file: Option<&Path>,
    internal_secret: Option<&str>,
) -> Vec<(String, String)> {
    let mut envs = vec![
        ("MS_LOCAL_DB_URL".into(), db_url.to_string()),
        ("PORT".into(), port.to_string()),
        ("MS_MODULE_ID".into(), module_id.to_string()),
    ];
    if let Some(token_file) = token_file {
        envs.push((
            "MS_PLATFORM_TOKEN_FILE".into(),
            token_file.display().to_string(),
        ));
    }
    if let Some(internal_secret) = internal_secret {
        envs.push(("MS_INTERNAL_SECRET".into(), internal_secret.to_string()));
    }
    envs
}

fn append_passthrough_env(envs: &mut Vec<(String, String)>) {
    for var in PASSTHROUGH_ENV {
        if let Ok(val) = std::env::var(var) {
            envs.push((var.into(), val));
        }
    }
}

/// `go build -buildvcs=false -o <bin> .` in the module dir. Compile errors
/// are mirrored to the terminal and shipped like module stderr so build
/// failures show up in the dev console Logcat too.
fn build_module(spec: &ModuleSpec, label: &str) -> bool {
    let out = Command::new("go")
        .args(["build", "-buildvcs=false", "-o"])
        .arg(&spec.bin)
        .arg(".")
        .current_dir(&spec.dir)
        .output();
    match out {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let prefix = line_prefix(label);
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            );
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                forward_line(&prefix, line, true, &spec.sink);
            }
            false
        }
        Err(e) => {
            eprintln!("{} {label}: go build: {e}", warn_prefix());
            false
        }
    }
}

/// Spawn the built module binary and tap its stdout/stderr into the
/// forwarder (terminal prefix + shipper sink).
///
/// `env_clear()` is load-bearing, not cosmetic: this CLI process's own env
/// carries the *entire* root `.env` (main.rs's `load_dotenv` loads it
/// wholesale via dotenvy, which sets every key — including every sibling
/// module's suffixed `MS_MODULE_ID_<SLUG>` — as a real process env var, not
/// just something the CLI parses locally). `Command` inherits the parent
/// env by default, so without the clear here, every spawned module would
/// see every *other* module's platform ID on top of the curated
/// `spec.envs` list — exactly the cross-module leak this whole `.env`
/// scheme exists to prevent. PATH is re-added explicitly since the module
/// binary may need it (e.g. to exec a subprocess); the curated `spec.envs`
/// includes the explicit infra and platform-plane allowlist above, but
/// nothing else from the CLI's own env passes through implicitly.
fn start_module(spec: &ModuleSpec, label: &'static str) -> Option<Child> {
    let mut cmd = Command::new(&spec.bin);
    cmd.env_clear();
    if let Ok(path) = std::env::var("PATH") {
        cmd.env("PATH", path);
    }
    cmd.current_dir(&spec.dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in &spec.envs {
        cmd.env(k, v);
    }
    match cmd.spawn() {
        Ok(mut child) => {
            spawn_forwarder(
                child.stdout.take().unwrap(),
                label,
                false,
                spec.sink.clone(),
            );
            spawn_forwarder(child.stderr.take().unwrap(), label, true, spec.sink.clone());
            Some(child)
        }
        Err(e) => {
            eprintln!("{} spawn {label}: {e}", warn_prefix());
            None
        }
    }
}

const WEB_BUILD_ARGS: [&str; 1] = ["esbuild.config.mjs"];
const WEB_WATCH_ARGS: [&str; 2] = ["esbuild.config.mjs", "--watch"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WebPipeline {
    DeclaredScript(&'static str),
    LegacyEsbuild,
}

fn web_build_args(watch: bool) -> &'static [&'static str] {
    if watch {
        &WEB_WATCH_ARGS
    } else {
        &WEB_BUILD_ARGS
    }
}

/// The npm script this module declares for the mode we are in, if any.
///
/// 🔴 THE MODULE OWNS ITS BUILD PIPELINE; THE CLI RUNS ONE STEP OF IT.
/// Calling `node esbuild.config.mjs` directly executes exactly one stage of a
/// pipeline the module may have declared several stages for. Every first-party
/// module declares `"watch": "build:css && node esbuild.config.mjs --watch"`,
/// so going straight to esbuild SKIPPED the stylesheet build entirely — the CLI
/// never ran `build:css` anywhere, in any mode. The bundle then either
/// referenced styles nothing had generated or, when the config reads that
/// output, was never written at all, and the first symptom was an install
/// failing much later with nothing to point at.
///
/// Falling back to esbuild keeps every module scaffolded before these scripts
/// existed working unchanged: the fallback is the OLD behaviour, so this can
/// only add a stage, never remove one.
fn declared_web_script(web_dir: &Path, watch: bool) -> Option<&'static str> {
    let name = if watch { "watch" } else { "build" };
    let raw = std::fs::read_to_string(web_dir.join("package.json")).ok()?;
    let parsed: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let body = parsed.get("scripts")?.get(name)?.as_str()?;
    if body.trim().is_empty() {
        // A declared-but-empty script is not a pipeline. Falling through to
        // esbuild builds something; running `npm run build` would exit 0 having
        // produced nothing, which is the silent-success shape this whole change
        // exists to remove.
        return None;
    }
    Some(name)
}

/// Discover the web pipeline the current dev mode can actually run.
///
/// A module-owned script is the current contract. The config-file branch is
/// deliberately only a compatibility fallback for modules scaffolded before
/// scripts declared the complete build pipeline. Both the inner builder and
/// the outer `--share` watcher use this function, so neither can classify a
/// module differently from the process that is expected to produce its
/// bundle.
pub(crate) fn web_pipeline(web_dir: &Path, watch: bool) -> Option<WebPipeline> {
    if let Some(script) = declared_web_script(web_dir, watch) {
        return Some(WebPipeline::DeclaredScript(script));
    }
    web_dir
        .join("esbuild.config.mjs")
        .is_file()
        .then_some(WebPipeline::LegacyEsbuild)
}

/// The install step for a module's `web/`, as a command nobody has run yet.
///
/// 🔴 pnpm, NOT npm, AND THE DIFFERENCE IS NOT COSMETIC. Every module's `web/`
/// carries `pnpm-lock.yaml` and no `package-lock.json`: npm ignores that
/// lockfile, resolves the tree afresh, and leaves a `package-lock.json` behind
/// in the module's source. Worse, npm does not read the `pnpm` block in
/// package.json — and a module depends on it. ai-assistant declares
///
///     "pnpm": { "supportedArchitectures": { "os": ["current", "linux"], … } }
///
/// so that the Linux dev runner, which bind-mounts this very `node_modules`,
/// finds esbuild's linux-arm64 binary next to the host's darwin one. Installed
/// with npm, that binary is absent and the runner fails to start esbuild — far
/// from here, with nothing pointing back at the installer.
///
/// `--frozen-lockfile` only when a lockfile is present: a module scaffolded
/// without one would otherwise be refused by pnpm instead of installed.
fn web_install_command(web_dir: &Path) -> Command {
    let mut cmd = Command::new("pnpm");
    cmd.arg("install");
    if web_dir.join("pnpm-lock.yaml").is_file() {
        cmd.arg("--frozen-lockfile");
    }
    cmd.arg("--silent");
    cmd
}

/// The build/watch step, as a command nobody has run yet. A declared script
/// runs through pnpm for the same reason the install does — the script bodies
/// themselves say `pnpm build:css && …`, so pnpm is already required on PATH.
fn web_pipeline_command(pipeline: WebPipeline, watch: bool) -> Command {
    match pipeline {
        WebPipeline::DeclaredScript(script) => {
            let mut c = Command::new("pnpm");
            c.args(["run", script]);
            c
        }
        WebPipeline::LegacyEsbuild => {
            let mut c = Command::new("node");
            c.args(web_build_args(watch));
            c
        }
    }
}

/// `pnpm install` then the discovered module-owned script or legacy
/// esbuild config. Watch mode selects the declared `watch` script (or adds
/// `--watch` to the legacy config); one-shot mode selects `build`. Output is
/// prefixed `[<slug>:web]` and stays terminal-only.
fn spawn_web_builder(
    slug: String,
    web_dir: PathBuf,
    pipeline: WebPipeline,
    lr_port: u16,
    watch: bool,
    children: Arc<Mutex<Vec<Child>>>,
    stop: Arc<AtomicBool>,
) {
    thread::spawn(move || {
        let install = web_install_command(&web_dir)
            .current_dir(&web_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !matches!(install, Ok(s) if s.success()) {
            // Name what actually starts. The old text said "starting esbuild
            // anyway" on a path where the declared script is what runs, so an
            // operator reading the line went looking at the wrong stage.
            let next = match pipeline {
                WebPipeline::DeclaredScript(script) => script,
                WebPipeline::LegacyEsbuild => "esbuild",
            };
            eprintln!(
                "{} {slug}: pnpm install failed — starting {next} anyway",
                warn_prefix()
            );
        }
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let label: &'static str = Box::leak(format!("{slug}:web").into_boxed_str());
        // Prefer the module's own script so every stage it declares runs, not
        // just the esbuild one. LR_PORT is set on the parent, so it reaches
        // esbuild through the script runner exactly as it did when we spawned
        // node directly.
        let mut cmd = web_pipeline_command(pipeline, watch);
        let spawned = cmd
            .current_dir(&web_dir)
            .env("LR_PORT", lr_port.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        match spawned {
            Ok(mut child) => {
                spawn_forwarder(child.stdout.take().unwrap(), label, false, None);
                spawn_forwarder(child.stderr.take().unwrap(), label, true, None);
                let mut kids = children.lock().unwrap();
                kids.push(child);
                // Shutdown may have raced npm install; don't leave an orphan.
                if stop.load(Ordering::SeqCst) {
                    for c in kids.iter_mut() {
                        let _ = c.kill();
                    }
                }
            }
            Err(e) => eprintln!("{} {slug}: web build: {e}", warn_prefix()),
        }
    });
}

fn spawn_forwarder<R: Read + Send + 'static>(
    reader: R,
    label: &'static str,
    is_stderr: bool,
    sink: Option<log_shipper::LogSink>,
) {
    thread::spawn(move || {
        let prefix = line_prefix(label);
        let mut buf = BufReader::new(reader);
        let mut line = String::new();
        loop {
            line.clear();
            match buf.read_line(&mut line) {
                Ok(0) => return,
                Ok(_) => {
                    let trimmed = line.trim_end_matches(['\n', '\r']);
                    forward_line(&prefix, trimmed, is_stderr, &sink);
                }
                Err(_) => return,
            }
        }
    });
}

/// Ship one line to the developer console (best-effort), then mirror it to
/// the terminal as before. Shared by the live-process forwarders and
/// `build_module`'s compile-error path so both feed the same pipeline.
fn forward_line(prefix: &str, line: &str, is_stderr: bool, sink: &Option<log_shipper::LogSink>) {
    if let Some(s) = sink {
        let _ = s.send(log_shipper::parse_line(line, is_stderr));
    }
    if is_stderr {
        eprintln!("{prefix} {line}");
    } else {
        println!("{prefix} {line}");
    }
}

fn line_prefix(label: &str) -> String {
    if std::io::stderr().is_terminal() {
        format!("{} {}", style(label).cyan().dim(), style("│").dim())
    } else {
        format!("[{label}]")
    }
}

// ── Tunnel registration ─────────────────────────────────────────────

/// The result of the initial registration pass: one live session and one
/// reconnect target per ready module (index-aligned, both in `modules` order),
/// plus the tokio runtime keeping the background tasks alive. The runtime is
/// an `Arc` because every supervisor thread hops into it with `block_on` for
/// the async connect half of a reconnect.
struct OpenedTunnels {
    sessions: Vec<tunnel::TunnelSession>,
    targets: Vec<supervisor::TunnelTarget>,
    runtime: Arc<tokio::runtime::Runtime>,
    /// The base every reconnect re-mints against — carried out of here rather
    /// than re-resolved so the first register and every re-register can never
    /// end up pointed at different dispatch deployments.
    dispatch_base: String,
    /// The credentials that just minted every tunnel token, handed on to the
    /// supervisors rather than re-loaded per thread. Loading once means a
    /// supervisor has no credential step that can fail — one that failed used
    /// to disable supervision for that module in silence.
    creds: credentials::Credentials,
}

/// Open one WSS tunnel per ready module.
///
/// Each module's tunnel-token mint is wrapped in
/// [`credentials::with_refresh_retry`] so a 401 on a long-running
/// `mirrorstack dev` silently refreshes the 15-minute access token from the
/// stored refresh token and retries once, rather than forcing a re-login.
/// The rotated refresh pair is persisted back to credentials between
/// modules. `internal_secrets` holds the per-module value sent on each
/// register frame so dispatch can identify the calling module.
/// `root` is the workspace directory holding `go.work` — each module's ID is
/// resolved from `root`'s `.env`, keyed by that module's slug (see
/// `module_meta::env_key_for_slug`).
fn open_tunnels(
    root: &Path,
    modules: &[workspace::WorkspaceModule],
    local_url_base: Option<&str>,
    internal_secrets: &HashMap<String, String>,
    shared: bool,
) -> Result<OpenedTunnels> {
    let mut creds = credentials::load_or_login_hint()?;
    let dispatch_base = resolve_base(ENV_DISPATCH_URL, DEFAULT_DISPATCH_BASE);
    let client = http::client(Duration::from_secs(15))?;

    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .context("dev: build tokio runtime")?,
    );

    let mut sessions = Vec::with_capacity(modules.len());
    let mut targets = Vec::with_capacity(modules.len());

    let local_url = match local_url_base {
        Some(url) => url.to_string(),
        None => format!("{DEFAULT_LOCAL_URL}:{DEFAULT_MODULE_PORT}"),
    };

    for m in modules {
        let module_id = module_meta::read_module_id(&m.abs_dir, root)?;
        let slug = m.dir.file_name().unwrap().to_string_lossy();
        let internal_secret = internal_secrets.get(slug.as_ref()).ok_or_else(|| {
            anyhow!(
                "dev: no internal secret minted for module {}",
                m.dir.display()
            )
        })?;
        let module_local_url = format!("{local_url}{MODULE_ROUTE_PREFIX}{slug}");

        eprintln!(
            "{} fetching tunnel token for {} from {}",
            ok_mark(),
            style(m.dir.display()).cyan(),
            style(&dispatch_base).dim()
        );

        let token = match mint_tunnel_token(&client, &dispatch_base, &mut creds) {
            Ok(t) => t,
            Err(api::ApiError::Unauthenticated) => return Err(session_expired()),
            Err(e) => {
                return Err(anyhow!(
                    "dev: tunnel-token mint for {} failed: {e}. Check {} (or {} env var) and that the dispatch service is running.",
                    m.dir.display(),
                    dispatch_base,
                    ENV_DISPATCH_URL
                ));
            }
        };

        let session = match runtime.block_on(async {
            tunnel::open(
                &token.wss_url,
                &token.token,
                tunnel::RegisterPayload {
                    module_id: &module_id,
                    local_url: &module_local_url,
                    version: env!("CARGO_PKG_VERSION"),
                    internal_secret: Some(internal_secret),
                    // The module isn't up yet at register (open_tunnels precedes
                    // `docker compose up`); the platform seeds the hash from its
                    // own fetch and the first heartbeat carries it. A RECONNECT
                    // does carry the real hash — see `supervisor`.
                    manifest_hash: None,
                    shared,
                },
            )
            .await
        }) {
            Ok(h) => h,
            Err(tunnel::RegisterError::ModuleDevModeOff { slug, module_id }) => {
                return Err(dev_mode_off_hint(
                    &dispatch_base,
                    module_id.as_deref(),
                    slug.as_deref(),
                ));
            }
            Err(tunnel::RegisterError::ModuleNotYours) => {
                return Err(anyhow!(
                    "dev: module {} isn't owned by you — only the module owner can open a dev tunnel.\nIf you scaffolded with `mirrorstack app module init`, your `Config.ID` should match the platform's record; re-check it under `mirrorstack app module list`.",
                    m.dir.display()
                ));
            }
            Err(tunnel::RegisterError::Rejected { code, message }) => {
                return Err(anyhow!(
                    "dev: register rejected for {} ({code}): {message}",
                    m.dir.display()
                ));
            }
            Err(tunnel::RegisterError::Transport(e)) => return Err(e),
        };

        eprintln!(
            "{} tunnel {} → {} (session {})",
            ok_mark(),
            style(m.dir.display()).cyan(),
            style(&module_local_url).dim(),
            style(printable(&session.handle.session_id)).dim()
        );
        print_reach_line(&session.handle.shared);

        targets.push(supervisor::TunnelTarget {
            slug: slug.to_string(),
            module_id,
            local_url: module_local_url,
            module_dir: m.abs_dir.clone(),
            token_file: platform_token_file(root, &slug),
            internal_secret: internal_secret.clone(),
            shared,
        });
        sessions.push(session);
    }

    Ok(OpenedTunnels {
        sessions,
        targets,
        runtime,
        dispatch_base,
        creds,
    })
}

/// Print who can reach this module's tunnel, from the register ack's
/// `shared` field (see [`tunnel::RegisterAck`]). `None` means the platform
/// predates scoping entirely, so the CLI can't vouch for the reach and says
/// so instead of guessing.
fn print_reach_line(ack_shared: &Option<bool>) {
    match ack_shared {
        Some(false) => eprintln!("  reachable by: you only (not shared)"),
        Some(true) => {
            eprintln!("  reachable by: every member of the apps with route-local on (shared)")
        }
        None => eprintln!(
            "{} this platform does not scope tunnels; assume every member of the app can reach it.",
            warn_prefix()
        ),
    }
}

/// Access tokens are short (15 min per the platform's TokenConfig).
/// `mirrorstack dev` is a long-running command, so we silently refresh
/// the access token via the stored refresh token (30-day TTL) on a 401
/// and retry the mint once via [`credentials::with_refresh_retry`]. The
/// refresh endpoint rotates the refresh token too, so the rotated pair is
/// persisted back to credentials. If the refresh ALSO 401s (revoked /
/// expired session), Unauthenticated bubbles up and the caller surfaces
/// session_expired.
fn mint_tunnel_token(
    client: &Client,
    dispatch_base: &str,
    creds: &mut credentials::Credentials,
) -> Result<api::TunnelToken, api::ApiError> {
    credentials::with_refresh_retry(creds, |tok| api::tunnel_token(client, dispatch_base, tok))
}

/// Build a user-facing error for the `module_dev_mode_off` rpc.err. The
/// platform refused the tunnel because the module's `dev_mode_enabled`
/// flag is false; coach the user toward the right toggle and offer to
/// open it. When the platform carries the module slug in the error
/// payload, deep-link straight to the Dev tab; otherwise degrade to
/// the modules list (older platforms predate the slug field).
fn dev_mode_off_hint(
    dispatch_base: &str,
    module_id: Option<&str>,
    slug: Option<&str>,
) -> anyhow::Error {
    let console = dev_console_url(dispatch_base, module_id, slug);
    eprintln!();
    eprintln!(
        "{} dev mode is disabled for this module on the platform.",
        warn_prefix()
    );
    eprintln!("  Open the dev console and toggle Dev mode on:");
    eprintln!("  {}", style(&console).cyan().underlined());
    eprintln!();
    eprint!("  Press Enter to open in your browser, or Ctrl-C to cancel...");
    let _ = std::io::Write::flush(&mut std::io::stderr());
    let mut buf = String::new();
    if std::io::stdin().read_line(&mut buf).is_ok() {
        let _ = open::that(&console);
    }
    anyhow!("dev: module dev_mode disabled — re-run after enabling it")
}

/// What a module name keeps as it is inside a console address.
const SLUG_AS_IS: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Derive the dev-console web URL from the dispatch HTTP URL.
/// localhost/127.0.0.1 → http://localhost:3001; production
/// (`api.<host>`) → `https://apps.<host>`; anything else falls back to
/// the canonical prod console so the message stays useful. Deep-links to
/// /dev/module/<id>/dev when the platform sent the id (a bare name can open a
/// personal module of the same name), else by `slug`; with neither, the
/// modules-list landing page.
fn dev_console_url(dispatch_base: &str, module_id: Option<&str>, slug: Option<&str>) -> String {
    let parsed = url::Url::parse(dispatch_base).ok();
    let host = parsed.as_ref().and_then(|u| u.host_str());
    let base = match host {
        Some("localhost") | Some("127.0.0.1") | Some("::1") => "http://localhost:3001".to_string(),
        Some(h) if h.starts_with("api.") => {
            format!("https://apps.{}", &h["api.".len()..])
        }
        _ => "https://apps.mirrorstack.ai".to_string(),
    };
    let module = module_id.filter(|id| !id.is_empty()).or(slug);
    match module {
        // It is the server's text and this address is printed and opened.
        Some(s) if !s.is_empty() => {
            let s = utf8_percent_encode(s, SLUG_AS_IS);
            format!("{base}/dev/module/{s}/dev")
        }
        _ => format!("{base}/dev"),
    }
}

/// Mint a 32-byte URL-safe base64 random token used as one module's
/// MS_INTERNAL_SECRET. Same shape as auth::random_state (OsRng → b64url),
/// inlined here to avoid a cross-module dependency for a one-off helper.
fn mint_internal_secret() -> Result<String> {
    let mut buf = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut buf)
        .context("dev: mint tunnel secret")?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn mint_internal_secrets<'a>(
    slugs: impl Iterator<Item = &'a str>,
) -> Result<HashMap<String, String>> {
    slugs
        .map(|slug| Ok((slug.to_string(), mint_internal_secret()?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_console_link_opens_the_module_by_id_when_the_platform_sends_it() {
        let url = |id, slug| dev_console_url("https://api.mirrorstack.ai", id, slug);
        let id = "0b0e6f2a-6a53-4f0e-9a57-3f1f4a2b9c11";
        assert_eq!(
            url(Some(id), Some("user-core")),
            format!("https://apps.mirrorstack.ai/dev/module/{id}/dev")
        );
        assert_eq!(
            url(None, Some("user-core")),
            "https://apps.mirrorstack.ai/dev/module/user-core/dev"
        );
        assert_eq!(url(Some(""), None), "https://apps.mirrorstack.ai/dev");
    }

    #[test]
    fn a_module_name_is_encoded_in_the_console_address() {
        let url = |slug| dev_console_url("https://api.mirrorstack.ai", None, Some(slug));
        assert_eq!(
            url("a\u{1b}[2J/\u{9b}"),
            "https://apps.mirrorstack.ai/dev/module/a%1B%5B2J%2F%C2%9B/dev"
        );
        assert_eq!(
            url("user-core_1.x~"),
            "https://apps.mirrorstack.ai/dev/module/user-core_1.x~/dev"
        );
    }

    #[test]
    fn the_contribution_report_has_no_control_characters() {
        use crate::commands::module::capabilities::index::{Resolved, Tier};

        let module = |slug: &str, manifest: serde_json::Value| Resolved {
            slug: slug.into(),
            id: slug.into(),
            version: "0.1.0".into(),
            tier: Tier::L,
            manifest: serde_json::from_value(manifest).unwrap(),
        };
        let report = printable_report(&[
            module(
                "host\u{7}",
                serde_json::json!({"provides": [{"key": "key\r\u{9b}"}]}),
            ),
            module(
                "guest\u{1b}",
                serde_json::json!({
                    "contributesTo": [{"host": "host\u{7}", "slot": "none\u{8}"}]
                }),
            ),
        ]);

        let slots = report.slots.iter().flat_map(|s| [&s.host, &s.key]);
        let diagnostics = report
            .diagnostics
            .iter()
            .flat_map(|d| [&d.module, &d.detail]);
        let printed: Vec<&String> = slots.chain(diagnostics).collect();
        assert!(
            report.diagnostics.iter().any(|d| d.code == "slot_unknown"),
            "{printed:?}"
        );
        assert!(
            printed
                .iter()
                .all(|text| !text.chars().any(char::is_control)),
            "{printed:?}"
        );
    }

    fn install_test_publication(
        root: &Path,
    ) -> (
        Arc<release_session::ReleaseSessionStore>,
        PathBuf,
        PathBuf,
        PathBuf,
    ) {
        let module = root.join("user-core");
        std::fs::create_dir_all(&module).unwrap();
        std::fs::create_dir_all(root.join(".secret")).unwrap();
        let token = platform_token_file(root, "user-core");
        let secret = internal_secret_file(root, "user-core");
        let store = Arc::new(release_session::ReleaseSessionStore::new(root).unwrap());
        store
            .install_with_token(
                release_session::SessionOpen {
                    slug: "user-core",
                    module_id: "m11111111111111111111111111111111",
                    session_id: "session-one",
                    local_url: "http://localhost:9080/_m/user-core",
                    module_dir: &module,
                    watch: false,
                    share: true,
                },
                release_session::SessionCredentials {
                    token_file: &token,
                    platform_token: "platform-token",
                    internal_secret_file: &secret,
                    internal_secret: "internal-secret",
                },
            )
            .unwrap();
        (store, module, token, secret)
    }

    fn detached_opened_tunnels() -> (OpenedTunnels, Arc<tokio::sync::Notify>) {
        let (handle, shutdown) = tunnel::TunnelHandle::detached("session-one", "token-one");
        let (_exit_sender, exit) = tokio::sync::oneshot::channel();
        let runtime = Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap(),
        );
        (
            OpenedTunnels {
                sessions: vec![tunnel::TunnelSession { handle, exit }],
                targets: Vec::new(),
                runtime,
                dispatch_base: "https://dispatch.example.test".into(),
                creds: credentials::Credentials {
                    access_token: "access".into(),
                    refresh_token: "refresh".into(),
                    expires_at: std::time::SystemTime::now(),
                },
            },
            shutdown,
        )
    }

    fn assert_publication_removed(module: &Path, token: &Path, secret: &Path) {
        assert!(
            release_session::load_for_module(module, "user-core").is_err(),
            "release receipt survived lifecycle teardown"
        );
        assert!(
            !token.exists(),
            "platform token survived lifecycle teardown"
        );
        assert!(
            !secret.exists(),
            "internal secret survived lifecycle teardown"
        );
    }

    #[test]
    fn partial_install_loop_error_closes_raw_tunnels_and_publication() {
        use futures_util::FutureExt;

        let root = tempfile::tempdir().unwrap();
        let (store, module, token, secret) = install_test_publication(root.path());
        let (opened, shutdown) = detached_opened_tunnels();

        let result: Result<()> = {
            let mut teardown = OuterSessionTeardown::new(Some(store));
            teardown.opened_tunnels = Some(opened);
            Err(anyhow!("injected second-module install failure"))
        };
        let error = result.unwrap_err();

        assert!(error.to_string().contains("second-module install"));
        assert!(
            shutdown.notified().now_or_never().is_some(),
            "raw tunnel was not explicitly shut down"
        );
        assert_publication_removed(&module, &token, &secret);
    }

    #[test]
    fn capability_marker_error_removes_marker_and_publication() {
        let root = tempfile::tempdir().unwrap();
        let (store, module, token, secret) = install_test_publication(root.path());
        let marker = capability_skip_file(root.path());

        let result: Result<()> = {
            let mut teardown = OuterSessionTeardown::new(Some(store));
            teardown.capability_marker = Some(marker.clone());
            std::fs::write(&marker, b"partial").unwrap();
            Err(anyhow!("injected capability-marker failure"))
        };
        let error = result.unwrap_err();

        assert!(error.to_string().contains("capability-marker"));
        assert!(!marker.exists(), "capability marker survived teardown");
        assert_publication_removed(&module, &token, &secret);
    }

    #[test]
    fn compose_spawn_error_drops_post_publication_resources() {
        let root = tempfile::tempdir().unwrap();
        let (store, module, token, secret) = install_test_publication(root.path());

        let result: Result<()> = {
            let _teardown = OuterSessionTeardown::new(Some(store));
            Err(anyhow!("injected compose spawn failure"))
        };
        let error = result.unwrap_err();

        assert!(error.to_string().contains("compose spawn"));
        assert_publication_removed(&module, &token, &secret);
    }

    #[test]
    fn compose_wait_error_stops_and_joins_watcher_before_publication_cleanup() {
        let root = tempfile::tempdir().unwrap();
        let (store, module, token, secret) = install_test_publication(root.path());
        let stop = Arc::new(AtomicBool::new(false));
        let (observed_sender, observed_receiver) = mpsc::channel();
        let watcher = {
            let stop = stop.clone();
            let module = module.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    thread::yield_now();
                }
                observed_sender
                    .send(release_session::load_for_module(&module, "user-core").is_ok())
                    .unwrap();
            })
        };

        let result: Result<()> = {
            let mut teardown = OuterSessionTeardown::new(Some(store));
            teardown.share = Some((stop, watcher));
            Err(anyhow!("injected compose wait failure"))
        };
        let error = result.unwrap_err();

        assert!(error.to_string().contains("compose wait"));
        assert!(
            observed_receiver.recv().unwrap(),
            "release publication was removed before the watcher joined"
        );
        assert_publication_removed(&module, &token, &secret);
    }

    fn workspace_module(root: &Path, slug: &str, source: &str) -> workspace::WorkspaceModule {
        let dir = root.join(slug);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("main.go"), source).unwrap();
        workspace::WorkspaceModule {
            dir: PathBuf::from(slug),
            abs_dir: dir,
        }
    }

    #[test]
    fn compose_runner_is_recreated_after_a_crashed_outer_process() {
        assert_eq!(
            COMPOSE_UP_ARGS,
            ["compose", "up", "--build", "--force-recreate"]
        );
    }

    #[test]
    fn one_shot_web_mode_builds_once_without_starting_a_watcher() {
        assert_eq!(web_build_args(false), ["esbuild.config.mjs"]);
        assert_eq!(web_build_args(true), ["esbuild.config.mjs", "--watch"]);
    }

    /// 🔴 THE MODULE'S OWN SCRIPT WINS, BECAUSE IT HAS MORE STAGES THAN OURS.
    ///
    /// Every first-party module declares `build:css && esbuild`, and the CLI
    /// ran only the esbuild half — `build:css` appeared nowhere in this binary,
    /// in any mode. This is the test that fails if someone routes back to
    /// esbuild directly "to skip npm".
    #[test]
    fn declared_web_script_is_preferred_over_bare_esbuild() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"scripts":{"build":"pnpm build:css && node esbuild.config.mjs",
                           "watch":"pnpm build:css && node esbuild.config.mjs --watch"}}"#,
        )
        .unwrap();
        assert_eq!(declared_web_script(tmp.path(), false), Some("build"));
        assert_eq!(declared_web_script(tmp.path(), true), Some("watch"));
        assert_eq!(
            web_pipeline(tmp.path(), false),
            Some(WebPipeline::DeclaredScript("build"))
        );
        assert_eq!(
            web_pipeline(tmp.path(), true),
            Some(WebPipeline::DeclaredScript("watch"))
        );
    }

    /// The fallback IS the old behaviour, so a module scaffolded before these
    /// scripts existed keeps building exactly as it did. This change can only
    /// add a stage, never remove one.
    #[test]
    fn declared_web_script_falls_back_when_the_module_declares_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        // No package.json at all.
        assert_eq!(declared_web_script(tmp.path(), true), None);
        assert_eq!(web_pipeline(tmp.path(), true), None);

        // A package.json with no scripts block.
        std::fs::write(tmp.path().join("package.json"), r#"{"name":"m"}"#).unwrap();
        assert_eq!(declared_web_script(tmp.path(), true), None);
        assert_eq!(web_pipeline(tmp.path(), true), None);

        // Scripts, but not the one this mode needs: watch mode must NOT fall
        // back to the `build` script, which exits instead of watching.
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"scripts":{"build":"node esbuild.config.mjs"}}"#,
        )
        .unwrap();
        assert_eq!(declared_web_script(tmp.path(), true), None);
        assert_eq!(declared_web_script(tmp.path(), false), Some("build"));
        assert_eq!(web_pipeline(tmp.path(), true), None);
        assert_eq!(
            web_pipeline(tmp.path(), false),
            Some(WebPipeline::DeclaredScript("build"))
        );

        // Unparseable JSON must not take the dev server down.
        std::fs::write(tmp.path().join("package.json"), "{not json").unwrap();
        assert_eq!(declared_web_script(tmp.path(), false), None);
        assert_eq!(web_pipeline(tmp.path(), false), None);

        // A declared-but-empty script would exit 0 having produced nothing —
        // the silent success this whole change exists to remove.
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"scripts":{"build":"   "}}"#,
        )
        .unwrap();
        assert_eq!(declared_web_script(tmp.path(), false), None);
        assert_eq!(web_pipeline(tmp.path(), false), None);
    }

    /// 🔴 THE INSTALLER MUST BE pnpm, AND THIS TEST IS THE ONLY THING SAYING SO.
    /// npm "works" here — it installs a tree, the build runs, the terminal looks
    /// healthy — while ignoring `pnpm-lock.yaml` and, more sharply, the `pnpm`
    /// block in package.json. ai-assistant declares
    /// `pnpm.supportedArchitectures` so the Linux dev runner's bind-mounted
    /// node_modules carries esbuild's linux-arm64 binary; with npm that binary
    /// is simply absent and esbuild fails to start INSIDE the container, with
    /// nothing pointing back at the installer. Nothing else in this repo would
    /// notice the regression.
    #[test]
    fn the_web_installer_is_pnpm_and_honours_a_present_lockfile() {
        let tmp = tempfile::tempdir().unwrap();

        // No lockfile: install, but do not demand a frozen one — pnpm refuses
        // --frozen-lockfile when there is nothing to freeze, which would turn a
        // freshly scaffolded module into a failed dev start.
        let loose = web_install_command(tmp.path());
        assert_eq!(loose.get_program(), "pnpm");
        let args: Vec<_> = loose
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["install", "--silent"]);

        // With a lockfile: install exactly what it pins.
        std::fs::write(
            tmp.path().join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n",
        )
        .unwrap();
        let frozen = web_install_command(tmp.path());
        assert_eq!(frozen.get_program(), "pnpm");
        let args: Vec<_> = frozen
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["install", "--frozen-lockfile", "--silent"]);
    }

    /// The declared script runs through pnpm too. The script BODIES say
    /// `pnpm build:css && …`, so a module's pipeline already requires pnpm on
    /// PATH; running the outer script with npm only splits the toolchain in
    /// half for no gain.
    #[test]
    fn a_declared_script_runs_through_pnpm_and_the_legacy_path_still_runs_node() {
        let declared = web_pipeline_command(WebPipeline::DeclaredScript("watch"), true);
        assert_eq!(declared.get_program(), "pnpm");
        let args: Vec<_> = declared
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["run", "watch"]);

        // The fallback is unchanged: it must keep working for modules
        // scaffolded before the scripts existed.
        let legacy = web_pipeline_command(WebPipeline::LegacyEsbuild, true);
        assert_eq!(legacy.get_program(), "node");
        let args: Vec<_> = legacy
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["esbuild.config.mjs", "--watch"]);

        let legacy_once = web_pipeline_command(WebPipeline::LegacyEsbuild, false);
        let args: Vec<_> = legacy_once
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["esbuild.config.mjs"]);
    }

    #[test]
    fn legacy_esbuild_config_remains_a_web_pipeline_in_both_modes() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("esbuild.config.mjs"), "// build").unwrap();

        assert_eq!(
            web_pipeline(tmp.path(), false),
            Some(WebPipeline::LegacyEsbuild)
        );
        assert_eq!(
            web_pipeline(tmp.path(), true),
            Some(WebPipeline::LegacyEsbuild)
        );
    }

    #[test]
    fn missing_main_is_skipped_but_invalid_client_fails_multi_module_startup() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join(".env"),
            "MS_MODULE_ID_GOOD=11111111-1111-1111-1111-111111111111\nMS_MODULE_ID_BROKEN=22222222-2222-2222-2222-222222222222\n",
        )
        .unwrap();
        let good = workspace_module(
            temp.path(),
            "good",
            r#"package main
import mirrorstack "github.com/mirrorstack-ai/app-module-sdk"
var _ = mirrorstack.Config{Slug: "good", Name: "Good"}
"#,
        );
        let broken = workspace_module(
            temp.path(),
            "broken",
            r#"package main
import mirrorstack "github.com/mirrorstack-ai/app-module-sdk"
var _ = mirrorstack.Config{
    Slug: "broken",
    Name: "Broken",
    Client: &system.ClientSpec{Dir: "/outside", OutputDir: "dist"},
}
"#,
        );
        let missing_dir = temp.path().join("not-a-module-yet");
        std::fs::create_dir_all(&missing_dir).unwrap();
        let missing = workspace::WorkspaceModule {
            dir: PathBuf::from("not-a-module-yet"),
            abs_dir: missing_dir,
        };

        let compatible = read_workspace_metadata(temp.path(), &[missing.clone(), good.clone()])
            .expect("a genuinely missing main.go remains skippable");
        assert_eq!(compatible.missing_main.len(), 1);
        assert_eq!(compatible.missing_main[0].dir, missing.dir);
        assert_eq!(compatible.parsed.len(), 1);

        let error = format!(
            "{:#}",
            read_workspace_metadata(temp.path(), &[missing, good, broken])
                .expect_err("an invalid declared client must fail the whole startup")
        );

        assert!(error.contains("validate module broken"), "{error}");
        assert!(error.contains("invalid Client declaration"), "{error}");
        assert!(error.contains("Client.Dir must be relative"), "{error}");
    }

    #[test]
    fn capability_skip_flag_parsing() {
        assert!(capability_check_skipped(true, None));
        assert!(capability_check_skipped(false, Some("1")));
        assert!(capability_check_skipped(false, Some("yes")));
        assert!(!capability_check_skipped(false, None));
        assert!(!capability_check_skipped(false, Some("")));
        assert!(!capability_check_skipped(false, Some("0")));
        assert!(!capability_check_skipped(false, Some("false")));
        assert!(!capability_check_skipped(false, Some("FALSE")));
    }

    #[test]
    fn compose_down_args_keep_volumes_unless_asked() {
        assert_eq!(
            compose_down_args(false),
            ["compose", "down", "--remove-orphans"]
        );
        assert_eq!(
            compose_down_args(true),
            ["compose", "down", "--remove-orphans", "--volumes"]
        );
    }

    #[test]
    fn down_without_a_compose_file_is_a_hint_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(find_compose_file(tmp.path()).is_none());
        assert!(run_down(tmp.path(), true).is_ok());
        std::fs::write(tmp.path().join("compose.yaml"), "services: {}\n").unwrap();
        assert!(find_compose_file(tmp.path()).is_some());
    }

    #[test]
    fn the_help_publishes_the_runner_port_on_this_machine_only() {
        use clap::CommandFactory;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            dev: DevArgs,
        }
        let help = Cli::command().render_long_help().to_string();
        assert!(
            help.contains(r#""127.0.0.1:${MS_DEV_PORT:-9080}:8080""#),
            "{help}"
        );
    }

    #[test]
    fn dev_down_parses_volumes_flag() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            dev: DevArgs,
        }
        let cli = Cli::try_parse_from(["x", "down", "--volumes"]).unwrap();
        assert!(matches!(
            cli.dev.command,
            Some(DevCommand::Down(DownArgs { volumes: true }))
        ));
        let cli = Cli::try_parse_from(["x", "--dir", "/tmp", "down"]).unwrap();
        assert!(matches!(
            cli.dev.command,
            Some(DevCommand::Down(DownArgs { volumes: false }))
        ));
        assert!(Cli::try_parse_from(["x", "--auto-port", "--local-url", "http://a"]).is_err());
    }

    #[test]
    fn pick_free_port_skips_a_taken_port() {
        let held = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let taken = held.local_addr().unwrap().port();
        let picked = pick_free_port(taken).unwrap();
        assert_ne!(picked, taken);
        assert_ne!(picked, 0);
    }

    #[test]
    fn modules_missing_from_go_work_names_unused_go_mod_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        for d in ["a", "video-core", "node_modules", ".hidden", "docs"] {
            std::fs::create_dir(tmp.path().join(d)).unwrap();
        }
        for d in ["a", "video-core", "node_modules", ".hidden"] {
            std::fs::write(tmp.path().join(d).join("go.mod"), "module x\n").unwrap();
        }
        let used = vec![workspace::WorkspaceModule {
            dir: PathBuf::from("a"),
            abs_dir: tmp.path().join("a"),
        }];
        assert_eq!(
            modules_missing_from_go_work(tmp.path(), &used),
            ["video-core"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn terminate_wait_lets_sigterm_handlers_run_then_escalates() {
        // Handles TERM and exits 0 → must not be SIGKILLed.
        let mut graceful = Command::new("sh")
            .args(["-c", "trap 'exit 0' TERM; while :; do sleep 0.05; done"])
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(300));
        terminate_wait(&mut graceful, Duration::from_secs(5));
        assert_eq!(graceful.try_wait().unwrap().unwrap().code(), Some(0));

        // Ignores TERM → escalates to SIGKILL after the grace.
        let mut stubborn = Command::new("sh")
            .args(["-c", "trap '' TERM; while :; do sleep 0.05; done"])
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(300));
        let start = Instant::now();
        terminate_wait(&mut stubborn, Duration::from_millis(400));
        assert!(start.elapsed() >= Duration::from_millis(400));
        assert!(stubborn.try_wait().unwrap().is_some());
    }

    fn test_dev_args() -> DevArgs {
        DevArgs {
            command: None,
            auto_port: false,
            dir: None,
            tunnel: false,
            local_url: None,
            all: false,
            cron_app: None,
            shared: false,
            share: false,
            watch: true,
            skip_capability_check: false,
        }
    }

    #[test]
    fn shared_flag_alone_is_effective() {
        let mut args = test_dev_args();
        args.shared = true;
        assert!(effective_shared(&args));
    }

    #[test]
    fn deprecated_share_alias_also_sets_effective_shared() {
        let mut args = test_dev_args();
        args.share = true;
        assert!(effective_shared(&args));
    }

    #[test]
    fn neither_flag_is_not_shared() {
        assert!(!effective_shared(&test_dev_args()));
    }

    #[test]
    fn shared_without_tunnel_warns() {
        assert!(shared_needs_tunnel_warning(true, false));
        assert!(!shared_needs_tunnel_warning(true, true));
        assert!(!shared_needs_tunnel_warning(false, false));
    }

    #[test]
    fn two_modules_in_one_session_get_distinct_internal_secrets() {
        let secrets = mint_internal_secrets(["media", "oauth-core"].into_iter()).unwrap();
        let media = secrets.get("media").expect("media secret");
        let oauth_core = secrets.get("oauth-core").expect("oauth-core secret");

        assert!(!media.is_empty());
        assert!(!oauth_core.is_empty());
        assert_ne!(media, oauth_core);
        assert_eq!(secrets.len(), 2);
    }

    #[test]
    fn internal_secret_file_round_trips_each_slug_independently() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join(".secret")).unwrap();

        let media_file = internal_secret_file(root, "media");
        let oauth_file = internal_secret_file(root, "oauth-core");
        write_internal_secret(&media_file, "media-secret\n", "media").unwrap();
        write_internal_secret(&oauth_file, "oauth-secret", "oauth-core").unwrap();

        assert_ne!(media_file, oauth_file);
        assert_eq!(
            read_internal_secret(root, "media").as_deref(),
            Some("media-secret")
        );
        assert_eq!(
            read_internal_secret(root, "oauth-core").as_deref(),
            Some("oauth-secret")
        );
        assert_eq!(read_internal_secret(root, "missing"), None);
    }

    /// The precedence that keeps a shared credential out of a per-module slot:
    /// a module's own file wins, a module with no file may use the legacy
    /// shared env, and a module whose file exists but is unusable gets NOTHING
    /// rather than the shared value (which is what dispatch rejects as an
    /// ambiguous caller identity).
    #[test]
    fn resolve_internal_secret_never_degrades_a_present_file_to_the_shared_value() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join(".secret")).unwrap();
        write_internal_secret(
            &internal_secret_file(root, "media"),
            "media-secret",
            "media",
        )
        .unwrap();
        std::fs::write(internal_secret_file(root, "empty"), "").unwrap();

        assert_eq!(
            resolve_internal_secret(root, "media", Some("shared")).as_deref(),
            Some("media-secret")
        );
        assert_eq!(
            resolve_internal_secret(root, "no-file", Some("shared")).as_deref(),
            Some("shared")
        );
        assert_eq!(resolve_internal_secret(root, "no-file", None), None);
        assert_eq!(
            resolve_internal_secret(root, "empty", Some("shared")),
            None,
            "a present-but-empty per-module file must not fall back to a shared secret"
        );
    }

    #[test]
    fn module_process_envs_includes_ms_module_id() {
        let envs = module_process_envs(
            "postgres://x/y",
            18080,
            "mbb8a3f8b123456789abcdef012345678",
            Some(Path::new("/tmp/.ms-platform-token-media")),
            None,
        );
        assert!(envs.contains(&(
            "MS_MODULE_ID".to_string(),
            "mbb8a3f8b123456789abcdef012345678".to_string()
        )));
        assert!(envs.contains(&("PORT".to_string(), "18080".to_string())));
        assert!(envs.contains(&("MS_LOCAL_DB_URL".to_string(), "postgres://x/y".to_string())));
        assert!(envs.contains(&(
            "MS_PLATFORM_TOKEN_FILE".to_string(),
            "/tmp/.ms-platform-token-media".to_string()
        )));
    }

    #[test]
    fn module_process_envs_never_leaks_the_suffixed_env_key() {
        // The MS_MODULE_ID_<SLUG> suffix is a root-.env lookup convention
        // only — the spawned child process must see the plain name, never
        // a slug-suffixed variant (module_meta::env_key_for_slug output).
        let envs = module_process_envs(
            "postgres://x/y",
            18080,
            "moauthcoreid",
            Some(Path::new("/tmp/.ms-platform-token-oauth-core")),
            None,
        );
        assert!(
            envs.iter().any(|(k, _)| k == "MS_MODULE_ID"),
            "expected a plain MS_MODULE_ID key"
        );
        assert!(
            !envs.iter().any(|(k, _)| k.starts_with("MS_MODULE_ID_")),
            "child env must not carry a suffixed MS_MODULE_ID_* key: {envs:?}"
        );
    }

    #[test]
    fn module_process_envs_does_not_configure_auth_without_a_token() {
        let envs = module_process_envs("postgres://x/y", 18080, "module-id", None, None);
        assert!(
            !envs.iter().any(|(key, _)| key == "MS_PLATFORM_TOKEN_FILE"),
            "an absent token must not put the SDK into fail-closed configured mode"
        );
    }

    #[test]
    fn module_process_envs_carries_only_a_resolved_internal_secret() {
        let with_secret = module_process_envs(
            "postgres://x/y",
            18080,
            "module-id",
            None,
            Some("module-secret"),
        );
        assert!(with_secret.contains(&(
            "MS_INTERNAL_SECRET".to_string(),
            "module-secret".to_string()
        )));

        let without_secret = module_process_envs("postgres://x/y", 18080, "module-id", None, None);
        assert!(
            !without_secret
                .iter()
                .any(|(key, _)| key == "MS_INTERNAL_SECRET"),
            "an unresolved secret must omit MS_INTERNAL_SECRET entirely"
        );
    }

    #[test]
    fn passthrough_env_includes_infra_storage_and_platform_planes() {
        for expected in [
            "REDIS_URL",
            "AWS_ENDPOINT_URL",
            "AWS_REGION",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "S3_BUCKET",
            "S3_REGION",
            "S3_ENDPOINT",
            "S3_PUBLIC_ENDPOINT",
            "S3_STS_ENDPOINT",
            "S3_STS_ROLE_ARN",
            "CDN_BASE_URL",
            "MS_DISPATCH_URL",
            "MS_PUBLIC_BASE_URL",
            "MS_PLATFORM_BROKER_BASE",
            "MS_PLATFORM_ASSERTION_PUBLIC_KEY",
        ] {
            assert!(
                PASSTHROUGH_ENV.contains(&expected),
                "passthrough allowlist is missing {expected}"
            );
        }
        assert!(
            !PASSTHROUGH_ENV.contains(&"MS_INTERNAL_SECRET"),
            "a shared value must never be able to override a module's own secret"
        );
    }

    /// A shared compose value exists on the runner in legacy stacks, but a
    /// tunnel module's explicitly resolved secret must be the only value its
    /// child sees. This exercises the real `Command` env semantics rather than
    /// only inspecting the pure env vector.
    #[cfg(unix)]
    #[test]
    fn start_module_prefers_its_per_module_internal_secret() {
        let old_internal_secret = std::env::var_os("MS_INTERNAL_SECRET");

        // SAFETY: test-only process-global env mutation; no other test reads
        // or depends on this key, and its prior value is restored below.
        unsafe {
            std::env::set_var("MS_INTERNAL_SECRET", "shared-compose-value");
        }

        let (tx, rx) = mpsc::channel();
        let mut envs = module_process_envs(
            "postgres://x/y",
            18080,
            "own-id",
            None,
            Some("media-module-secret"),
        );
        append_passthrough_env(&mut envs);
        let spec = ModuleSpec {
            slug: "media".into(),
            dir: std::env::temp_dir(),
            bin: PathBuf::from("/usr/bin/env"),
            envs,
            sink: Some(tx),
            watch: false,
            stop: Arc::new(AtomicBool::new(false)),
            cron_app: None,
            port: 0,
        };

        let mut child = start_module(&spec, "test-secret").expect("spawn /usr/bin/env");
        child.wait().expect("child exits");

        let mut lines = Vec::new();
        while let Ok(entry) = rx.recv_timeout(Duration::from_secs(2)) {
            lines.push(entry.msg);
        }

        unsafe {
            match old_internal_secret {
                Some(value) => std::env::set_var("MS_INTERNAL_SECRET", value),
                None => std::env::remove_var("MS_INTERNAL_SECRET"),
            }
        }

        assert!(
            lines
                .iter()
                .any(|line| line == "MS_INTERNAL_SECRET=media-module-secret"),
            "the child must receive its own per-module secret: {lines:?}"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line == "MS_INTERNAL_SECRET=shared-compose-value"),
            "the shared compose value must not override the module secret: {lines:?}"
        );
    }

    /// Real spawn, not just the `Vec` `module_process_envs` returns. Regression
    /// for the actual leak: `main.rs`'s `load_dotenv` loads the *whole* root
    /// `.env` into this CLI process's own env (dotenvy sets every key it
    /// finds, not just the ones this module cares about), so every sibling
    /// module's suffixed `MS_MODULE_ID_<SLUG>` becomes a real var on this
    /// process. `Command` inherits the parent env by default, so without an
    /// explicit `env_clear()` in `start_module`, that suffixed key would
    /// leak into every spawned module regardless of what `spec.envs` says.
    /// Simulates the loaded root `.env` and compose platform configuration by
    /// setting the vars directly, spawns `/usr/bin/env` (which just dumps its
    /// own env to stdout) through `start_module`, and asserts the allowlisted
    /// platform/storage vars are forwarded while the poisoned sibling var is
    /// not.
    #[cfg(unix)]
    #[test]
    fn start_module_does_not_leak_parent_process_env_into_child() {
        let old_module_id = std::env::var_os("MS_MODULE_ID_OAUTH_CORE");
        let old_dispatch_url = std::env::var_os("MS_DISPATCH_URL");
        let old_assertion_key = std::env::var_os("MS_PLATFORM_ASSERTION_PUBLIC_KEY");
        let old_s3_endpoint = std::env::var_os("S3_ENDPOINT");

        // SAFETY: test-only process-global env mutation; no other test reads
        // or depends on these keys, and their prior values are restored below.
        unsafe {
            std::env::set_var("MS_MODULE_ID_OAUTH_CORE", "leaked-sibling-id");
            std::env::set_var("MS_DISPATCH_URL", "https://api.mirrorstack.ai/dispatch");
            std::env::set_var("S3_ENDPOINT", "http://s3:9000");
            std::env::set_var(
                "MS_PLATFORM_ASSERTION_PUBLIC_KEY",
                "test-assertion-public-key",
            );
        }

        let (tx, rx) = mpsc::channel();
        let mut envs = vec![("MS_MODULE_ID".into(), "own-id".into())];
        append_passthrough_env(&mut envs);
        let spec = ModuleSpec {
            slug: "media".into(),
            dir: std::env::temp_dir(),
            bin: PathBuf::from("/usr/bin/env"),
            envs,
            sink: Some(tx),
            watch: false,
            stop: Arc::new(AtomicBool::new(false)),
            cron_app: None,
            port: 0,
        };

        let mut child = start_module(&spec, "test").expect("spawn /usr/bin/env");
        child.wait().expect("child exits");

        let mut lines = Vec::new();
        while let Ok(entry) = rx.recv_timeout(Duration::from_secs(2)) {
            lines.push(entry.msg);
        }

        unsafe {
            for (key, old_value) in [
                ("MS_MODULE_ID_OAUTH_CORE", old_module_id),
                ("MS_DISPATCH_URL", old_dispatch_url),
                ("MS_PLATFORM_ASSERTION_PUBLIC_KEY", old_assertion_key),
                ("S3_ENDPOINT", old_s3_endpoint),
            ] {
                match old_value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }

        assert!(
            lines.iter().any(|l| l == "MS_MODULE_ID=own-id"),
            "expected the child's own plain MS_MODULE_ID in its env: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l == "MS_DISPATCH_URL=https://api.mirrorstack.ai/dispatch"),
            "expected MS_DISPATCH_URL to pass through to the child: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l == "MS_PLATFORM_ASSERTION_PUBLIC_KEY=test-assertion-public-key"),
            "expected MS_PLATFORM_ASSERTION_PUBLIC_KEY to pass through to the child: {lines:?}"
        );
        assert!(
            lines.iter().any(|l| l == "S3_ENDPOINT=http://s3:9000"),
            "expected S3_ENDPOINT to pass through to the child: {lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("MS_MODULE_ID_")),
            "child process env must not inherit a sibling's suffixed MS_MODULE_ID_* key: {lines:?}"
        );
    }
}
