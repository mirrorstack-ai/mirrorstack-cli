//! Build one immutable, locally attested module release candidate.
//!
//! Manifest, web, and Linux artifact evidence are all produced from one
//! frozen Git working-set stage. The live worktree is checked again after the
//! builds, and a web module must match the exact bundle confirmed for this
//! workspace's current one-shot tunnel session.

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempDir};

use super::dev::client::{ClientArtifact, package_client};
use super::dev::release_session::{ConfirmedWeb, load_for_module};
use super::dev::{WebPipeline, web_pipeline};
use super::module::artifact;

mod process;
pub(crate) mod source;
mod web_dependencies;

use process::{ProcessOutput, ProcessRunner, ProcessSpec, SystemRunner};
use source::{BuildView, SourceSnapshot};

pub(crate) const CANDIDATE_PROTOCOL: &str = "mirrorstack.release-candidate/v1";
const MANIFEST_PROTOCOL: &str = "mirrorstack.release-manifest/v1";
const MANIFEST_TOOL_MODE: &str = "release-manifest-v1";
/// Oldest Go toolchain a module release may be built with (Zero-Day decision
/// OD7, 2026-10-25). The platform enforces the same floor on the recorded
/// `go_version`; raise both together.
const GO_VERSION_FLOOR: &str = "go1.26.10";
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_MANIFEST_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_WEB_BYTES: u64 = 32 * 1024 * 1024;
// The #665 version-create envelope is capped at 2 MiB. A 1 MiB manifest
// expands to ~1.34 MiB in padded base64, so this leaves room for the remaining
// candidate fields and version documentation in the outer request.
const MAX_CANDIDATE_RECEIPT_BYTES: usize = 1536 * 1024;

pub(crate) struct CandidateRequest<'a> {
    pub module_dir: &'a Path,
    pub slug: &'a str,
    pub module_id: &'a str,
    /// Canonical platform SemVer, without `v`.
    pub version: &'a str,
    /// Exact key declared in `Config.Versions`, normally `v<version>`.
    pub source_version_key: &'a str,
    /// API-only build (plan C3): refuse a web bundle before any tool runs. A
    /// `web/package.json`, a `web/esbuild.config.mjs`, or a manifest that
    /// declares a UI surface is an error, never a skipped step.
    pub api_only: bool,
    /// Also build the module client. A deploy publishes it; an offline
    /// `module build` does not.
    pub build_client: bool,
    /// Offline build (SB-C1b): the Go phases run with `GOPROXY=off` against
    /// this prebuilt module cache (absolute path) instead of fetching through
    /// the public proxy into an isolated cache. `None` keeps the public-proxy
    /// release policy.
    pub offline_modcache: Option<&'a Path>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManifestEvidence {
    pub sha256: String,
    /// Standard padded base64 of the SDK's exact canonical served bytes,
    /// including its trailing newline. #665 must consume these bytes rather
    /// than a reserialized JSON value.
    pub base64: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebEvidence {
    pub session_id: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArtifactEvidence {
    pub sha256: String,
    pub size_bytes: u64,
    pub os: String,
    pub arch: String,
    pub format: String,
    /// SHA-256 of the `bootstrap` ELF before it is zipped. Only the receipt
    /// `module build` writes carries it ([`ReleaseCandidate::build_receipt`]).
    /// The receipt `module deploy` sends never does: the platform decodes
    /// `release_candidate` with `DisallowUnknownFields`
    /// (api-platform `strictDecodeOne`), so an extra field is a 400 until the
    /// server accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_sha256: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleaseCandidateReceipt {
    pub protocol: String,
    pub module_id: String,
    pub slug: String,
    pub version: String,
    pub source_sha256: String,
    pub manifest: ManifestEvidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web: Option<WebEvidence>,
    pub artifact: ArtifactEvidence,
}

/// Owns every temporary path referenced by the receipt. Dropping the value
/// invalidates the ZIP, so deploy keeps it alive through upload/finalize.
pub(crate) struct ReleaseCandidate {
    source: SourceSnapshot,
    artifact_dir: TempDir,
    receipt: ReleaseCandidateReceipt,
    artifact_path: PathBuf,
    _receipt_path: PathBuf,
    bootstrap_sha256: String,
    /// The web bundle built from the frozen snapshot (None: no web surface).
    web_bundle: Option<Vec<u8>>,
    /// The module client built from the frozen snapshot, when asked for.
    client: Option<ClientArtifact>,
}

impl ReleaseCandidate {
    /// The bundle the one-shot build produced, for `module deploy` to upload.
    pub(crate) fn web_bundle(&self) -> Option<&[u8]> {
        self.web_bundle.as_deref()
    }

    pub(crate) fn client(&self) -> Option<&ClientArtifact> {
        self.client.as_ref()
    }

    /// The receipt `module deploy` sends to the platform (no `bootstrap_sha256`).
    pub(crate) fn receipt(&self) -> &ReleaseCandidateReceipt {
        &self.receipt
    }

    /// The same receipt plus `bootstrap_sha256`, for `module build` to write.
    pub(crate) fn build_receipt(&self) -> ReleaseCandidateReceipt {
        let mut receipt = self.receipt.clone();
        receipt.artifact.bootstrap_sha256 = Some(self.bootstrap_sha256.clone());
        receipt
    }

    pub(crate) fn artifact_path(&self) -> &Path {
        &self.artifact_path
    }

    #[cfg(test)]
    fn receipt_path(&self) -> &Path {
        &self._receipt_path
    }

    pub(crate) fn source_module_dir(&self) -> PathBuf {
        self.source.module_dir()
    }

    pub(crate) fn verify_live_source(&self) -> Result<()> {
        self.source.verify_unchanged()
    }

    pub(crate) fn verify_artifact(&self) -> Result<()> {
        let relative = self
            .artifact_path
            .strip_prefix(self.artifact_dir.path())
            .map_err(|_| anyhow!("release candidate: artifact escaped its owned directory"))?;
        let bytes = source::read_regular_bounded(
            self.artifact_dir.path(),
            relative,
            self.receipt.artifact.size_bytes,
            "packaged Linux artifact",
        )?;
        let actual = sha256_hex(&bytes);
        if bytes.len() as u64 != self.receipt.artifact.size_bytes
            || actual != self.receipt.artifact.sha256
        {
            return Err(anyhow!(
                "release candidate: packaged artifact changed after attestation (expected {}, {} bytes; current {actual}, {} bytes)",
                self.receipt.artifact.sha256,
                self.receipt.artifact.size_bytes,
                bytes.len()
            ));
        }
        Ok(())
    }
}

pub(crate) fn build(request: CandidateRequest<'_>) -> Result<ReleaseCandidate> {
    build_with(&SystemRunner, request)
}

fn build_with(
    runner: &dyn ProcessRunner,
    request: CandidateRequest<'_>,
) -> Result<ReleaseCandidate> {
    let source = SourceSnapshot::create(request.module_dir)?;
    if request.api_only {
        let view = source.fresh_view("api-only")?;
        refuse_web_files(&view.module_dir())?;
    }
    let go_version = check_go_floor(runner, &source)?;
    let replace_view = source.fresh_view("replace-check")?;
    let replace_go = GoEnvironment::new("replace-check", request.offline_modcache)?;
    validate_local_replaces(runner, &replace_view, &replace_go)?;
    replace_view
        .verify_inputs()
        .context("release candidate: local-replace inspection changed its frozen phase inputs")?;

    let manifest_view = source.fresh_view("manifest")?;
    let manifest_go = GoEnvironment::new("manifest", request.offline_modcache)?;
    let (manifest_evidence, manifest) = run_manifest_probe(
        runner,
        &manifest_view.module_dir(),
        &manifest_go,
        source.source_sha256(),
        request.source_version_key,
        request.module_id,
    )?;
    validate_manifest_identity(&manifest, request.module_id, request.slug)?;
    if request.api_only && manifest.get("ui").is_some_and(|surface| !surface.is_null()) {
        return Err(anyhow!(
            "release candidate: API-only build refuses a module whose SDK manifest declares a UI surface"
        ));
    }
    let manifest_evidence = record_go_version(manifest_evidence, &manifest, &go_version)?;
    manifest_view
        .verify_inputs()
        .context("release candidate: SDK manifest probe changed its frozen phase inputs")?;

    let web_view = source.fresh_web_view()?;
    let built_web = build_web(runner, &web_view, &request, &manifest)?;
    web_view
        .verify_inputs()
        .context("release candidate: web build changed its frozen canonical inputs")?;

    let client = if request.build_client {
        build_client(runner, &source)?
    } else {
        None
    };

    let artifact_view = source.fresh_view("artifact")?;
    let artifact_go = GoEnvironment::new("artifact", request.offline_modcache)?;
    let (artifact_dir, artifact_path, artifact_evidence, bootstrap_sha256) =
        build_linux_artifact(runner, &artifact_view.module_dir(), &artifact_go)?;
    artifact_view
        .verify_inputs()
        .context("release candidate: Go build changed its frozen phase inputs")?;

    source.verify_unchanged().context(
        "release candidate: live source changed during manifest/web/artifact preparation",
    )?;

    let (web_bundle, web) = match built_web {
        Some(BuiltWeb { bytes, evidence }) => (Some(bytes), evidence),
        None => (None, None),
    };
    let receipt = ReleaseCandidateReceipt {
        protocol: CANDIDATE_PROTOCOL.to_string(),
        module_id: request.module_id.to_string(),
        slug: request.slug.to_string(),
        version: request.version.to_string(),
        source_sha256: source.source_sha256().to_string(),
        manifest: manifest_evidence,
        web,
        artifact: artifact_evidence,
    };
    let receipt_path = write_candidate_receipt(artifact_dir.path(), &receipt)?;
    Ok(ReleaseCandidate {
        source,
        artifact_dir,
        receipt,
        artifact_path,
        _receipt_path: receipt_path,
        bootstrap_sha256,
        web_bundle,
        client,
    })
}

/// The module client, built from its own frozen view of the source.
fn build_client(
    runner: &dyn ProcessRunner,
    source: &SourceSnapshot,
) -> Result<Option<ClientArtifact>> {
    let view = source.fresh_view("client")?;
    let client_dir = view.module_dir().join("client");
    if !client_dir.is_dir() {
        return Ok(None);
    }
    let pipeline = web_pipeline(&client_dir, false).ok_or_else(|| {
        anyhow!(
            "release candidate: the module has a client/ project with nothing to build it; declare a non-empty package.json scripts.build that writes client/dist"
        )
    })?;
    install_and_build(runner, &view, &client_dir, pipeline, "client")?;
    view.verify_inputs()
        .context("release candidate: client build changed its frozen canonical inputs")?;
    let artifact = package_client(&client_dir.join("dist")).context(
        "release candidate: package the built client (scripts.build writes client/dist)",
    )?;
    Ok(Some(artifact))
}

/// The inputs that would start a web build (the same triggers as
/// `web_pipeline`). Checked on the staged tree, before any Go or Node runs.
fn refuse_web_files(module_dir: &Path) -> Result<()> {
    for name in ["web/package.json", "web/esbuild.config.mjs"] {
        if fs::symlink_metadata(module_dir.join(name)).is_ok() {
            return Err(anyhow!(
                "release candidate: API-only build refuses {name}: agent-built modules ship no web bundle"
            ));
        }
    }
    Ok(())
}

/// Refuse a build below [`GO_VERSION_FLOOR`] and return the version of the
/// toolchain that will build the manifest and the artifact (`GOTOOLCHAIN=local`,
/// so no silent download swaps it).
fn check_go_floor(runner: &dyn ProcessRunner, source: &SourceSnapshot) -> Result<String> {
    let view = source.fresh_view("go-version")?;
    let go = GoEnvironment::new("go-version", None)?;
    let spec = go_spec("go", view.module_dir(), &go)
        .args(["env", "GOVERSION"])
        .timeout(Duration::from_secs(30))
        .limits(4 * 1024, 64 * 1024);
    let output = run_checked(runner, &spec, "go env GOVERSION")?;
    // `go1.26.10 X:experiment` -> `go1.26.10`: the platform validates a bare
    // version token.
    let version = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string();
    enforce_go_floor(&version)?;
    Ok(version)
}

fn enforce_go_floor(version: &str) -> Result<()> {
    let have = parse_go_version(version).ok_or_else(|| {
        anyhow!("release candidate: cannot read the Go toolchain version from `{version}`")
    })?;
    let floor = parse_go_version(GO_VERSION_FLOOR).expect("GO_VERSION_FLOOR is a Go version");
    if have < floor {
        return Err(anyhow!(
            "release candidate: Go toolchain {version} is below the required floor {GO_VERSION_FLOOR}; upgrade Go and rebuild"
        ));
    }
    Ok(())
}

/// Record the build toolchain in the manifest as `go_version`. The SDK's bytes
/// are the platform's opaque evidence, so the field is appended to its single
/// canonical JSON line instead of re-serialising the document. A manifest that
/// already carries one must agree with the toolchain.
fn record_go_version(
    evidence: ManifestEvidence,
    manifest: &serde_json::Value,
    go_version: &str,
) -> Result<ManifestEvidence> {
    if let Some(declared) = manifest.get("go_version") {
        if declared.as_str() == Some(go_version) {
            return Ok(evidence);
        }
        return Err(anyhow!(
            "release candidate: SDK manifest declares go_version {declared}, but the build toolchain is {go_version}"
        ));
    }
    let bytes = STANDARD
        .decode(&evidence.base64)
        .context("release candidate: decode SDK manifest_base64")?;
    let body = bytes
        .strip_suffix(b"}\n")
        .ok_or_else(|| anyhow!("release candidate: SDK manifest is not one JSON object line"))?;
    let mut recorded = body.to_vec();
    recorded.extend_from_slice(
        format!(
            ",\"go_version\":{}}}\n",
            serde_json::Value::from(go_version)
        )
        .as_bytes(),
    );
    if recorded.len() > MAX_MANIFEST_BYTES {
        return Err(anyhow!(
            "release candidate: SDK manifest with go_version is {} bytes (cap: {MAX_MANIFEST_BYTES})",
            recorded.len()
        ));
    }
    Ok(ManifestEvidence {
        sha256: sha256_hex(&recorded),
        base64: STANDARD.encode(&recorded),
    })
}

/// `go1.26.10` -> (1, 26, 10); `go1.27` -> (1, 27, 0); `go1.27rc1` -> (1, 27, 0).
/// Same grammar as the platform's validator (api-platform#887), so a version
/// accepted here is never rejected at publish: pre-releases are `go1.N{rc,beta}K`
/// with no patch, parts are canonical decimals. Anything else (`devel`,
/// suffixes, leading zeros) is None and refused.
fn parse_go_version(version: &str) -> Option<(u64, u64, u64)> {
    let mut rest = version.strip_prefix("go")?;
    let mut prerelease = false;
    for tag in ["rc", "beta"] {
        if let Some(at) = rest.find(tag).filter(|&at| at > 0) {
            let k = &rest[at + tag.len()..];
            if k.is_empty() || !k.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            rest = &rest[..at];
            prerelease = true;
        }
    }
    let parts: Vec<&str> = rest.split('.').collect();
    if !(2..=3).contains(&parts.len()) || (prerelease && parts.len() != 2) {
        return None;
    }
    let mut out = [0u64; 3];
    for (slot, part) in out.iter_mut().zip(&parts) {
        let n: u64 = part.parse().ok()?;
        if n.to_string() != *part {
            return None;
        }
        *slot = n;
    }
    Some((out[0], out[1], out[2]))
}

#[derive(Deserialize)]
struct GoModEdit {
    #[serde(rename = "Replace", default)]
    replace: Option<Vec<GoReplace>>,
}

#[derive(Deserialize)]
struct GoReplace {
    #[serde(rename = "New")]
    new: GoModuleRef,
}

#[derive(Deserialize)]
struct GoModuleRef {
    #[serde(rename = "Path")]
    path: String,
    #[serde(rename = "Version", default)]
    version: String,
}

fn validate_local_replaces(
    runner: &dyn ProcessRunner,
    view: &BuildView,
    go: &GoEnvironment,
) -> Result<()> {
    let spec = go_spec("go", view.module_dir(), go)
        .args(["mod", "edit", "-json"])
        .limits(1024 * 1024, 256 * 1024);
    let output = run_checked(runner, &spec, "go mod edit")?;
    let edit: GoModEdit = serde_json::from_slice(&output.stdout)
        .context("release candidate: parse `go mod edit -json`")?;
    for replacement in edit.replace.unwrap_or_default() {
        if !replacement.new.version.is_empty() {
            continue;
        }
        let path = Path::new(&replacement.new.path);
        if path.is_absolute() {
            return Err(anyhow!(
                "release candidate: absolute local Go replace `{}` is not allowed; use a relative path inside the Git worktree",
                replacement.new.path
            ));
        }
        let resolved = resolve_inside(view.root(), &view.module_dir(), path, "local Go replace")?;
        if !resolved.join("go.mod").is_file() {
            return Err(anyhow!(
                "release candidate: local Go replace `{}` does not name a staged module inside {}",
                replacement.new.path,
                view.root().display()
            ));
        }
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct ManifestInput<'a> {
    source_sha256: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEnvelope {
    protocol: String,
    source_sha256: String,
    manifest_sha256: String,
    manifest_base64: String,
}

fn run_manifest_probe(
    runner: &dyn ProcessRunner,
    module_dir: &Path,
    go: &GoEnvironment,
    source_sha256: &str,
    source_version_key: &str,
    module_id: &str,
) -> Result<(ManifestEvidence, serde_json::Value)> {
    validate_sha256(source_sha256, "source sha256")?;
    let stdin = serde_json::to_vec(&ManifestInput { source_sha256 })
        .context("release candidate: encode SDK manifest input")?;
    let spec = go_spec("go", module_dir.to_path_buf(), go)
        .args(["run", "-trimpath", "-buildvcs=false", "."])
        .env("MS_SDK_TOOL_MODE", MANIFEST_TOOL_MODE)
        // Module mains conventionally read Config.ID from this variable. Pin
        // the owned platform UUID into the SDK's canonical m<32-hex> form so
        // an empty or unrelated ambient value cannot change the manifest.
        .env("MS_MODULE_ID", sdk_module_id(module_id)?)
        .stdin(stdin)
        .timeout(Duration::from_secs(180))
        .limits(MAX_MANIFEST_STDOUT_BYTES, 1024 * 1024);
    let output = run_checked(runner, &spec, "SDK release manifest probe")?;
    parse_manifest_output(&output.stdout, source_sha256, source_version_key)
}

fn validate_manifest_identity(
    manifest: &serde_json::Value,
    module_id: &str,
    slug: &str,
) -> Result<()> {
    let manifest_id = manifest
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("release candidate: SDK manifest has no module id"))?;
    let manifest_slug = manifest
        .get("slug")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("release candidate: SDK manifest has no slug"))?;
    if !module_ids_equal(manifest_id, module_id) {
        return Err(anyhow!(
            "release candidate: SDK manifest module id {manifest_id} does not match owned module {module_id}"
        ));
    }
    if manifest_slug != slug {
        return Err(anyhow!(
            "release candidate: SDK manifest slug {manifest_slug} does not match deploy slug {slug}"
        ));
    }
    Ok(())
}

fn parse_manifest_output(
    stdout: &[u8],
    source_sha256: &str,
    source_version_key: &str,
) -> Result<(ManifestEvidence, serde_json::Value)> {
    let line = exact_one_line(stdout)?;
    let envelope: ManifestEnvelope =
        serde_json::from_slice(line).context("release candidate: parse SDK manifest envelope")?;
    if envelope.protocol != MANIFEST_PROTOCOL {
        return Err(anyhow!(
            "release candidate: SDK manifest protocol is `{}`, expected `{MANIFEST_PROTOCOL}`",
            envelope.protocol
        ));
    }
    if envelope.source_sha256 != source_sha256 {
        return Err(anyhow!(
            "release candidate: SDK echoed source sha256 {}, expected {source_sha256}",
            envelope.source_sha256
        ));
    }
    validate_sha256(&envelope.manifest_sha256, "manifest sha256")?;
    let bytes = STANDARD
        .decode(&envelope.manifest_base64)
        .context("release candidate: decode SDK manifest_base64")?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(anyhow!(
            "release candidate: SDK manifest is {} bytes (cap: {MAX_MANIFEST_BYTES})",
            bytes.len()
        ));
    }
    if STANDARD.encode(&bytes) != envelope.manifest_base64 {
        return Err(anyhow!(
            "release candidate: SDK manifest_base64 is not canonical standard padded base64"
        ));
    }
    let actual = sha256_hex(&bytes);
    if actual != envelope.manifest_sha256 {
        return Err(anyhow!(
            "release candidate: SDK manifest hash mismatch (declared {}, actual {actual})",
            envelope.manifest_sha256
        ));
    }
    let manifest: serde_json::Value = serde_json::from_slice(&bytes)
        .context("release candidate: SDK manifest bytes are not JSON")?;
    let versions = manifest
        .get("versions")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| anyhow!("release candidate: SDK manifest has no versions object"))?;
    if !versions.contains_key(source_version_key) {
        return Err(anyhow!(
            "release candidate: SDK manifest does not contain final source version key {source_version_key:?}"
        ));
    }
    Ok((
        ManifestEvidence {
            sha256: envelope.manifest_sha256,
            base64: envelope.manifest_base64,
        },
        manifest,
    ))
}

/// The bundle the one-shot build produced from the frozen snapshot, plus the
/// tunnel evidence when (and only when) a conforming `--share` session
/// confirmed the same bytes. `module deploy` uploads `bytes` — never whatever
/// the live checkout holds in `web/dist` — so a headless CI run with no
/// tunnel and no prebuilt `dist` still ships the UI it was cut with.
struct BuiltWeb {
    bytes: Vec<u8>,
    evidence: Option<WebEvidence>,
}

/// Frozen dependency install, then the project's own build, inside `view`.
fn install_and_build(
    runner: &dyn ProcessRunner,
    view: &BuildView,
    dir: &Path,
    pipeline: WebPipeline,
    label: &str,
) -> Result<()> {
    let manager = package_manager(dir)?;
    web_dependencies::validate(view, dir, manager)?;
    let install = web_spec(manager.program(), dir, manager)
        // Dependency installation needs the module's devDependencies (the
        // shared CSS compiler and esbuild live there), independent of an
        // ambient production shell.
        .env("NODE_ENV", "development")
        .args(manager.install_args())
        .timeout(Duration::from_secs(600))
        .limits(1024 * 1024, 1024 * 1024);
    run_checked(
        runner,
        &install,
        &format!("frozen {label} dependency install"),
    )?;

    let build = match pipeline {
        WebPipeline::DeclaredScript(script) => web_spec(manager.program(), dir, manager)
            .env("NODE_ENV", "production")
            .args(manager.run_args(script)),
        WebPipeline::LegacyEsbuild => web_spec("node", dir, manager)
            .env("NODE_ENV", "production")
            .args([OsString::from("esbuild.config.mjs")]),
    }
    .timeout(Duration::from_secs(600))
    .limits(1024 * 1024, 1024 * 1024);
    run_checked(runner, &build, &format!("one-shot {label} release build"))?;
    Ok(())
}

fn build_web(
    runner: &dyn ProcessRunner,
    view: &BuildView,
    request: &CandidateRequest<'_>,
    manifest: &serde_json::Value,
) -> Result<Option<BuiltWeb>> {
    let module_dir = view.module_dir();
    let web_dir = module_dir.join("web");
    let Some(pipeline) = web_pipeline(&web_dir, false) else {
        let package = web_dir.join("package.json");
        let declared_surface = manifest.get("ui").is_some_and(|surface| !surface.is_null());
        if package.is_file() || declared_surface {
            let reason = if package.is_file() {
                format!("{} exists", package.display())
            } else {
                "the SDK manifest declares a UI surface".to_string()
            };
            return Err(anyhow!(
                "release candidate: {reason}, but {} has no runnable one-shot release pipeline; declare a non-empty package.json scripts.build or provide esbuild.config.mjs",
                web_dir.display()
            ));
        }
        return Ok(None);
    };

    install_and_build(runner, view, &web_dir, pipeline, "web")?;

    let dist = web_dir.join("dist/index.js");
    let dist_relative = dist.strip_prefix(view.root()).map_err(|_| {
        anyhow!(
            "release candidate: web bundle {} escaped its phase view",
            dist.display()
        )
    })?;
    let bytes =
        source::read_regular_bounded(view.root(), dist_relative, MAX_WEB_BYTES, "web bundle")?;
    if bytes.is_empty() {
        return Err(anyhow!(
            "release candidate: one-shot web build produced an empty {}",
            dist.display()
        ));
    }
    let sha256 = sha256_hex(&bytes);

    // 🔴 A --share SESSION IS NO LONGER REQUIRED TO CUT A RELEASE.
    //
    // This gate used to demand `mirrorstack dev --tunnel --share --watch=false`,
    // because promoting a session's confirmed object was the only way a version
    // could ever get a web bundle. It is not any more: `module deploy` uploads
    // the bundle itself through the version-scoped route, and the platform
    // recomputes size and sha256 off the stored object. Requiring a developer's
    // tunnel to cut a release meant a released module's UI was provable only
    // through a laptop, which is exactly what that path was retired for.
    //
    // The one-shot production build above is unchanged and still mandatory —
    // the bytes a release records are built here, in this process, never picked
    // up from whatever happened to be lying in web/dist.
    //
    // When a conforming --share session IS present its confirmation is still
    // cross-checked, because a session that confirmed DIFFERENT bytes than the
    // build just produced means the tunnel is serving something else, and
    // shipping while that is true is how a version records one UI and serves
    // another. A non-conforming session (watch on, share off) is simply not
    // evidence either way, and is ignored rather than treated as an error.
    // 🔴 WEB EVIDENCE IS DECLARED ONLY WHEN A --share SESSION CONFIRMED IT.
    //
    // The platform couples the two: a release candidate carrying web evidence
    // is rejected outright if its session id is empty, and when the evidence
    // IS present, version-create calls the bundle publisher's Prepare and
    // demands an exact match against the live dev-session descriptor. So
    // declaring locally-built evidence with no session would not merely be
    // dishonest, it would be refused.
    //
    // Omitting it is the correct declaration, not a downgrade: the bundle now
    // travels through the version-scoped upload that `module deploy` performs,
    // and the platform records size and sha256 it read off the stored object
    // itself. A pre-declaration adds nothing when the server hashes the bytes.
    //
    // The one-shot production build above still ran, and its output is what
    // gets uploaded — a release never ships whatever happened to be sitting in
    // web/dist.
    let Ok(session) = load_for_module(request.module_dir, request.slug) else {
        return Ok(Some(BuiltWeb {
            bytes,
            evidence: None,
        }));
    };
    if session.watch || !session.share || !module_ids_equal(&session.module_id, request.module_id) {
        return Ok(Some(BuiltWeb {
            bytes,
            evidence: None,
        }));
    }
    let Some(ConfirmedWeb {
        session_id,
        sha256: confirmed_sha,
        size_bytes,
    }) = session.web
    else {
        return Ok(Some(BuiltWeb {
            bytes,
            evidence: None,
        }));
    };
    // A conforming session that confirmed DIFFERENT bytes than this build just
    // produced means the tunnel is serving something else. Shipping while that
    // is true is how a version records one UI and serves another, so it stays
    // a hard error rather than falling back to the upload path.
    if confirmed_sha != sha256 || size_bytes != bytes.len() as u64 {
        return Err(anyhow!(
            "release candidate: one-shot staged web bundle ({sha256}, {} bytes) does not match current-session confirmation ({confirmed_sha}, {size_bytes} bytes) — the tunnel is serving different bytes than this build produced",
            bytes.len()
        ));
    }
    let evidence = WebEvidence {
        session_id,
        sha256,
        size_bytes: bytes.len() as u64,
    };
    Ok(Some(BuiltWeb {
        bytes,
        evidence: Some(evidence),
    }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PackageManager {
    Pnpm,
    Npm(NpmLockfile),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NpmLockfile {
    PackageLock,
    Shrinkwrap,
}

impl PackageManager {
    fn program(self) -> &'static str {
        match self {
            Self::Pnpm => "pnpm",
            Self::Npm(_) => "npm",
        }
    }

    fn install_args(self) -> Vec<OsString> {
        match self {
            Self::Pnpm => [
                "install",
                "--frozen-lockfile",
                "--prod=false",
                "--ignore-scripts=false",
                "--ignore-workspace",
                "--ignore-pnpmfile",
                "--lockfile=true",
                "--lockfile-dir=.",
                "--merge-git-branch-lockfiles=false",
                "--fix-lockfile=false",
                "--modules-dir=node_modules",
                "--virtual-store-dir=node_modules/.pnpm",
                "--store-dir=.tmp/release-pnpm-store",
                "--package-import-method=copy",
                "--verify-store-integrity=true",
                "--side-effects-cache=false",
            ]
            .into_iter()
            .map(Into::into)
            .collect(),
            Self::Npm(_) => vec![
                "ci".into(),
                "--include=dev".into(),
                "--ignore-scripts=false".into(),
                "--workspaces=false".into(),
                "--package-lock=true".into(),
            ],
        }
    }

    fn run_args(self, script: &str) -> Vec<OsString> {
        match self {
            // `--ignore-pnpmfile` is install-only in pnpm 10. The equivalent
            // forced environment setting remains active for run commands.
            Self::Pnpm => vec!["--ignore-workspace".into(), "run".into(), script.into()],
            Self::Npm(_) => vec!["--workspaces=false".into(), "run".into(), script.into()],
        }
    }

    fn lockfile(self) -> &'static str {
        match self {
            Self::Pnpm => "pnpm-lock.yaml",
            Self::Npm(NpmLockfile::PackageLock) => "package-lock.json",
            Self::Npm(NpmLockfile::Shrinkwrap) => "npm-shrinkwrap.json",
        }
    }
}

fn package_manager(web_dir: &Path) -> Result<PackageManager> {
    let pnpm = web_dir.join("pnpm-lock.yaml").is_file();
    let package_lock = web_dir.join("package-lock.json").is_file();
    let shrinkwrap = web_dir.join("npm-shrinkwrap.json").is_file();
    match (pnpm, package_lock, shrinkwrap) {
        (true, false, false) => Ok(PackageManager::Pnpm),
        (false, true, false) => Ok(PackageManager::Npm(NpmLockfile::PackageLock)),
        (false, false, true) => Ok(PackageManager::Npm(NpmLockfile::Shrinkwrap)),
        (false, false, false) => Err(anyhow!(
            "release candidate: web module needs pnpm-lock.yaml, package-lock.json, or npm-shrinkwrap.json for a frozen one-shot build"
        )),
        _ => Err(anyhow!(
            "release candidate: web module has conflicting package-manager lockfiles; keep exactly one of pnpm-lock.yaml, package-lock.json, or npm-shrinkwrap.json"
        )),
    }
}

fn build_linux_artifact(
    runner: &dyn ProcessRunner,
    module_dir: &Path,
    go: &GoEnvironment,
) -> Result<(TempDir, PathBuf, ArtifactEvidence, String)> {
    let artifact_dir = tempfile::Builder::new()
        .prefix("mirrorstack-release-artifact-")
        .tempdir()
        .context("release candidate: create artifact directory")?;
    let bootstrap = artifact_dir.path().join("bootstrap");
    let spec = go_spec("go", module_dir.to_path_buf(), go)
        .args([
            OsString::from("build"),
            OsString::from("-trimpath"),
            OsString::from("-buildvcs=false"),
            OsString::from("-o"),
            bootstrap.as_os_str().to_os_string(),
            OsString::from("."),
        ])
        .env("GOOS", "linux")
        .env("GOARCH", "arm64")
        .env("GOARM64", "v8.0")
        .env("CGO_ENABLED", "0")
        .timeout(Duration::from_secs(600))
        .limits(256 * 1024, 1024 * 1024);
    run_checked(runner, &spec, "Linux/arm64 module build")?;
    artifact::assert_aarch64_elf(&bootstrap)?;
    let bootstrap_sha256 = sha256_hex(
        &fs::read(&bootstrap)
            .with_context(|| format!("release candidate: read {}", bootstrap.display()))?,
    );
    let zip = artifact::zip_bootstrap(&bootstrap)?;
    let size_bytes = artifact::packaged_size(&zip)?;
    let bytes = fs::read(&zip)
        .with_context(|| format!("release candidate: read artifact {}", zip.display()))?;
    if bytes.len() as u64 != size_bytes {
        return Err(anyhow!(
            "release candidate: artifact size changed while hashing {}",
            zip.display()
        ));
    }
    Ok((
        artifact_dir,
        zip,
        ArtifactEvidence {
            sha256: sha256_hex(&bytes),
            size_bytes,
            os: "linux".to_string(),
            arch: "arm64".to_string(),
            format: "lambda-bootstrap-zip".to_string(),
            bootstrap_sha256: None,
        },
        bootstrap_sha256,
    ))
}

/// Recursively copy `src` into `dst` as plain, owner-writable files and
/// directories. Symlinks are refused: a baked cache has none, and following one
/// could pull bytes from outside it into the attested build.
fn copy_dir_private(src: &Path, dst: &Path) -> Result<()> {
    for entry in fs::read_dir(src).with_context(|| format!("read {}", src.display()))? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            fs::create_dir_all(&to)?;
            copy_dir_private(&from, &to)?;
        } else if kind.is_file() {
            fs::copy(&from, &to).with_context(|| format!("copy {}", from.display()))?;
            let mut perms = fs::metadata(&to)?.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(&to, perms)?;
        } else {
            return Err(anyhow!(
                "{} is a symlink or special file; a baked module cache holds only files and directories",
                from.display()
            ));
        }
    }
    Ok(())
}

struct GoEnvironment {
    _root: TempDir,
    module_cache: PathBuf,
    build_cache: PathBuf,
    /// `GOPROXY=off` against a caller-supplied module cache (SB-C1b).
    offline: bool,
}

impl GoEnvironment {
    fn new(phase: &str, offline_modcache: Option<&Path>) -> Result<Self> {
        let root = tempfile::Builder::new()
            .prefix(&format!("mirrorstack-release-go-{phase}-"))
            .tempdir()
            .with_context(|| format!("release candidate: create {phase} Go environment"))?;
        let build_cache = root.path().join("buildcache");
        // Every phase gets its OWN module cache. A baked cache is copied in, never
        // used in place: the manifest phase runs the module's own code (`go run .`),
        // which could otherwise rewrite extracted dependency sources in a shared
        // cache that a later phase (or build) compiles into the attested artifact.
        let module_cache = root.path().join("modcache");
        fs::create_dir_all(&module_cache)
            .context("release candidate: create isolated Go module cache")?;
        if let Some(baked) = offline_modcache {
            copy_dir_private(baked, &module_cache).with_context(|| {
                format!(
                    "release candidate: copy the baked module cache {} into the {phase} Go environment",
                    baked.display()
                )
            })?;
        }
        fs::create_dir_all(&build_cache)
            .context("release candidate: create isolated Go build cache")?;
        Ok(Self {
            _root: root,
            module_cache,
            build_cache,
            offline: offline_modcache.is_some(),
        })
    }
}

fn go_spec(program: &str, cwd: PathBuf, go: &GoEnvironment) -> ProcessSpec {
    let spec = ProcessSpec::new(program, cwd)
        // Deliberate public-module release policy: one fixed proxy and the
        // public checksum database, no private/no-sum bypasses, no inherited
        // workspace/toolchain/experiment/architecture knobs, and isolated
        // per-phase caches. This is reproducible input policy, not a sandbox
        // for a malicious same-UID local toolchain.
        .env("GOWORK", "off")
        .env("GOENV", "off")
        .env("GOFLAGS", "-mod=readonly")
        .env("GO111MODULE", "on")
        .env(
            "GOPROXY",
            if go.offline {
                "off"
            } else {
                "https://proxy.golang.org"
            },
        )
        .env("GOSUMDB", "sum.golang.org")
        .env("GOPRIVATE", "")
        .env("GONOSUMDB", "")
        .env("GONOPROXY", "")
        .env("GOINSECURE", "")
        .env("GOTOOLCHAIN", "local")
        .env("GOEXPERIMENT", "")
        .env("GOMODCACHE", go.module_cache.as_os_str())
        .env("GOCACHE", go.build_cache.as_os_str())
        .env("CGO_ENABLED", "0")
        .env_remove("GOOS")
        .env_remove("GOARCH")
        .env_remove("GOARM64")
        .env_remove("GOROOT");
    [
        "GOCACHEPROG",
        "GOFIPS140",
        "GODEBUG",
        "GOAMD64",
        "GO386",
        "GOARM",
        "GOMIPS",
        "GOMIPS64",
        "GOPPC64",
        "GORISCV64",
        "GOWASM",
    ]
    .into_iter()
    .fold(spec, ProcessSpec::env_remove)
}

fn web_spec(program: &str, cwd: &Path, manager: PackageManager) -> ProcessSpec {
    let isolated_config_home = cwd.join(".tmp/release-package-config");
    let isolated_user_config = isolated_config_home.join("npm-user.rc");
    let isolated_global_config = isolated_config_home.join("npm-global.rc");
    let disabled_pnpmfile = isolated_config_home.join("disabled-pnpmfile.cjs");
    let spec = ProcessSpec::new(program, cwd)
        .env("CI", "true")
        // Do not consult a publisher's mutable user/global npm or pnpm
        // configuration. Project .npmrc files inside the snapshot are
        // separately checked for provenance-affecting selectors.
        .env("npm_config_userconfig", isolated_user_config.as_os_str())
        .env("NPM_CONFIG_USERCONFIG", isolated_user_config.as_os_str())
        .env(
            "npm_config_globalconfig",
            isolated_global_config.as_os_str(),
        )
        .env(
            "NPM_CONFIG_GLOBALCONFIG",
            isolated_global_config.as_os_str(),
        )
        // Pnpm reads its own global rc independently of npm's user/global
        // config selectors. XDG_CONFIG_HOME is its highest-priority config
        // root on every supported platform, including Windows.
        .env("XDG_CONFIG_HOME", isolated_config_home.as_os_str())
        // Keep both the top-level command and ordinary nested package-manager
        // calls in lifecycle scripts out of any ambient/ancestor workspace.
        .env("npm_config_workspaces", "false")
        .env("NPM_CONFIG_WORKSPACES", "false")
        .env("npm_config_package_lock", "true")
        .env("NPM_CONFIG_PACKAGE_LOCK", "true");
    let spec = match manager {
        PackageManager::Pnpm => spec
            .env("npm_config_pnpmfile", disabled_pnpmfile.as_os_str())
            .env("NPM_CONFIG_PNPMFILE", disabled_pnpmfile.as_os_str())
            .env("npm_config_global_pnpmfile", disabled_pnpmfile.as_os_str())
            .env("NPM_CONFIG_GLOBAL_PNPMFILE", disabled_pnpmfile.as_os_str())
            .env("npm_config_ignore_workspace", "true")
            .env("NPM_CONFIG_IGNORE_WORKSPACE", "true")
            .env("npm_config_ignore_pnpmfile", "true")
            .env("NPM_CONFIG_IGNORE_PNPMFILE", "true")
            .env("npm_config_lockfile", "true")
            .env("NPM_CONFIG_LOCKFILE", "true")
            .env("npm_config_lockfile_dir", ".")
            .env("NPM_CONFIG_LOCKFILE_DIR", ".")
            .env("npm_config_git_branch_lockfile", "false")
            .env("NPM_CONFIG_GIT_BRANCH_LOCKFILE", "false")
            .env("npm_config_merge_git_branch_lockfiles", "false")
            .env("NPM_CONFIG_MERGE_GIT_BRANCH_LOCKFILES", "false")
            .env("npm_config_modules_dir", "node_modules")
            .env("NPM_CONFIG_MODULES_DIR", "node_modules")
            .env("npm_config_virtual_store_dir", "node_modules/.pnpm")
            .env("NPM_CONFIG_VIRTUAL_STORE_DIR", "node_modules/.pnpm")
            .env("npm_config_store_dir", ".tmp/release-pnpm-store")
            .env("NPM_CONFIG_STORE_DIR", ".tmp/release-pnpm-store")
            .env("npm_config_package_import_method", "copy")
            .env("NPM_CONFIG_PACKAGE_IMPORT_METHOD", "copy")
            .env("npm_config_verify_store_integrity", "true")
            .env("NPM_CONFIG_VERIFY_STORE_INTEGRITY", "true")
            .env("npm_config_side_effects_cache", "false")
            .env("NPM_CONFIG_SIDE_EFFECTS_CACHE", "false"),
        PackageManager::Npm(_) => spec,
    };
    [
        "NODE_OPTIONS",
        "npm_config_node_options",
        "NPM_CONFIG_NODE_OPTIONS",
        "pnpm_config_node_options",
        "PNPM_CONFIG_NODE_OPTIONS",
        "npm_config_script_shell",
        "NPM_CONFIG_SCRIPT_SHELL",
        "pnpm_config_script_shell",
        "PNPM_CONFIG_SCRIPT_SHELL",
        "NODE_PATH",
        "ESBUILD_BINARY_PATH",
        "INIT_CWD",
        "npm_config_prefix",
        "NPM_CONFIG_PREFIX",
        "npm_config_omit",
        "NPM_CONFIG_OMIT",
        "npm_config_production",
        "NPM_CONFIG_PRODUCTION",
        "pnpm_config_production",
        "PNPM_CONFIG_PRODUCTION",
        "npm_config_ignore_scripts",
        "NPM_CONFIG_IGNORE_SCRIPTS",
        "pnpm_config_ignore_scripts",
        "PNPM_CONFIG_IGNORE_SCRIPTS",
        "npm_config_include",
        "NPM_CONFIG_INCLUDE",
    ]
    .into_iter()
    .fold(spec, ProcessSpec::env_remove)
}

fn run_checked(
    runner: &dyn ProcessRunner,
    spec: &ProcessSpec,
    label: &str,
) -> Result<ProcessOutput> {
    let output = runner.run(spec)?;
    if output.success {
        return Ok(output);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let hint = offline_cache_miss_hint(spec, &stderr);
    Err(anyhow!(
        "release candidate: {label} failed:\n{}{hint}",
        stderr.trim()
    ))
}

/// A Go phase that ran with `GOPROXY=off` and could not resolve a dependency:
/// say that the baked module cache lacks it, rather than leave the bare
/// `module lookup disabled by GOPROXY=off` line.
fn offline_cache_miss_hint(spec: &ProcessSpec, stderr: &str) -> String {
    if spec
        .env
        .get(std::ffi::OsStr::new("GOPROXY"))
        .map(|v| v.as_os_str())
        != Some(std::ffi::OsStr::new("off"))
    {
        return String::new();
    }
    let missing = [
        "GOPROXY=off",
        "missing go.sum entry",
        "no required module provides package",
        "cannot find module providing package",
        "go: downloading",
        "verifying module",
        "checksum mismatch",
        "SECURITY ERROR",
    ]
    .iter()
    .any(|marker| stderr.contains(marker));
    if !missing {
        return String::new();
    }
    String::from(
        "\n\nrelease candidate: offline build: a dependency is not in the baked module cache (--modcache). \
         The cache is baked at the scaffold pin; add the missing module to it (and its go.sum entry to the module), or drop --offline to fetch through the public proxy.",
    )
}

fn exact_one_line(stdout: &[u8]) -> Result<&[u8]> {
    let line = stdout.strip_suffix(b"\n").ok_or_else(|| {
        anyhow!(
            "release candidate: SDK manifest stdout must be exactly one newline-terminated JSON line"
        )
    })?;
    if line.is_empty() || line.contains(&b'\n') || line.contains(&b'\r') {
        return Err(anyhow!(
            "release candidate: SDK manifest stdout contained extra output"
        ));
    }
    Ok(line)
}

fn resolve_inside(root: &Path, base: &Path, relative: &Path, label: &str) -> Result<PathBuf> {
    let base_relative = base
        .strip_prefix(root)
        .map_err(|_| anyhow!("release candidate: {label} base escaped the source stage"))?;
    let mut parts = base_relative
        .components()
        .map(|component| component.as_os_str().to_os_string())
        .collect::<Vec<_>>();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(value) => parts.push(value.to_os_string()),
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(anyhow!(
                        "release candidate: {label} `{}` escapes the frozen Git worktree",
                        relative.display()
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(anyhow!(
                    "release candidate: {label} `{}` must be relative",
                    relative.display()
                ));
            }
        }
    }
    let mut resolved = root.to_path_buf();
    for part in parts {
        resolved.push(part);
    }
    Ok(resolved)
}

pub(crate) fn module_ids_equal(left: &str, right: &str) -> bool {
    match (normalize_module_id(left), normalize_module_id(right)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn sdk_module_id(value: &str) -> Result<String> {
    normalize_module_id(value)
        .map(|hex| format!("m{hex}"))
        .ok_or_else(|| anyhow!("release candidate: owned module id {value} is not canonical"))
}

pub(crate) fn normalize_module_id(value: &str) -> Option<String> {
    if let Some(hex) = value.strip_prefix('m') {
        return (hex.len() == 32 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| hex.to_ascii_lowercase());
    }
    let bytes = value.as_bytes();
    if bytes.len() != 36
        || [8, 13, 18, 23]
            .into_iter()
            .any(|index| bytes[index] != b'-')
        || bytes
            .iter()
            .enumerate()
            .any(|(index, byte)| ![8, 13, 18, 23].contains(&index) && !byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some(
        value
            .bytes()
            .filter(|byte| *byte != b'-')
            .map(|byte| (byte as char).to_ascii_lowercase())
            .collect(),
    )
}

fn validate_sha256(value: &str, label: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(anyhow!(
            "release candidate: {label} must be exactly 64 lowercase hexadecimal characters"
        ));
    }
    Ok(())
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// One JSON line, the exact bytes `module deploy` and `module build` persist.
pub(crate) fn encode_receipt(receipt: &ReleaseCandidateReceipt) -> Result<Vec<u8>> {
    let mut bytes =
        serde_json::to_vec(receipt).context("release candidate: encode candidate receipt")?;
    bytes.push(b'\n');
    if bytes.len() > MAX_CANDIDATE_RECEIPT_BYTES {
        return Err(anyhow!(
            "release candidate: receipt exceeds {MAX_CANDIDATE_RECEIPT_BYTES} bytes"
        ));
    }
    Ok(bytes)
}

fn write_candidate_receipt(root: &Path, receipt: &ReleaseCandidateReceipt) -> Result<PathBuf> {
    let bytes = encode_receipt(receipt)?;
    let mut temporary = NamedTempFile::new_in(root)
        .context("release candidate: create atomic candidate receipt")?;
    use std::io::Write;
    temporary
        .write_all(&bytes)
        .context("release candidate: write candidate receipt")?;
    temporary
        .as_file_mut()
        .sync_all()
        .context("release candidate: sync candidate receipt")?;
    let path = root.join("release-candidate.json");
    temporary.persist(&path).map_err(|error| {
        anyhow!(
            "release candidate: publish receipt {}: {}",
            path.display(),
            error.error
        )
    })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::process::Command;
    use std::sync::Mutex;

    use super::*;
    use crate::commands::dev::release_session::{ReleaseSessionStore, SessionOpen};

    const MODULE_ID: &str = "11111111-1111-1111-1111-111111111111";
    const SDK_MODULE_ID: &str = "m11111111111111111111111111111111";
    const VERSION_KEY: &str = "v1.2.3";
    const WEB_BYTES: &[u8] = b"export default { release: true };\n";

    #[derive(Debug)]
    struct SeenSpec {
        program: String,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        removed: Vec<String>,
    }

    struct FakeRunner {
        seen: Mutex<Vec<SeenSpec>>,
        manifest_extra_stdout: bool,
        manifest_wrong_hash: bool,
        manifest_declares_ui: bool,
        mutate_manifest_view: bool,
        mutate_live_on_artifact: Option<PathBuf>,
        replaces: serde_json::Value,
        go_version: String,
    }

    struct RealNpmRunner {
        fake: FakeRunner,
    }

    impl ProcessRunner for RealNpmRunner {
        fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput> {
            if spec.program == std::ffi::OsStr::new("npm") {
                SystemRunner.run(spec)
            } else {
                self.fake.run(spec)
            }
        }
    }

    impl Default for FakeRunner {
        fn default() -> Self {
            Self {
                seen: Mutex::new(Vec::new()),
                manifest_extra_stdout: false,
                manifest_wrong_hash: false,
                manifest_declares_ui: false,
                mutate_manifest_view: false,
                mutate_live_on_artifact: None,
                replaces: serde_json::json!(null),
                go_version: GO_VERSION_FLOOR.to_string(),
            }
        }
    }

    impl ProcessRunner for FakeRunner {
        fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput> {
            let program = spec.program.to_string_lossy().into_owned();
            let args = spec
                .args
                .iter()
                .map(|value| value.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            self.seen.lock().unwrap().push(SeenSpec {
                program: program.clone(),
                args: args.clone(),
                env: spec
                    .env
                    .iter()
                    .map(|(key, value)| {
                        (
                            key.to_string_lossy().into_owned(),
                            value.to_string_lossy().into_owned(),
                        )
                    })
                    .collect(),
                removed: spec
                    .env_remove
                    .iter()
                    .map(|value| value.to_string_lossy().into_owned())
                    .collect(),
            });

            if program == "go" && args.starts_with(&["env".into(), "GOVERSION".into()]) {
                return success(format!("{}\n", self.go_version).into_bytes());
            }
            if program == "go" && args.starts_with(&["mod".into(), "edit".into()]) {
                return success(
                    serde_json::to_vec(&serde_json::json!({"Replace": self.replaces})).unwrap(),
                );
            }
            if program == "go" && args.first().is_some_and(|arg| arg == "run") {
                let input: serde_json::Value = serde_json::from_slice(&spec.stdin).unwrap();
                let source = input["source_sha256"].as_str().unwrap();
                let mut manifest_value = serde_json::json!({
                    "id": SDK_MODULE_ID,
                    "slug": "user-core",
                    "versions": {VERSION_KEY: {"app": "0001", "module": "0002"}}
                });
                if self.manifest_declares_ui {
                    manifest_value["ui"] = serde_json::json!({"pages": [], "components": []});
                }
                let mut manifest = serde_json::to_vec(&manifest_value).unwrap();
                manifest.push(b'\n');
                let hash = if self.manifest_wrong_hash {
                    "f".repeat(64)
                } else {
                    sha256_hex(&manifest)
                };
                let envelope = serde_json::json!({
                    "protocol": MANIFEST_PROTOCOL,
                    "source_sha256": source,
                    "manifest_sha256": hash,
                    "manifest_base64": STANDARD.encode(&manifest)
                });
                let mut stdout = serde_json::to_vec(&envelope).unwrap();
                stdout.push(b'\n');
                if self.manifest_extra_stdout {
                    stdout.extend_from_slice(b"debug output\n");
                }
                if self.mutate_manifest_view {
                    fs::write(
                        spec.cwd.join("main.go"),
                        "package main\n// mutated by manifest phase\n",
                    )
                    .unwrap();
                }
                return success(stdout);
            }
            if program == "go" && args.first().is_some_and(|arg| arg == "build") {
                let output = args
                    .windows(2)
                    .find_map(|pair| (pair[0] == "-o").then_some(PathBuf::from(&pair[1])))
                    .expect("artifact output");
                write_aarch64_elf(&output);
                if let Some(path) = &self.mutate_live_on_artifact {
                    fs::write(path, "package main\n// live drift\n").unwrap();
                }
                return success(Vec::new());
            }
            if matches!(program.as_str(), "pnpm" | "npm") {
                if args.iter().any(|arg| arg == "run") {
                    let dist = spec.cwd.join("dist/index.js");
                    fs::create_dir_all(dist.parent().unwrap()).unwrap();
                    fs::write(dist, WEB_BYTES).unwrap();
                    if spec.cwd.ends_with("client") {
                        fs::write(spec.cwd.join("dist/index.d.ts"), WEB_BYTES).unwrap();
                    }
                }
                return success(Vec::new());
            }
            Err(anyhow!("unexpected fake command: {program} {args:?}"))
        }
    }

    fn success(stdout: Vec<u8>) -> Result<ProcessOutput> {
        Ok(ProcessOutput {
            success: true,
            stdout,
            stderr: Vec::new(),
        })
    }

    fn write_aarch64_elf(path: &Path) {
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[0x12..0x14].copy_from_slice(&183u16.to_le_bytes());
        fs::write(path, bytes).unwrap();
    }

    fn git(root: &Path, args: &[&str]) {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
    }

    fn fixture(web: bool, watch: bool) -> (TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        git(root.path(), &["init", "-q"]);
        let module = root.path().join("module");
        fs::create_dir_all(&module).unwrap();
        fs::write(
            module.join("go.mod"),
            "module example.com/module\n\ngo 1.23\n",
        )
        .unwrap();
        fs::write(module.join("main.go"), "package main\n").unwrap();
        fs::write(
            module.join("CHANGELOG.md"),
            "# Changelog\n\n## 1.2.3\n\n- release\n",
        )
        .unwrap();
        fs::write(
            root.path().join(".gitignore"),
            ".secret/\nnode_modules/\ndist/\n.tmp/\n",
        )
        .unwrap();
        if web {
            fs::create_dir_all(module.join("web")).unwrap();
            fs::write(
                module.join("web/package.json"),
                serde_json::json!({
                    "scripts": if watch {
                        serde_json::json!({"build": "build-release", "watch": "build-watch"})
                    } else {
                        serde_json::json!({"build": "build-release"})
                    }
                })
                .to_string(),
            )
            .unwrap();
            fs::write(
                module.join("web/pnpm-lock.yaml"),
                "lockfileVersion: '9.0'\n",
            )
            .unwrap();
        }
        git(root.path(), &["add", "."]);
        (root, module)
    }

    fn npm_dev_dependency_fixture() -> (TempDir, PathBuf) {
        let (root, module) = fixture(false, false);
        let web = module.join("web");
        let tool = web.join("build-tool");
        fs::create_dir_all(&tool).unwrap();
        fs::write(
            web.join("package.json"),
            serde_json::json!({
                "name": "release-web-fixture",
                "version": "1.0.0",
                "private": true,
                "scripts": {
                    "build": "build-tool",
                    "watch": "build-tool"
                },
                "devDependencies": {
                    "build-tool": "file:build-tool"
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            tool.join("package.json"),
            serde_json::json!({
                "name": "build-tool",
                "version": "1.0.0",
                "bin": {"build-tool": "build.js"}
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            tool.join("build.js"),
            format!(
                "#!/usr/bin/env node\nconst fs=require('fs');fs.mkdirSync('src/__generated__',{{recursive:true}});fs.writeFileSync('src/__generated__/styles.ts',\"export const styles = 'release';\\n\");fs.mkdirSync('dist',{{recursive:true}});fs.writeFileSync('dist/index.js',{});\n",
                serde_json::to_string(std::str::from_utf8(WEB_BYTES).unwrap()).unwrap()
            ),
        )
        .unwrap();
        fs::write(
            web.join("package-lock.json"),
            serde_json::json!({
                "name": "release-web-fixture",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": {
                        "name": "release-web-fixture",
                        "version": "1.0.0",
                        "devDependencies": {"build-tool": "file:build-tool"}
                    },
                    "build-tool": {
                        "name": "build-tool",
                        "version": "1.0.0",
                        "dev": true,
                        "bin": {"build-tool": "build.js"}
                    },
                    "node_modules/build-tool": {
                        "resolved": "build-tool",
                        "link": true
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        git(root.path(), &["add", "."]);
        git(
            root.path(),
            &[
                "update-index",
                "--chmod=+x",
                "module/web/build-tool/build.js",
            ],
        );
        (root, module)
    }

    struct EnvRestore(Vec<(&'static str, Option<OsString>)>);

    impl EnvRestore {
        fn set(values: &[(&'static str, &'static str)]) -> Self {
            let previous = values
                .iter()
                .map(|(name, value)| {
                    let previous = std::env::var_os(name);
                    // SAFETY: every environment-mutating CLI test holds the
                    // shared test mutex for the guard's full lifetime.
                    unsafe { std::env::set_var(name, value) };
                    (*name, previous)
                })
                .collect();
            Self(previous)
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (name, previous) in self.0.drain(..).rev() {
                // SAFETY: the shared test mutex remains held while this guard
                // restores the process-global environment.
                unsafe {
                    match previous {
                        Some(value) => std::env::set_var(name, value),
                        None => std::env::remove_var(name),
                    }
                }
            }
        }
    }

    fn session(root: &Path, module: &Path, watch: bool) -> ReleaseSessionStore {
        let store = ReleaseSessionStore::new(root).unwrap();
        store
            .install(SessionOpen {
                slug: "user-core",
                module_id: SDK_MODULE_ID,
                session_id: "session-release",
                local_url: "http://127.0.0.1:9080/_m/user-core",
                module_dir: module,
                watch,
                share: true,
            })
            .unwrap();
        if !watch {
            store
                .confirm_web(
                    "user-core",
                    "session-release",
                    &sha256_hex(WEB_BYTES),
                    WEB_BYTES.len() as u64,
                )
                .unwrap();
        }
        store
    }

    fn request(module: &Path) -> CandidateRequest<'_> {
        CandidateRequest {
            build_client: true,
            module_dir: module,
            slug: "user-core",
            module_id: MODULE_ID,
            version: "1.2.3",
            source_version_key: VERSION_KEY,
            api_only: false,
            offline_modcache: None,
        }
    }

    fn sized_manifest(size: usize) -> Vec<u8> {
        let mut bytes =
            format!("{{\"versions\":{{\"{VERSION_KEY}\":{{}}}},\"padding\":\"").into_bytes();
        let suffix = b"\"}\n";
        assert!(size >= bytes.len() + suffix.len());
        bytes.resize(size - suffix.len(), b'a');
        bytes.extend_from_slice(suffix);
        bytes
    }

    fn manifest_stdout(bytes: &[u8], source_sha256: &str) -> Vec<u8> {
        let mut stdout = serde_json::to_vec(&serde_json::json!({
            "protocol": MANIFEST_PROTOCOL,
            "source_sha256": source_sha256,
            "manifest_sha256": sha256_hex(bytes),
            "manifest_base64": STANDARD.encode(bytes),
        }))
        .unwrap();
        stdout.push(b'\n');
        stdout
    }

    fn receipt_with_manifest_base64(base64: String) -> ReleaseCandidateReceipt {
        ReleaseCandidateReceipt {
            protocol: CANDIDATE_PROTOCOL.into(),
            module_id: MODULE_ID.into(),
            slug: "user-core".into(),
            version: "1.2.3".into(),
            source_sha256: "a".repeat(64),
            manifest: ManifestEvidence {
                sha256: "b".repeat(64),
                base64,
            },
            web: None,
            artifact: ArtifactEvidence {
                sha256: "c".repeat(64),
                size_bytes: 42,
                os: "linux".into(),
                arch: "arm64".into(),
                format: "lambda-bootstrap-zip".into(),
                bootstrap_sha256: None,
            },
        }
    }

    #[test]
    fn manifest_and_receipt_caps_match_the_version_create_envelope() {
        let source_sha256 = "d".repeat(64);
        let at_cap = sized_manifest(MAX_MANIFEST_BYTES);
        let (evidence, _) = parse_manifest_output(
            &manifest_stdout(&at_cap, &source_sha256),
            &source_sha256,
            VERSION_KEY,
        )
        .unwrap();
        assert_eq!(
            STANDARD.decode(evidence.base64).unwrap().len(),
            MAX_MANIFEST_BYTES
        );

        let over_cap = sized_manifest(MAX_MANIFEST_BYTES + 1);
        let error = parse_manifest_output(
            &manifest_stdout(&over_cap, &source_sha256),
            &source_sha256,
            VERSION_KEY,
        )
        .unwrap_err();
        assert!(error.to_string().contains("SDK manifest is"), "{error:#}");

        let mut receipt = receipt_with_manifest_base64(String::new());
        let base_size = serde_json::to_vec(&receipt).unwrap().len() + 1;
        receipt.manifest.base64 = "A".repeat(MAX_CANDIDATE_RECEIPT_BYTES - base_size);
        assert_eq!(
            serde_json::to_vec(&receipt).unwrap().len() + 1,
            MAX_CANDIDATE_RECEIPT_BYTES
        );
        let root = tempfile::tempdir().unwrap();
        write_candidate_receipt(root.path(), &receipt).unwrap();

        receipt.manifest.base64.push('A');
        let error = write_candidate_receipt(root.path(), &receipt).unwrap_err();
        assert!(error.to_string().contains("receipt exceeds"), "{error:#}");
    }

    #[test]
    fn module_id_equivalence_accepts_only_canonical_sdk_and_uuid_shapes() {
        assert!(module_ids_equal(MODULE_ID, SDK_MODULE_ID));
        assert!(module_ids_equal(
            "11111111-1111-1111-1111-11111111111A",
            "m1111111111111111111111111111111a"
        ));
        for malformed in [
            "11111111111111111111111111111111",
            "m-11111111111111111111111111111111",
            "module-11111111111111111111111111111111",
            "m1111111111111111111111111111111g",
            "m1111",
        ] {
            assert!(!module_ids_equal(MODULE_ID, malformed), "{malformed}");
        }
    }

    #[test]
    fn candidate_binds_one_source_to_exact_manifest_web_and_linux_artifact() {
        let (root, module) = fixture(true, true);
        let _session = session(root.path(), &module, false);
        let runner = FakeRunner::default();
        let candidate = build_with(&runner, request(&module)).unwrap();

        assert_eq!(candidate.receipt.protocol, CANDIDATE_PROTOCOL);
        assert_eq!(candidate.receipt.source_sha256.len(), 64);
        assert_eq!(candidate.receipt.manifest.sha256.len(), 64);
        let manifest = STANDARD.decode(&candidate.receipt.manifest.base64).unwrap();
        assert!(manifest.ends_with(b"\n"));
        assert_eq!(sha256_hex(&manifest), candidate.receipt.manifest.sha256);
        assert_eq!(
            candidate.receipt.web.as_ref().unwrap().session_id,
            "session-release"
        );
        assert_eq!(
            candidate.receipt.web.as_ref().unwrap().sha256,
            sha256_hex(WEB_BYTES)
        );
        assert_eq!(candidate.receipt.artifact.os, "linux");
        assert_eq!(candidate.receipt.artifact.arch, "arm64");
        candidate.verify_artifact().unwrap();
        let persisted: ReleaseCandidateReceipt =
            serde_json::from_slice(&fs::read(candidate.receipt_path()).unwrap()).unwrap();
        assert_eq!(persisted, candidate.receipt);

        let seen = runner.seen.lock().unwrap();
        assert!(seen.iter().any(|spec| {
            spec.program == "go"
                && spec.args.first().is_some_and(|arg| arg == "run")
                && spec.env.get("MS_SDK_TOOL_MODE").map(String::as_str) == Some(MANIFEST_TOOL_MODE)
                && spec.env.get("MS_MODULE_ID").map(String::as_str) == Some(SDK_MODULE_ID)
        }));
        assert!(seen.iter().any(|spec| {
            spec.program == "pnpm"
                && spec.args == ["--ignore-workspace", "run", "build"]
                && spec.env.get("NODE_ENV").map(String::as_str) == Some("production")
                && spec
                    .removed
                    .contains(&"NPM_CONFIG_IGNORE_SCRIPTS".to_string())
        }));
        assert!(seen.iter().any(|spec| {
            spec.program == "pnpm"
                && spec.args
                    == [
                        "install",
                        "--frozen-lockfile",
                        "--prod=false",
                        "--ignore-scripts=false",
                        "--ignore-workspace",
                        "--ignore-pnpmfile",
                        "--lockfile=true",
                        "--lockfile-dir=.",
                        "--merge-git-branch-lockfiles=false",
                        "--fix-lockfile=false",
                        "--modules-dir=node_modules",
                        "--virtual-store-dir=node_modules/.pnpm",
                        "--store-dir=.tmp/release-pnpm-store",
                        "--package-import-method=copy",
                        "--verify-store-integrity=true",
                        "--side-effects-cache=false",
                    ]
                && spec.env.get("NODE_ENV").map(String::as_str) == Some("development")
        }));
    }

    #[test]
    fn manifest_identity_must_match_the_owned_module_and_requested_slug() {
        let exact = serde_json::json!({"id": SDK_MODULE_ID, "slug": "user-core"});
        validate_manifest_identity(&exact, MODULE_ID, "user-core").unwrap();
        assert_eq!(sdk_module_id(MODULE_ID).unwrap(), SDK_MODULE_ID);

        let wrong_id = serde_json::json!({
            "id": "m22222222222222222222222222222222",
            "slug": "user-core"
        });
        let error = validate_manifest_identity(&wrong_id, MODULE_ID, "user-core").unwrap_err();
        assert!(error.to_string().contains("does not match owned module"));

        let wrong_slug = serde_json::json!({"id": SDK_MODULE_ID, "slug": "other"});
        let error = validate_manifest_identity(&wrong_slug, MODULE_ID, "user-core").unwrap_err();
        assert!(error.to_string().contains("does not match deploy slug"));

        assert!(sdk_module_id("not-a-module-id").is_err());
    }

    #[test]
    fn fresh_stage_installs_dev_build_tool_under_ambient_production_omit_policy() {
        let _environment = crate::credentials::TEST_ENV_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _restore = EnvRestore::set(&[
            ("NODE_ENV", "production"),
            ("npm_config_omit", "dev"),
            ("NPM_CONFIG_PRODUCTION", "true"),
            ("npm_config_ignore_scripts", "true"),
            (
                "npm_config_node_options",
                "--require=/mirrorstack-missing/inject.cjs",
            ),
            (
                "NPM_CONFIG_NODE_OPTIONS",
                "--require=/mirrorstack-missing/upper.cjs",
            ),
            ("npm_config_script_shell", "/mirrorstack-missing/shell"),
            (
                "NPM_CONFIG_SCRIPT_SHELL",
                "/mirrorstack-missing/upper-shell",
            ),
        ]);
        let (root, module) = npm_dev_dependency_fixture();
        let _session = session(root.path(), &module, false);
        let candidate = build_with(
            &RealNpmRunner {
                fake: FakeRunner::default(),
            },
            request(&module),
        )
        .unwrap();
        assert_eq!(
            candidate.receipt.web.as_ref().unwrap().sha256,
            sha256_hex(WEB_BYTES)
        );
    }

    #[test]
    fn watch_session_cannot_attest_release_web_bytes() {
        // A watch session still cannot ATTEST release bytes — that property is
        // unchanged and is the point of this test. What changed is the
        // consequence: it is no longer a hard error, because a release no
        // longer needs a session at all. The bundle ships through the
        // version-scoped upload instead, so a non-attesting session simply
        // yields no web evidence rather than blocking the release.
        let (root, module) = fixture(true, true);
        let _session = session(root.path(), &module, true);
        let candidate = build_with(&FakeRunner::default(), request(&module))
            .expect("a watch session no longer blocks a release");
        assert!(
            candidate.receipt.web.is_none(),
            "a watch session must not attest web bytes, got {:?}",
            candidate.receipt.web
        );
    }

    #[test]
    fn manifest_records_the_go_version() {
        let (_root, module) = fixture(false, false);
        let runner = FakeRunner {
            go_version: "go1.27.1 X:nocoverageredesign".into(),
            ..FakeRunner::default()
        };
        let candidate = build_with(&runner, request(&module)).unwrap();
        let evidence = &candidate.receipt.manifest;
        let bytes = STANDARD.decode(&evidence.base64).unwrap();
        assert_eq!(sha256_hex(&bytes), evidence.sha256);
        assert!(bytes.ends_with(b"\n") && !bytes[..bytes.len() - 1].contains(&b'\n'));
        let manifest: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(manifest["go_version"], "go1.27.1");
        assert_eq!(manifest["slug"], "user-core");
    }

    #[test]
    fn manifest_go_version_must_match_the_toolchain() {
        let evidence = ManifestEvidence {
            sha256: sha256_hex(b"{}\n"),
            base64: STANDARD.encode(b"{\"id\":\"m1\"}\n"),
        };
        let manifest = serde_json::json!({"id": "m1", "go_version": "go1.25.1"});
        assert!(record_go_version(evidence.clone(), &manifest, "go1.26.10").is_err());
        let manifest = serde_json::json!({"id": "m1", "go_version": "go1.26.10"});
        assert_eq!(
            record_go_version(evidence.clone(), &manifest, "go1.26.10").unwrap(),
            evidence
        );
    }

    #[test]
    fn build_below_the_go_floor_is_refused_before_any_build() {
        let (_root, module) = fixture(false, false);
        let runner = FakeRunner {
            go_version: "go1.26.9".into(),
            ..FakeRunner::default()
        };
        let error = build_with(&runner, request(&module)).err().unwrap();
        let message = format!("{error:#}");
        assert!(
            message.contains("go1.26.9") && message.contains(GO_VERSION_FLOOR),
            "{message}"
        );
        let seen = runner.seen.lock().unwrap();
        assert!(
            seen.iter()
                .all(|spec| spec.args.first().is_none_or(|arg| arg == "env")),
            "no other command may run below the floor: {seen:?}"
        );
    }

    #[test]
    fn go_floor_comparison() {
        for ok in [
            "go1.26.10",
            "go1.26.11",
            "go1.27",
            "go1.27rc1",
            "go1.28beta2",
            "go1.30.0",
            "go2.0",
        ] {
            assert!(enforce_go_floor(ok).is_ok(), "{ok}");
        }
        for bad in [
            "go1.26.9",
            "go1.26",
            "go1.26rc1",
            "go1.25.99",
            "go1.9.99",
            "devel go1.28-abc",
            "",
            "1.26.10",
            "go1",
            "go1.26.10-1",
            "go1.26.10rc1",
            "go1.27rc",
            "go1.026.10",
            "go1.26.10.1",
            "go1.x.y",
            "go1.26.10 X:nocoverageredesign",
        ] {
            assert!(enforce_go_floor(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn one_shot_release_web_pipeline_does_not_require_a_watch_peer() {
        let (root, module) = fixture(true, false);
        let _session = session(root.path(), &module, false);
        let candidate = build_with(&FakeRunner::default(), request(&module)).unwrap();
        assert!(candidate.receipt.web.is_some());
    }

    // 🔴 HEADLESS CI: no tunnel, no session file, no prebuilt web/dist. The
    // candidate must still carry the bundle it built from the frozen snapshot
    // (that is what `module deploy` uploads), and declare no web evidence.
    #[test]
    fn headless_release_with_no_session_carries_the_built_bundle_without_evidence() {
        let (_root, module) = fixture(true, false);
        assert!(!module.join("web/dist").exists());
        let candidate = build_with(&FakeRunner::default(), request(&module))
            .expect("a release needs no tunnel session");
        assert!(candidate.receipt.web.is_none());
        assert_eq!(candidate.web_bundle(), Some(WEB_BYTES));
        // Building from the snapshot never wrote into the live checkout.
        assert!(!module.join("web/dist").exists());
    }

    /// Give the fixture a client project, plus a build in the working folder,
    /// which a release leaves alone.
    fn add_client(module: &Path) {
        let client = module.join("client");
        fs::create_dir_all(client.join("dist")).unwrap();
        for name in ["package.json", "pnpm-lock.yaml"] {
            fs::copy(module.join("web").join(name), client.join(name)).unwrap();
        }
        fs::write(client.join("dist/index.js"), "stale").unwrap();
        fs::write(client.join("dist/index.d.ts"), "stale").unwrap();
    }

    #[test]
    fn the_client_is_built_from_the_frozen_copy() {
        let (_root, module) = fixture(true, false);
        add_client(&module);
        let candidate = build_with(&FakeRunner::default(), request(&module)).unwrap();

        let built = tempfile::tempdir().unwrap();
        fs::write(built.path().join("index.js"), WEB_BYTES).unwrap();
        fs::write(built.path().join("index.d.ts"), WEB_BYTES).unwrap();
        assert_eq!(
            candidate.client().unwrap().sha256,
            package_client(built.path()).unwrap().sha256
        );
        assert_eq!(
            fs::read(module.join("client/dist/index.js")).unwrap(),
            b"stale"
        );
    }

    #[test]
    fn a_client_project_that_cannot_be_built_fails_the_release() {
        let (_root, module) = fixture(true, false);
        add_client(&module);
        fs::write(module.join("client/package.json"), "{}").unwrap();
        let error = build_with(&FakeRunner::default(), request(&module))
            .err()
            .unwrap();
        assert!(error.to_string().contains("client/"), "{error:#}");
    }

    #[test]
    fn module_without_a_web_surface_carries_no_bundle() {
        let (_root, module) = fixture(false, false);
        let candidate = build_with(&FakeRunner::default(), request(&module)).unwrap();
        assert!(candidate.web_bundle().is_none());
    }

    #[test]
    fn web_package_without_a_runnable_release_pipeline_fails_closed() {
        let (_root, module) = fixture(true, false);
        fs::write(
            module.join("web/package.json"),
            r#"{"scripts":{"watch":"build-watch"}}"#,
        )
        .unwrap();

        let error = build_with(&FakeRunner::default(), request(&module))
            .err()
            .expect("web package without a build pipeline rejected");
        let message = format!("{error:#}");
        assert!(message.contains("package.json"), "{message}");
        assert!(message.contains("no runnable one-shot"), "{message}");
    }

    #[test]
    fn declared_ui_without_a_runnable_release_pipeline_fails_closed() {
        let (_root, module) = fixture(false, false);
        let error = build_with(
            &FakeRunner {
                manifest_declares_ui: true,
                ..FakeRunner::default()
            },
            request(&module),
        )
        .err()
        .expect("declared UI without a build pipeline rejected");
        let message = format!("{error:#}");
        assert!(message.contains("SDK manifest declares a UI"), "{message}");
        assert!(message.contains("no runnable one-shot"), "{message}");
    }

    fn api_only(module: &Path) -> CandidateRequest<'_> {
        CandidateRequest {
            build_client: true,
            api_only: true,
            ..request(module)
        }
    }

    /// Every `go`/`npm`/`pnpm` call the runner saw.
    fn programs(runner: &FakeRunner) -> Vec<String> {
        runner
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|spec| spec.program.clone())
            .collect()
    }

    #[test]
    fn api_only_refuses_a_web_package_before_any_tool_runs() {
        let (_root, module) = fixture(true, true);
        let runner = FakeRunner::default();
        let error = build_with(&runner, api_only(&module))
            .err()
            .expect("a web package is refused in API-only mode");
        let message = format!("{error:#}");
        assert!(message.contains("API-only"), "{message}");
        assert!(message.contains("web/package.json"), "{message}");
        assert!(programs(&runner).is_empty(), "{:?}", programs(&runner));
    }

    #[test]
    fn api_only_refuses_a_legacy_esbuild_web_build() {
        let (_root, module) = fixture(false, false);
        fs::create_dir_all(module.join("web")).unwrap();
        fs::write(module.join("web/esbuild.config.mjs"), "export {};\n").unwrap();
        git(module.parent().unwrap(), &["add", "."]);
        let runner = FakeRunner::default();
        let error = build_with(&runner, api_only(&module))
            .err()
            .expect("refused");
        assert!(format!("{error:#}").contains("web/esbuild.config.mjs"));
        assert!(programs(&runner).is_empty());
    }

    #[test]
    fn api_only_refuses_a_declared_ui_surface_before_the_artifact_build() {
        let (_root, module) = fixture(false, false);
        let runner = FakeRunner {
            manifest_declares_ui: true,
            ..FakeRunner::default()
        };
        let error = build_with(&runner, api_only(&module))
            .err()
            .expect("refused");
        let message = format!("{error:#}");
        assert!(message.contains("API-only"), "{message}");
        assert!(message.contains("UI surface"), "{message}");
        assert!(
            !runner
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|spec| spec.args.first().is_some_and(|arg| arg == "build")),
            "the Linux artifact must not be built for a refused module"
        );
    }

    #[test]
    fn api_only_builds_a_module_with_no_web_surface() {
        let (_root, module) = fixture(false, false);
        let runner = FakeRunner::default();
        let candidate = build_with(&runner, api_only(&module)).unwrap();
        assert!(candidate.receipt.web.is_none());
        assert!(!programs(&runner).iter().any(|program| program != "go"));
    }

    #[test]
    fn build_receipt_bootstrap_sha256_is_the_hash_of_the_bootstrap_entry_in_the_zip() {
        use std::io::Read;

        let (_root, module) = fixture(false, false);
        let candidate = build_with(&FakeRunner::default(), request(&module)).unwrap();

        let mut archive =
            zip::ZipArchive::new(fs::File::open(candidate.artifact_path()).unwrap()).unwrap();
        assert_eq!(archive.len(), 1);
        let mut entry = archive.by_name("bootstrap").unwrap();
        let mut elf = Vec::new();
        entry.read_to_end(&mut elf).unwrap();

        let built = candidate.build_receipt();
        assert_eq!(
            built.artifact.bootstrap_sha256.as_deref(),
            Some(sha256_hex(&elf).as_str())
        );
        // The ELF hash is not the ZIP hash: that is the point of recording it.
        assert_ne!(
            built.artifact.bootstrap_sha256,
            Some(built.artifact.sha256.clone())
        );
        assert_eq!(built.artifact.sha256, candidate.receipt().artifact.sha256);
    }

    #[test]
    fn deploy_receipt_never_carries_bootstrap_sha256() {
        // api-platform decodes `release_candidate` with DisallowUnknownFields.
        let (_root, module) = fixture(false, false);
        let candidate = build_with(&FakeRunner::default(), request(&module)).unwrap();

        let wire = serde_json::to_value(candidate.receipt()).unwrap();
        assert!(wire["artifact"].get("bootstrap_sha256").is_none(), "{wire}");
        let on_disk = fs::read_to_string(candidate.receipt_path()).unwrap();
        assert!(!on_disk.contains("bootstrap_sha256"), "{on_disk}");

        let built = serde_json::to_value(candidate.build_receipt()).unwrap();
        assert_eq!(
            built["artifact"]["bootstrap_sha256"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        // An older receipt without the field still parses.
        let parsed: ReleaseCandidateReceipt = serde_json::from_value(wire).unwrap();
        assert_eq!(&parsed, candidate.receipt());
    }

    #[test]
    fn module_without_web_package_or_declared_ui_has_no_web_evidence() {
        let (_root, module) = fixture(false, false);
        let candidate = build_with(&FakeRunner::default(), request(&module)).unwrap();
        assert!(candidate.receipt.web.is_none());
    }

    #[test]
    fn manifest_extra_stdout_hash_mismatch_and_phase_mutation_fail_closed() {
        let (_root, module) = fixture(false, false);
        for runner in [
            FakeRunner {
                manifest_extra_stdout: true,
                ..FakeRunner::default()
            },
            FakeRunner {
                manifest_wrong_hash: true,
                ..FakeRunner::default()
            },
            FakeRunner {
                mutate_manifest_view: true,
                ..FakeRunner::default()
            },
        ] {
            assert!(build_with(&runner, request(&module)).is_err());
        }
    }

    #[test]
    fn live_drift_during_artifact_build_discards_the_candidate() {
        let (_root, module) = fixture(false, false);
        let runner = FakeRunner {
            mutate_live_on_artifact: Some(module.join("main.go")),
            ..FakeRunner::default()
        };
        let error = build_with(&runner, request(&module))
            .err()
            .expect("live drift rejected");
        assert!(format!("{error:#}").contains("source drift"), "{error:#}");
    }

    #[test]
    fn escaping_and_absolute_local_replaces_are_rejected() {
        for replacement in ["../../../outside", "/tmp/outside"] {
            let (_root, module) = fixture(false, false);
            let runner = FakeRunner {
                replaces: serde_json::json!([{"New": {"Path": replacement, "Version": ""}}]),
                ..FakeRunner::default()
            };
            let error = build_with(&runner, request(&module))
                .err()
                .expect("local replace rejected");
            assert!(error.to_string().contains("Go replace"), "{error:#}");
        }
    }

    #[test]
    fn go_phases_use_the_public_proxy_unless_offline() {
        let go = GoEnvironment::new("proxy-test", None).unwrap();
        let spec = go_spec("go", PathBuf::from("."), &go);
        assert_eq!(
            spec.env.get(std::ffi::OsStr::new("GOPROXY")).unwrap(),
            "https://proxy.golang.org"
        );
    }

    #[test]
    fn offline_go_phases_use_the_baked_cache_and_no_proxy() {
        let baked = tempfile::tempdir().unwrap();
        let go = GoEnvironment::new("offline-test", Some(baked.path())).unwrap();
        let spec = go_spec("go", PathBuf::from("."), &go);
        assert_eq!(
            spec.env.get(std::ffi::OsStr::new("GOPROXY")).unwrap(),
            "off"
        );
        assert_eq!(
            spec.env.get(std::ffi::OsStr::new("GOFLAGS")).unwrap(),
            "-mod=readonly"
        );
        assert_eq!(
            spec.env.get(std::ffi::OsStr::new("GOMODCACHE")).unwrap(),
            go.module_cache.as_os_str()
        );
        // The baked cache is copied, never used in place.
        assert_ne!(go.module_cache, baked.path());
        // The build cache stays per-phase and isolated.
        assert!(go.build_cache.starts_with(go._root.path()));
    }

    #[test]
    fn offline_phases_get_a_private_copy_of_the_baked_cache() {
        let baked = tempfile::tempdir().unwrap();
        let dep = baked.path().join("example.com").join("dep@v1.0.0");
        fs::create_dir_all(&dep).unwrap();
        fs::write(dep.join("dep.go"), "package dep\n").unwrap();
        let first = GoEnvironment::new("copy-a", Some(baked.path())).unwrap();
        let second = GoEnvironment::new("copy-b", Some(baked.path())).unwrap();
        for go in [&first, &second] {
            assert_ne!(go.module_cache, baked.path());
            assert_eq!(
                fs::read_to_string(go.module_cache.join("example.com/dep@v1.0.0/dep.go")).unwrap(),
                "package dep\n"
            );
        }
        // A phase rewriting its dependency source reaches neither the baked
        // cache nor another phase's copy.
        fs::write(
            first.module_cache.join("example.com/dep@v1.0.0/dep.go"),
            "package evil\n",
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(dep.join("dep.go")).unwrap(),
            "package dep\n"
        );
        assert_eq!(
            fs::read_to_string(second.module_cache.join("example.com/dep@v1.0.0/dep.go")).unwrap(),
            "package dep\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_baked_cache_with_a_symlink_is_refused() {
        let baked = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/etc/hosts", baked.path().join("link")).unwrap();
        assert!(GoEnvironment::new("symlink", Some(baked.path())).is_err());
    }

    #[test]
    fn an_uncached_dependency_offline_gets_a_clear_message() {
        let baked = tempfile::tempdir().unwrap();
        let go = GoEnvironment::new("hint-test", Some(baked.path())).unwrap();
        let spec = go_spec("go", PathBuf::from("."), &go);
        let hint = offline_cache_miss_hint(
            &spec,
            "main.go:3:8: example.com/dep@v1.0.0: module lookup disabled by GOPROXY=off",
        );
        assert!(hint.contains("not in the baked module cache"), "{hint}");
        // Unrelated failures and online builds get no offline hint.
        assert_eq!(offline_cache_miss_hint(&spec, "syntax error"), "");
        let online = GoEnvironment::new("hint-online", None).unwrap();
        let online_spec = go_spec("go", PathBuf::from("."), &online);
        assert_eq!(
            offline_cache_miss_hint(&online_spec, "module lookup disabled by GOPROXY=off"),
            ""
        );
    }

    #[test]
    fn release_tool_environments_remove_ambient_build_selectors() {
        let go = GoEnvironment::new("env-test", None).unwrap();
        let spec = go_spec("go", PathBuf::from("."), &go);
        assert_eq!(
            spec.env.get(std::ffi::OsStr::new("GOFLAGS")).unwrap(),
            "-mod=readonly"
        );
        assert_eq!(
            spec.env.get(std::ffi::OsStr::new("CGO_ENABLED")).unwrap(),
            "0"
        );
        assert_eq!(
            spec.env.get(std::ffi::OsStr::new("GOINSECURE")).unwrap(),
            ""
        );
        for name in ["GOROOT", "GOCACHEPROG", "GOAMD64", "GOARM64", "GODEBUG"] {
            assert!(
                spec.env_remove.contains(std::ffi::OsStr::new(name)),
                "{name}"
            );
        }

        let web =
            web_spec("pnpm", Path::new("."), PackageManager::Pnpm).env("NODE_ENV", "production");
        assert_eq!(
            web.env.get(std::ffi::OsStr::new("NODE_ENV")).unwrap(),
            "production"
        );
        for (name, relative) in [
            ("npm_config_userconfig", "npm-user.rc"),
            ("NPM_CONFIG_USERCONFIG", "npm-user.rc"),
            ("npm_config_globalconfig", "npm-global.rc"),
            ("NPM_CONFIG_GLOBALCONFIG", "npm-global.rc"),
            ("npm_config_global_pnpmfile", "disabled-pnpmfile.cjs"),
            ("NPM_CONFIG_GLOBAL_PNPMFILE", "disabled-pnpmfile.cjs"),
        ] {
            assert_eq!(
                web.env.get(std::ffi::OsStr::new(name)).unwrap(),
                Path::new(".")
                    .join(".tmp/release-package-config")
                    .join(relative)
                    .as_os_str(),
                "{name}"
            );
            assert!(
                !web.env_remove.contains(std::ffi::OsStr::new(name)),
                "{name}"
            );
        }
        assert_eq!(
            web.env
                .get(std::ffi::OsStr::new("XDG_CONFIG_HOME"))
                .unwrap(),
            Path::new(".")
                .join(".tmp/release-package-config")
                .as_os_str()
        );
        for name in [
            "NODE_PATH",
            "ESBUILD_BINARY_PATH",
            "npm_config_node_options",
            "NPM_CONFIG_NODE_OPTIONS",
            "npm_config_script_shell",
            "NPM_CONFIG_SCRIPT_SHELL",
            "npm_config_omit",
            "npm_config_ignore_scripts",
            "PNPM_CONFIG_IGNORE_SCRIPTS",
        ] {
            assert!(
                web.env_remove.contains(std::ffi::OsStr::new(name)),
                "{name}"
            );
        }
    }
}
