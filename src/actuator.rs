//! Polkit privilege-split actuation protocol and request validator.
//!
//! `mu-cd-agent` runs unprivileged as `User=mu-cd-agent` with `NoNewPrivileges=yes` and
//! `CapabilityBoundingSet=`. Root-only filesystem operations (Btrfs subvolume lifecycle,
//! atomic slot symlink swaps, `/usr/local/bin` installs, and static web root syncs) are
//! serialized as atomic `0600` JSON requests under `/var/lib/mu-cd-agent/requests/<service>.json`
//! and executed by `mu-cd-slot-actuate@<service>.service` via `systemctl --no-ask-password`.

#![deny(unsafe_code)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::btrfs::{
    candidate_binary_names, candidate_systemd_units, is_static_web_service, validate_service_name,
    CommandRunner,
};
use crate::error::AgentError;
use crate::sandbox_it::{validate_sha256_digest, verify_sha256_bytes};
use crate::slot::{LEGACY_CD_ROOT, PRIMARY_CD_ROOT};

/// Current JSON schema version for privilege-split actuation requests.
pub const ACTUATOR_SCHEMA_VERSION: u32 = 1;

/// Default directory storing atomic `0600` actuation requests read by `mu-cd-slot-actuate`.
pub const DEFAULT_REQUEST_DIR: &str = "/var/lib/mu-cd-agent/requests";

/// Environment variable selecting actuator mode (`polkit` vs legacy `direct`).
pub const ACTUATOR_MODE_ENV: &str = "MU_CD_ACTUATOR_MODE";

/// Environment variable overriding the actuation request directory.
pub const ACTUATOR_REQUEST_DIR_ENV: &str = "MU_CD_ACTUATOR_REQUEST_DIR";

/// Systemd template unit prefix executed via `polkit` D-Bus authorization.
pub const ACTUATOR_UNIT_PREFIX: &str = "mu-cd-slot-actuate@";

/// Maximum accepted JSON request payload size (64 KiB).
pub const MAX_ACTUATOR_REQUEST_BYTES: usize = 64 * 1024;

/// Maximum number of operations permitted in a single actuation request.
pub const MAX_ACTUATOR_OPS: usize = 32;

/// Permitted CD root directories enforced by `mu-cd-slot-actuate`.
pub const ALLOWED_CD_ROOTS: &[&str] = &[PRIMARY_CD_ROOT, LEGACY_CD_ROOT];

/// Permitted static web destination prefixes enforced by `mu-cd-slot-actuate`.
pub const ALLOWED_WEB_ROOT_PREFIXES: &[&str] = &["/var/www/", "/srv/www/"];

/// Permitted host binary destination prefixes enforced by `mu-cd-slot-actuate`.
pub const ALLOWED_BIN_PREFIXES: &[&str] = &["/usr/local/bin/", "/usr/bin/"];

/// Permitted source prefixes for `StageBinary` requests.
pub const ALLOWED_STAGE_SOURCE_PREFIXES: &[&str] = &[
    "/srv/mucd/",
    "/srv/muconde/",
    "/var/lib/mu-cd-agent/",
    "/var/lib/mu-registry/",
    "/var/lib/muregist/",
];

const RETENTION_MANIFEST_FILE: &str = ".retention.json";
const ARTIFACT_DIGEST_MARKER: &str = ".artifact_sha256";
const MAX_WEB_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Execution mode for privileged CD operations.
///
/// Enforces 3-phase dogfooded compatibility:
/// - `MU_CD_ACTUATOR_MODE=polkit` or non-root (`euid != 0`) -> [`ActuatorMode::Polkit`]
/// - Legacy `euid == 0` without `MU_CD_ACTUATOR_MODE=polkit` -> [`ActuatorMode::Direct`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActuatorMode {
    Direct,
    Polkit,
}

/// Returns the effective UID of the current process without `unsafe`.
pub fn current_effective_uid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            if let Some(uid_line) = status.lines().find(|l| l.starts_with("Uid:")) {
                // Format: "Uid:\treal\teffective\tsaved\tfs"
                if let Some(euid) = uid_line.split_whitespace().nth(2) {
                    if let Ok(parsed) = euid.parse::<u32>() {
                        return parsed;
                    }
                }
            }
        }
        use std::os::unix::fs::MetadataExt;
        fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Resolves [`ActuatorMode`] from an environment lookup closure and effective UID.
pub fn resolve_actuator_mode_with(
    lookup: &dyn Fn(&str) -> Option<String>,
    euid: u32,
) -> ActuatorMode {
    if let Some(raw) = lookup(ACTUATOR_MODE_ENV) {
        if raw.trim().eq_ignore_ascii_case("polkit") {
            return ActuatorMode::Polkit;
        }
    }
    if euid != 0 {
        return ActuatorMode::Polkit;
    }
    ActuatorMode::Direct
}

/// Resolves [`ActuatorMode`] from process environment and effective UID.
pub fn resolve_actuator_mode() -> ActuatorMode {
    resolve_actuator_mode_with(&|k| std::env::var(k).ok(), current_effective_uid())
}

/// Resolves the actuation request directory from environment or [`DEFAULT_REQUEST_DIR`].
pub fn resolve_request_dir_with(lookup: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    lookup(ACTUATOR_REQUEST_DIR_ENV)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_REQUEST_DIR))
}

/// Returns the current timestamp in milliseconds since Unix epoch.
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Atomic privilege-split actuation request serialized under
/// `/var/lib/mu-cd-agent/requests/<service>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActuationRequest {
    pub schema_version: u32,
    pub request_id: String,
    pub service: String,
    pub created_epoch_ms: u64,
    pub ops: Vec<ActuatorOp>,
}

impl ActuationRequest {
    /// Builds a new schema-v1 actuation request for `service`.
    pub fn new(service: impl Into<String>, ops: Vec<ActuatorOp>) -> Self {
        Self {
            schema_version: ACTUATOR_SCHEMA_VERSION,
            request_id: Uuid::new_v4().simple().to_string(),
            service: service.into(),
            created_epoch_ms: now_epoch_ms(),
            ops,
        }
    }
}

/// Allowlisted privileged operation executed by `mu-cd-slot-actuate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ActuatorOp {
    /// Take a Btrfs snapshot of `source_slot` into `snapshots/<snapshot_name>`.
    BtrfsSnapshot {
        root: String,
        source_slot: String,
        snapshot_name: String,
        readonly: bool,
        #[serde(default)]
        digest: Option<String>,
    },
    /// Create a writable Btrfs subvolume at `<root>/<service>/<slot>`.
    BtrfsCreate { root: String, slot: String },
    /// Delete a Btrfs subvolume (`@a`, `@b`, or `snapshots/@snap-<tag>`).
    BtrfsDelete { root: String, target: String },
    /// Restore `<root>/<service>/<target_slot>` from `snapshots/<snapshot_name>`.
    BtrfsRestoreSnapshot {
        root: String,
        snapshot_name: String,
        target_slot: String,
    },
    /// Atomically replace `<root>/<service>/current` symlink with `target_slot`.
    AtomicSwapSymlink { root: String, target_slot: String },
    /// Verify optional SHA-256 digest and install a staged artifact into `<root>/<service>/<slot>/bin/<dest_name>`.
    StageBinary {
        root: String,
        slot: String,
        source_path: String,
        dest_name: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    /// Verify optional SHA-256 digest and extract a static web `.tar.gz` bundle into
    /// `<root>/<service>/<slot>/dist` without following symlinks.
    StageStaticWebArchive {
        root: String,
        slot: String,
        source_path: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    /// Atomically install `<root>/<service>/<slot>/<staged_rel_path>` into `/usr/local/bin/<mapped>`
    /// (or `/usr/bin/<mapped>`) with mode `0755`.
    InstallBinary {
        root: String,
        slot: String,
        staged_rel_path: String,
        dest_path: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    /// Sync `<root>/<service>/<slot>/dist` into `/var/www/<mapped>` or `/srv/www/<mapped>`.
    SyncStaticWeb {
        root: String,
        slot: String,
        web_root: String,
        #[serde(default)]
        sha256: Option<String>,
    },
}

/// Validates a canonical production CD root (`/srv/mucd` or `/srv/muconde`).
pub fn validate_cd_root(root: &str) -> Result<(), AgentError> {
    if !ALLOWED_CD_ROOTS.contains(&root) {
        return Err(AgentError::PathTraversal(format!(
            "Disallowed CD root '{root}': must be one of {ALLOWED_CD_ROOTS:?}"
        )));
    }
    Ok(())
}

/// Validates a Btrfs A/B slot name (`@a` or `@b`).
pub fn validate_slot_name(slot: &str) -> Result<(), AgentError> {
    if slot != "@a" && slot != "@b" {
        return Err(AgentError::Slot(format!(
            "Invalid Btrfs slot name '{slot}': must be '@a' or '@b'"
        )));
    }
    Ok(())
}

/// Validates a Btrfs snapshot name (`@snap-<tag>`).
pub fn validate_snapshot_name(name: &str) -> Result<(), AgentError> {
    let Some(tag) = name.strip_prefix("@snap-") else {
        return Err(AgentError::Slot(format!(
            "Invalid Btrfs snapshot name '{name}': must start with '@snap-'"
        )));
    };
    if tag.is_empty()
        || tag.starts_with('.')
        || tag.contains("..")
        || tag.contains('/')
        || tag.contains('\\')
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AgentError::Slot(format!(
            "Invalid Btrfs snapshot tag in '{name}'"
        )));
    }
    Ok(())
}

fn validate_delete_target(target: &str) -> Result<(), AgentError> {
    if target == "@a" || target == "@b" {
        return Ok(());
    }
    if let Some(snap_name) = target.strip_prefix("snapshots/") {
        return validate_snapshot_name(snap_name);
    }
    Err(AgentError::PathTraversal(format!(
        "Disallowed Btrfs delete target '{target}': must be '@a', '@b', or 'snapshots/@snap-<tag>'"
    )))
}

fn validate_request_id(request_id: &str) -> Result<(), AgentError> {
    if request_id.is_empty()
        || request_id.len() > 128
        || request_id.contains("..")
        || !request_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AgentError::Config(format!(
            "Invalid actuation request_id '{request_id}'"
        )));
    }
    Ok(())
}

fn validate_relative_no_traversal(raw: &str, label: &str) -> Result<(), AgentError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(AgentError::PathTraversal(format!(
            "Invalid relative {label} '{raw}'"
        )));
    }
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    return Err(AgentError::PathTraversal(format!(
                        "Invalid component in {label} '{raw}'"
                    )));
                }
            }
            _ => {
                return Err(AgentError::PathTraversal(format!(
                    "Forbidden path component in {label} '{raw}'"
                )));
            }
        }
    }
    Ok(())
}

fn validate_install_dest_path(service: &str, dest_path: &str) -> Result<(), AgentError> {
    if dest_path.contains('\0') || dest_path.contains("..") || dest_path.contains('\\') {
        return Err(AgentError::PathTraversal(format!(
            "Unsafe install destination '{dest_path}'"
        )));
    }
    let Some(file_name) = Path::new(dest_path).file_name().and_then(|n| n.to_str()) else {
        return Err(AgentError::PathTraversal(format!(
            "Invalid install destination '{dest_path}'"
        )));
    };
    let exact_match = ALLOWED_BIN_PREFIXES
        .iter()
        .any(|prefix| dest_path == format!("{prefix}{file_name}"));
    if !exact_match {
        return Err(AgentError::PathTraversal(format!(
            "Install destination '{dest_path}' must reside directly under /usr/local/bin/ or /usr/bin/"
        )));
    }
    let allowed = candidate_binary_names(service);
    if !allowed.contains(&file_name) {
        return Err(AgentError::InvalidServiceName(format!(
            "Binary '{file_name}' is not allowlisted for service '{service}'"
        )));
    }
    Ok(())
}

fn validate_web_dest_path(service: &str, web_root: &str) -> Result<(), AgentError> {
    if !is_static_web_service(service) {
        return Err(AgentError::ServiceNotAllowed(format!(
            "Service '{service}' is not a static web service"
        )));
    }
    if web_root.contains('\0')
        || web_root.contains("..")
        || web_root.contains('\\')
        || web_root.ends_with('/')
    {
        return Err(AgentError::PathTraversal(format!(
            "Unsafe static web destination '{web_root}'"
        )));
    }
    let under_allowed = ALLOWED_WEB_ROOT_PREFIXES.iter().any(|prefix| {
        web_root.strip_prefix(prefix).is_some_and(|rest| {
            !rest.is_empty()
                && !rest.contains('/')
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    });
    if !under_allowed {
        return Err(AgentError::PathTraversal(format!(
            "Static web destination '{web_root}' must be a direct subdirectory of /var/www/ or /srv/www/"
        )));
    }
    let leaf = Path::new(web_root)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let allowed_leaf = match service {
        "mu-console" | "muconsole" => matches!(leaf, "mu-console" | "muconsole"),
        "mu-ci-web" | "action-runner-web" => matches!(leaf, "mu-ci-web" | "action-runner-web"),
        "mu-bench" => leaf == "mu-bench",
        _ => false,
    };
    if !allowed_leaf {
        return Err(AgentError::InvalidServiceName(format!(
            "Static web root '{web_root}' does not match allowlisted target for '{service}'"
        )));
    }
    Ok(())
}

fn validate_stage_source_path(source_path: &str) -> Result<(), AgentError> {
    if source_path.contains('\0') || source_path.contains("..") || source_path.contains('\\') {
        return Err(AgentError::PathTraversal(format!(
            "Unsafe stage source path '{source_path}'"
        )));
    }
    if !ALLOWED_STAGE_SOURCE_PREFIXES
        .iter()
        .any(|prefix| source_path.starts_with(prefix))
    {
        return Err(AgentError::PathTraversal(format!(
            "Stage source path '{source_path}' is outside permitted staging/CAS prefixes"
        )));
    }
    Ok(())
}

fn validate_optional_sha256(digest: &Option<String>) -> Result<(), AgentError> {
    if let Some(ref raw) = digest {
        validate_sha256_digest(raw)?;
    }
    Ok(())
}

/// Validates an [`ActuationRequest`] against all service, root, slot, snapshot,
/// digest, and destination allowlist rules. Fails closed on any mismatch.
pub fn validate_actuation_request(
    req: &ActuationRequest,
    expected_service: &str,
) -> Result<(), AgentError> {
    validate_service_name(expected_service)?;
    if req.schema_version != ACTUATOR_SCHEMA_VERSION {
        return Err(AgentError::Config(format!(
            "Unsupported actuation request schema_version {}; expected {ACTUATOR_SCHEMA_VERSION}",
            req.schema_version
        )));
    }
    validate_request_id(&req.request_id)?;
    if req.service != expected_service {
        return Err(AgentError::ServiceNotAllowed(format!(
            "Actuation request service '{}' does not match unit instance '{expected_service}'",
            req.service
        )));
    }
    if req.ops.is_empty() || req.ops.len() > MAX_ACTUATOR_OPS {
        return Err(AgentError::Config(format!(
            "Actuation request op count {} out of allowed range 1..={MAX_ACTUATOR_OPS}",
            req.ops.len()
        )));
    }

    for op in &req.ops {
        match op {
            ActuatorOp::BtrfsSnapshot {
                root,
                source_slot,
                snapshot_name,
                digest,
                ..
            } => {
                validate_cd_root(root)?;
                validate_slot_name(source_slot)?;
                validate_snapshot_name(snapshot_name)?;
                validate_optional_sha256(digest)?;
            }
            ActuatorOp::BtrfsCreate { root, slot } => {
                validate_cd_root(root)?;
                validate_slot_name(slot)?;
            }
            ActuatorOp::BtrfsDelete { root, target } => {
                validate_cd_root(root)?;
                validate_delete_target(target)?;
            }
            ActuatorOp::BtrfsRestoreSnapshot {
                root,
                snapshot_name,
                target_slot,
            } => {
                validate_cd_root(root)?;
                validate_snapshot_name(snapshot_name)?;
                validate_slot_name(target_slot)?;
            }
            ActuatorOp::AtomicSwapSymlink { root, target_slot } => {
                validate_cd_root(root)?;
                validate_slot_name(target_slot)?;
            }
            ActuatorOp::StageBinary {
                root,
                slot,
                source_path,
                dest_name,
                sha256,
            } => {
                validate_cd_root(root)?;
                validate_slot_name(slot)?;
                validate_stage_source_path(source_path)?;
                validate_relative_no_traversal(dest_name, "dest_name")?;
                if dest_name.contains('/') {
                    return Err(AgentError::PathTraversal(format!(
                        "StageBinary dest_name '{dest_name}' must be a single file name"
                    )));
                }
                let allowed_bins = candidate_binary_names(&req.service);
                if dest_name != req.service.as_str() && !allowed_bins.contains(&dest_name.as_str())
                {
                    return Err(AgentError::InvalidServiceName(format!(
                        "StageBinary dest_name '{dest_name}' is not allowlisted for service '{}'",
                        req.service
                    )));
                }
                validate_optional_sha256(sha256)?;
            }
            ActuatorOp::StageStaticWebArchive {
                root,
                slot,
                source_path,
                sha256,
            } => {
                validate_cd_root(root)?;
                validate_slot_name(slot)?;
                validate_stage_source_path(source_path)?;
                if !is_static_web_service(&req.service) {
                    return Err(AgentError::ServiceNotAllowed(format!(
                        "Service '{}' is not a static web service",
                        req.service
                    )));
                }
                validate_optional_sha256(sha256)?;
            }
            ActuatorOp::InstallBinary {
                root,
                slot,
                staged_rel_path,
                dest_path,
                sha256,
            } => {
                validate_cd_root(root)?;
                validate_slot_name(slot)?;
                validate_relative_no_traversal(staged_rel_path, "staged_rel_path")?;
                validate_install_dest_path(&req.service, dest_path)?;
                validate_optional_sha256(sha256)?;
            }
            ActuatorOp::SyncStaticWeb {
                root,
                slot,
                web_root,
                sha256,
            } => {
                validate_cd_root(root)?;
                validate_slot_name(slot)?;
                validate_web_dest_path(&req.service, web_root)?;
                validate_optional_sha256(sha256)?;
            }
        }
    }

    Ok(())
}

/// Validates and atomically writes an [`ActuationRequest`] JSON file with mode `0600`
/// to `<request_dir>/<service>.json`.
pub fn write_actuation_request_atomic(
    request_dir: &Path,
    req: &ActuationRequest,
) -> Result<PathBuf, AgentError> {
    validate_actuation_request(req, &req.service)?;
    let bytes = serde_json::to_vec_pretty(req)
        .map_err(|e| AgentError::Serialization(format!("ActuationRequest JSON encode: {e}")))?;
    if bytes.len() > MAX_ACTUATOR_REQUEST_BYTES {
        return Err(AgentError::Config(format!(
            "ActuationRequest size {} exceeds max {} bytes",
            bytes.len(),
            MAX_ACTUATOR_REQUEST_BYTES
        )));
    }

    fs::create_dir_all(request_dir)?;
    let dest = request_dir.join(format!("{}.json", req.service));
    let tmp = request_dir.join(format!(
        ".{}.json.tmp.{}",
        req.service,
        Uuid::new_v4().simple()
    ));

    if let Err(err) = (|| -> Result<(), AgentError> {
        fs::write(&tmp, &bytes)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &dest)?;
        Ok(())
    })() {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    Ok(dest)
}

/// Reads and strictly validates `<request_dir>/<service>.json` (rejecting symlinks,
/// oversized payloads, group/world-writable modes, and invalid schemas).
pub fn read_and_validate_request_file(
    request_dir: &Path,
    expected_service: &str,
) -> Result<(PathBuf, ActuationRequest), AgentError> {
    validate_service_name(expected_service)?;
    let req_path = request_dir.join(format!("{expected_service}.json"));
    let meta = fs::symlink_metadata(&req_path)?;
    if !meta.file_type().is_file() {
        return Err(AgentError::PathTraversal(format!(
            "Actuation request '{}' must be a regular file (not a symlink or directory)",
            req_path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o022) != 0 {
        return Err(AgentError::SandboxViolation(format!(
            "Actuation request '{}' has unsafe writable permissions {mode:#o}",
            req_path.display()
        )));
    }
    if meta.len() as usize > MAX_ACTUATOR_REQUEST_BYTES {
        return Err(AgentError::Config(format!(
            "Actuation request '{}' exceeds max size of {MAX_ACTUATOR_REQUEST_BYTES} bytes",
            req_path.display()
        )));
    }

    let mut bytes = Vec::with_capacity(meta.len() as usize);
    fs::File::open(&req_path)?
        .take((MAX_ACTUATOR_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ACTUATOR_REQUEST_BYTES {
        return Err(AgentError::Config(format!(
            "Actuation request '{}' exceeds max size of {MAX_ACTUATOR_REQUEST_BYTES} bytes",
            req_path.display()
        )));
    }

    let req: ActuationRequest = serde_json::from_slice(&bytes).map_err(|e| {
        AgentError::Serialization(format!(
            "Failed to parse actuation request '{}': {e}",
            req_path.display()
        ))
    })?;
    validate_actuation_request(&req, expected_service)?;
    Ok((req_path, req))
}

fn verify_file_digest_if_present(path: &Path, expected: &Option<String>) -> Result<(), AgentError> {
    if let Some(ref digest) = expected {
        let bytes = fs::read(path)?;
        verify_sha256_bytes(&bytes, digest)?;
    }
    Ok(())
}

fn reject_symlink_path(path: &Path) -> Result<(), AgentError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AgentError::PathTraversal(format!(
                "Refusing symlink path '{}'",
                path.display()
            )));
        }
    }
    Ok(())
}

fn write_artifact_digest_marker(slot_dir: &Path, digest: &str) -> Result<(), AgentError> {
    let marker = slot_dir.join(ARTIFACT_DIGEST_MARKER);
    let tmp = slot_dir.join(format!(".artifact_sha256.tmp.{}", Uuid::new_v4().simple()));
    fs::write(&tmp, digest.as_bytes())?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    if let Err(err) = fs::rename(&tmp, &marker) {
        let _ = fs::remove_file(&tmp);
        return Err(AgentError::Io(err));
    }
    Ok(())
}

fn execute_stage_static_web_archive(
    slot_dir: &Path,
    source_path: &Path,
    sha256: Option<&str>,
) -> Result<(), AgentError> {
    reject_symlink_path(source_path)?;
    fs::create_dir_all(slot_dir)?;
    crate::btrfs::stage_static_web_bundle_archive_to_slot(source_path, sha256, slot_dir)?;
    if let Some(digest) = sha256 {
        write_artifact_digest_marker(slot_dir, digest)?;
    }
    Ok(())
}

fn update_retention_manifest_after_snapshot(
    snapshots_dir: &Path,
    snapshot_name: &str,
    source_slot: &str,
    digest: Option<&str>,
) -> Result<(), AgentError> {
    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    struct Manifest {
        next_seq: u64,
        entries: Vec<Entry>,
    }
    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct Entry {
        name: String,
        slot: String,
        digest: String,
        seq: u64,
    }

    let manifest_path = snapshots_dir.join(RETENTION_MANIFEST_FILE);
    let mut manifest: Manifest = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    manifest.next_seq = manifest.next_seq.saturating_add(1);
    let seq = manifest.next_seq;
    manifest.entries.retain(|e| e.name != snapshot_name);
    manifest.entries.push(Entry {
        name: snapshot_name.to_string(),
        slot: source_slot.to_string(),
        digest: digest
            .unwrap_or_else(|| snapshot_name.trim_start_matches("@snap-"))
            .to_string(),
        seq,
    });
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| AgentError::Serialization(e.to_string()))?;
    let tmp = snapshots_dir.join(format!(".retention.json.tmp.{}", Uuid::new_v4().simple()));
    fs::write(&tmp, json)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    if let Err(err) = fs::rename(&tmp, &manifest_path) {
        let _ = fs::remove_file(&tmp);
        return Err(AgentError::Io(err));
    }
    Ok(())
}

fn sync_static_web_tree(src: &Path, dst: &Path) -> Result<(), AgentError> {
    if !src.is_dir() {
        return Err(AgentError::Slot(format!(
            "Staged static web directory '{}' does not exist",
            src.display()
        )));
    }
    fs::create_dir_all(dst)?;
    let mut total_bytes: u64 = 0;

    fn copy_dir_no_symlinks(src: &Path, dst: &Path, total: &mut u64) -> Result<(), AgentError> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                return Err(AgentError::PathTraversal(format!(
                    "Refusing symlink '{}' inside static web dist bundle",
                    entry.path().display()
                )));
            }
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if file_type.is_dir() {
                copy_dir_no_symlinks(&from, &to, total)?;
            } else if file_type.is_file() {
                let bytes = fs::read(&from)?;
                *total = total.saturating_add(bytes.len() as u64);
                if *total > MAX_WEB_FILE_BYTES {
                    return Err(AgentError::BundleVerification(format!(
                        "Static web sync exceeds max size ({MAX_WEB_FILE_BYTES} bytes)"
                    )));
                }
                let tmp = dst.join(format!(
                    ".{}.tmp.{}",
                    entry.file_name().to_string_lossy(),
                    Uuid::new_v4().simple()
                ));
                fs::write(&tmp, &bytes)?;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
                if let Err(err) = fs::rename(&tmp, &to) {
                    let _ = fs::remove_file(&tmp);
                    return Err(AgentError::Io(err));
                }
            }
        }
        Ok(())
    }

    copy_dir_no_symlinks(src, dst, &mut total_bytes)
}

/// Executes a pre-validated [`ActuationRequest`] using the provided [`CommandRunner`].
///
/// Called by the `mu-cd-slot-actuate` oneshot binary (with `SystemCommandRunner`) and
/// directly by unit tests (with `MockCommandRunner`).
pub fn execute_validated_request(
    req: &ActuationRequest,
    runner: &dyn CommandRunner,
) -> Result<(), AgentError> {
    validate_actuation_request(req, &req.service)?;

    for op in &req.ops {
        match op {
            ActuatorOp::BtrfsSnapshot {
                root,
                source_slot,
                snapshot_name,
                readonly,
                digest,
            } => {
                let srv_dir = Path::new(root).join(&req.service);
                let src_dir = srv_dir.join(source_slot);
                let snapshots_dir = srv_dir.join("snapshots");
                let snap_dest = snapshots_dir.join(snapshot_name);
                fs::create_dir_all(&snapshots_dir)?;
                reject_symlink_path(&src_dir)?;
                if snap_dest.exists() {
                    let _ = runner.run_command(
                        "btrfs",
                        &["subvolume", "delete", snap_dest.to_str().unwrap_or("")],
                    );
                    if snap_dest.exists() {
                        let _ = fs::remove_dir_all(&snap_dest);
                    }
                }
                let src_str = src_dir.to_str().unwrap_or("");
                let dest_str = snap_dest.to_str().unwrap_or("");
                if *readonly {
                    runner.run_command(
                        "btrfs",
                        &["subvolume", "snapshot", "-r", src_str, dest_str],
                    )?;
                } else {
                    runner.run_command("btrfs", &["subvolume", "snapshot", src_str, dest_str])?;
                }
                update_retention_manifest_after_snapshot(
                    &snapshots_dir,
                    snapshot_name,
                    source_slot,
                    digest.as_deref(),
                )?;
            }
            ActuatorOp::BtrfsCreate { root, slot } => {
                let srv_dir = Path::new(root).join(&req.service);
                let slot_dir = srv_dir.join(slot);
                fs::create_dir_all(&srv_dir)?;
                reject_symlink_path(&slot_dir)?;
                if slot_dir.exists() {
                    let _ = runner.run_command(
                        "btrfs",
                        &["subvolume", "delete", slot_dir.to_str().unwrap_or("")],
                    );
                    if slot_dir.exists() {
                        fs::remove_dir_all(&slot_dir)?;
                    }
                }
                runner.run_command(
                    "btrfs",
                    &["subvolume", "create", slot_dir.to_str().unwrap_or("")],
                )?;
            }
            ActuatorOp::BtrfsDelete { root, target } => {
                let srv_dir = Path::new(root).join(&req.service);
                let target_path = srv_dir.join(target);
                reject_symlink_path(&target_path)?;
                if target_path.exists() {
                    let _ = runner.run_command(
                        "btrfs",
                        &["subvolume", "delete", target_path.to_str().unwrap_or("")],
                    );
                    if target_path.exists() {
                        fs::remove_dir_all(&target_path)?;
                    }
                }
            }
            ActuatorOp::BtrfsRestoreSnapshot {
                root,
                snapshot_name,
                target_slot,
            } => {
                let srv_dir = Path::new(root).join(&req.service);
                let snap_path = srv_dir.join("snapshots").join(snapshot_name);
                let slot_path = srv_dir.join(target_slot);
                reject_symlink_path(&snap_path)?;
                reject_symlink_path(&slot_path)?;
                if !snap_path.is_dir() {
                    return Err(AgentError::Slot(format!(
                        "Snapshot '{}' does not exist",
                        snap_path.display()
                    )));
                }
                if slot_path.exists() {
                    let _ = runner.run_command(
                        "btrfs",
                        &["subvolume", "delete", slot_path.to_str().unwrap_or("")],
                    );
                    if slot_path.exists() {
                        fs::remove_dir_all(&slot_path)?;
                    }
                }
                runner.run_command(
                    "btrfs",
                    &[
                        "subvolume",
                        "snapshot",
                        snap_path.to_str().unwrap_or(""),
                        slot_path.to_str().unwrap_or(""),
                    ],
                )?;
            }
            ActuatorOp::AtomicSwapSymlink { root, target_slot } => {
                let srv_dir = Path::new(root).join(&req.service);
                fs::create_dir_all(&srv_dir)?;
                let tmp_link = srv_dir.join(format!(".current.tmp.{}", Uuid::new_v4().simple()));
                let current_link = srv_dir.join("current");
                std::os::unix::fs::symlink(target_slot, &tmp_link)?;
                if let Err(err) = fs::rename(&tmp_link, &current_link) {
                    let _ = fs::remove_file(&tmp_link);
                    return Err(AgentError::Io(err));
                }
            }
            ActuatorOp::StageBinary {
                root,
                slot,
                source_path,
                dest_name,
                sha256,
            } => {
                let src = Path::new(source_path);
                reject_symlink_path(src)?;
                verify_file_digest_if_present(src, sha256)?;
                let slot_dir = Path::new(root).join(&req.service).join(slot);
                let bin_dir = slot_dir.join("bin");
                fs::create_dir_all(&bin_dir)?;
                let dest = bin_dir.join(dest_name);
                runner.run_command(
                    "install",
                    &["-m", "755", source_path, dest.to_str().unwrap_or("")],
                )?;
                if let Some(ref digest) = sha256 {
                    write_artifact_digest_marker(&slot_dir, digest)?;
                }
            }
            ActuatorOp::StageStaticWebArchive {
                root,
                slot,
                source_path,
                sha256,
            } => {
                let slot_dir = Path::new(root).join(&req.service).join(slot);
                execute_stage_static_web_archive(
                    &slot_dir,
                    Path::new(source_path),
                    sha256.as_deref(),
                )?;
            }
            ActuatorOp::InstallBinary {
                root,
                slot,
                staged_rel_path,
                dest_path,
                sha256,
            } => {
                let staged = Path::new(root)
                    .join(&req.service)
                    .join(slot)
                    .join(staged_rel_path);
                reject_symlink_path(&staged)?;
                if !staged.is_file() {
                    return Err(AgentError::Slot(format!(
                        "Staged binary '{}' does not exist",
                        staged.display()
                    )));
                }
                verify_file_digest_if_present(&staged, sha256)?;
                let dest = Path::new(dest_path);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let staged_str = staged.to_str().unwrap_or("");
                runner.run_command("install", &["-m", "755", staged_str, dest_path])?;
            }
            ActuatorOp::SyncStaticWeb {
                root,
                slot,
                web_root,
                sha256,
            } => {
                let slot_dir = Path::new(root).join(&req.service).join(slot);
                if let Some(ref digest) = sha256 {
                    let marker = slot_dir.join(ARTIFACT_DIGEST_MARKER);
                    let recorded = fs::read_to_string(&marker).map_err(|e| {
                        AgentError::BundleVerification(format!(
                            "Missing slot digest marker '{}': {e}",
                            marker.display()
                        ))
                    })?;
                    if recorded.trim() != digest.as_str() {
                        return Err(AgentError::BundleVerification(format!(
                            "Static web slot digest mismatch: expected {digest}, found {}",
                            recorded.trim()
                        )));
                    }
                }
                let dist_dir = slot_dir.join("dist");
                reject_symlink_path(&dist_dir)?;
                sync_static_web_tree(&dist_dir, Path::new(web_root))?;
            }
        }
    }

    Ok(())
}

/// Validates and executes `<request_dir>/<service>.json` and removes the request file
/// after execution to prevent replay.
pub fn execute_request_file(
    request_dir: &Path,
    expected_service: &str,
    runner: &dyn CommandRunner,
) -> Result<(), AgentError> {
    let (req_path, req) = read_and_validate_request_file(request_dir, expected_service)?;
    let exec_res = execute_validated_request(&req, runner);
    let _ = fs::remove_file(&req_path);
    exec_res
}

/// Unprivileged client dispatching root-scoped operations through `polkit`-authorized
/// `mu-cd-slot-actuate@<service>.service` and `systemctl --no-ask-password`.
#[derive(Clone)]
pub struct PolkitActuator {
    request_dir: PathBuf,
    runner: Arc<dyn CommandRunner>,
}

impl PolkitActuator {
    pub fn new(request_dir: impl Into<PathBuf>, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            request_dir: request_dir.into(),
            runner,
        }
    }

    pub fn request_dir(&self) -> &Path {
        &self.request_dir
    }

    /// Writes an atomic `0600` JSON request and triggers `mu-cd-slot-actuate@<service>.service`
    /// without interactive password prompting.
    pub fn execute_request(&self, req: &ActuationRequest) -> Result<(), AgentError> {
        validate_actuation_request(req, &req.service)?;
        write_actuation_request_atomic(&self.request_dir, req)?;
        let unit = format!("{ACTUATOR_UNIT_PREFIX}{}.service", req.service);
        self.runner
            .run_command("systemctl", &["--no-ask-password", "start", &unit])?;
        Ok(())
    }

    /// Triggers `systemctl --no-ask-password restart <unit>` for an allowlisted unit.
    pub fn restart_unit(&self, service: &str, unit: &str) -> Result<(), AgentError> {
        validate_service_name(service)?;
        if !candidate_systemd_units(service).iter().any(|u| u == unit) {
            return Err(AgentError::InvalidServiceName(format!(
                "Unit '{unit}' is not allowlisted for service '{service}'"
            )));
        }
        self.runner
            .run_command("systemctl", &["--no-ask-password", "restart", unit])?;
        Ok(())
    }

    /// Triggers `systemctl --no-ask-password restart --no-block <unit>` for self-upgrade handoff.
    pub fn restart_unit_no_block(&self, unit: &str) -> Result<(), AgentError> {
        if unit.is_empty()
            || unit.contains("..")
            || unit.contains('/')
            || unit.contains('\\')
            || !unit
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
        {
            return Err(AgentError::InvalidServiceName(format!(
                "Unsafe systemd unit name '{unit}'"
            )));
        }
        self.runner.run_command(
            "systemctl",
            &["--no-ask-password", "restart", "--no-block", unit],
        )?;
        Ok(())
    }

    /// Triggers `systemctl --no-ask-password reload nginx.service`.
    pub fn reload_nginx(&self) -> Result<(), AgentError> {
        self.runner.run_command(
            "systemctl",
            &["--no-ask-password", "reload", "nginx.service"],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::MockCommandRunner;
    use std::collections::HashMap;
    use std::time::Instant;
    use tempfile::tempdir;

    #[test]
    fn test_resolve_actuator_mode_three_phase_compat() {
        let empty = HashMap::<&str, &str>::new();
        assert_eq!(
            resolve_actuator_mode_with(&|k| empty.get(k).map(|v| (*v).to_string()), 0),
            ActuatorMode::Direct
        );
        assert_eq!(
            resolve_actuator_mode_with(&|k| empty.get(k).map(|v| (*v).to_string()), 995),
            ActuatorMode::Polkit
        );
        let polkit = HashMap::from([(ACTUATOR_MODE_ENV, "polkit")]);
        assert_eq!(
            resolve_actuator_mode_with(&|k| polkit.get(k).map(|v| (*v).to_string()), 0),
            ActuatorMode::Polkit
        );
        let direct = HashMap::from([(ACTUATOR_MODE_ENV, "direct")]);
        assert_eq!(
            resolve_actuator_mode_with(&|k| direct.get(k).map(|v| (*v).to_string()), 995),
            ActuatorMode::Polkit
        );
    }

    #[test]
    fn test_validate_actuation_request_allowlists_and_rejections() {
        let valid_digest = "a".repeat(64);
        let ok_req = ActuationRequest::new(
            "mu-registry",
            vec![
                ActuatorOp::AtomicSwapSymlink {
                    root: "/srv/mucd".to_string(),
                    target_slot: "@b".to_string(),
                },
                ActuatorOp::InstallBinary {
                    root: "/srv/mucd".to_string(),
                    slot: "@b".to_string(),
                    staged_rel_path: "bin/mu-registry".to_string(),
                    dest_path: "/usr/local/bin/mu-registry".to_string(),
                    sha256: Some(valid_digest.clone()),
                },
            ],
        );
        assert!(validate_actuation_request(&ok_req, "mu-registry").is_ok());

        // Legacy root /srv/muconde remains allowed during 3-phase migration.
        let legacy_root = ActuationRequest::new(
            "mu-registry",
            vec![ActuatorOp::BtrfsSnapshot {
                root: "/srv/muconde".to_string(),
                source_slot: "@a".to_string(),
                snapshot_name: "@snap-prev".to_string(),
                readonly: true,
                digest: Some(valid_digest.clone()),
            }],
        );
        assert!(validate_actuation_request(&legacy_root, "mu-registry").is_ok());

        // Reject mismatched service name.
        assert!(validate_actuation_request(&ok_req, "mu-cd-agent").is_err());

        // Reject disallowed CD root.
        let bad_root = ActuationRequest::new(
            "mu-registry",
            vec![ActuatorOp::AtomicSwapSymlink {
                root: "/tmp/evil".to_string(),
                target_slot: "@a".to_string(),
            }],
        );
        assert!(validate_actuation_request(&bad_root, "mu-registry").is_err());

        // Reject invalid slot name.
        let bad_slot = ActuationRequest::new(
            "mu-registry",
            vec![ActuatorOp::BtrfsCreate {
                root: "/srv/mucd".to_string(),
                slot: "@c".to_string(),
            }],
        );
        assert!(validate_actuation_request(&bad_slot, "mu-registry").is_err());

        // Reject traversal in snapshot name.
        let bad_snap = ActuationRequest::new(
            "mu-registry",
            vec![ActuatorOp::BtrfsDelete {
                root: "/srv/mucd".to_string(),
                target: "snapshots/@snap-../evil".to_string(),
            }],
        );
        assert!(validate_actuation_request(&bad_snap, "mu-registry").is_err());

        // Reject non-allowlisted binary destination.
        let bad_dest = ActuationRequest::new(
            "mu-registry",
            vec![ActuatorOp::InstallBinary {
                root: "/srv/mucd".to_string(),
                slot: "@a".to_string(),
                staged_rel_path: "bin/mu-registry".to_string(),
                dest_path: "/usr/local/bin/sshd".to_string(),
                sha256: None,
            }],
        );
        assert!(validate_actuation_request(&bad_dest, "mu-registry").is_err());

        // Reject invalid SHA-256 digest.
        let bad_sha = ActuationRequest::new(
            "mu-registry",
            vec![ActuatorOp::InstallBinary {
                root: "/srv/mucd".to_string(),
                slot: "@a".to_string(),
                staged_rel_path: "bin/mu-registry".to_string(),
                dest_path: "/usr/local/bin/mu-registry".to_string(),
                sha256: Some("not-a-sha256".to_string()),
            }],
        );
        assert!(validate_actuation_request(&bad_sha, "mu-registry").is_err());

        // Static web validation permits /var/www/mu-console and /srv/www/mu-console.
        let ok_web = ActuationRequest::new(
            "mu-console",
            vec![ActuatorOp::SyncStaticWeb {
                root: "/srv/mucd".to_string(),
                slot: "@a".to_string(),
                web_root: "/var/www/mu-console".to_string(),
                sha256: Some(valid_digest),
            }],
        );
        assert!(validate_actuation_request(&ok_web, "mu-console").is_ok());

        let bad_web = ActuationRequest::new(
            "mu-console",
            vec![ActuatorOp::SyncStaticWeb {
                root: "/srv/mucd".to_string(),
                slot: "@a".to_string(),
                web_root: "/etc/nginx".to_string(),
                sha256: None,
            }],
        );
        assert!(validate_actuation_request(&bad_web, "mu-console").is_err());

        let ok_bench = ActuationRequest::new(
            "mu-bench",
            vec![ActuatorOp::SyncStaticWeb {
                root: "/srv/mucd".to_string(),
                slot: "@a".to_string(),
                web_root: "/var/www/mu-bench".to_string(),
                sha256: None,
            }],
        );
        assert!(validate_actuation_request(&ok_bench, "mu-bench").is_ok());

        let bad_bench = ActuationRequest::new(
            "mu-bench",
            vec![ActuatorOp::SyncStaticWeb {
                root: "/srv/mucd".to_string(),
                slot: "@a".to_string(),
                web_root: "/var/www/mu-console".to_string(),
                sha256: None,
            }],
        );
        assert!(validate_actuation_request(&bad_bench, "mu-bench").is_err());

        let ok_stage_web = ActuationRequest::new(
            "mu-bench",
            vec![ActuatorOp::StageStaticWebArchive {
                root: "/srv/mucd".to_string(),
                slot: "@b".to_string(),
                source_path: format!("/srv/mucd/staging/{}", "a".repeat(64)),
                sha256: Some("a".repeat(64)),
            }],
        );
        assert!(validate_actuation_request(&ok_stage_web, "mu-bench").is_ok());

        let bad_stage_web_non_static = ActuationRequest::new(
            "mu-registry",
            vec![ActuatorOp::StageStaticWebArchive {
                root: "/srv/mucd".to_string(),
                slot: "@b".to_string(),
                source_path: format!("/srv/mucd/staging/{}", "a".repeat(64)),
                sha256: Some("a".repeat(64)),
            }],
        );
        assert!(validate_actuation_request(&bad_stage_web_non_static, "mu-registry").is_err());

        let bad_stage_web_src = ActuationRequest::new(
            "mu-console",
            vec![ActuatorOp::StageStaticWebArchive {
                root: "/srv/mucd".to_string(),
                slot: "@b".to_string(),
                source_path: "/tmp/evil.tar.gz".to_string(),
                sha256: Some("a".repeat(64)),
            }],
        );
        assert!(validate_actuation_request(&bad_stage_web_src, "mu-console").is_err());

        let bad_stage_web_sha = ActuationRequest::new(
            "mu-console",
            vec![ActuatorOp::StageStaticWebArchive {
                root: "/srv/mucd".to_string(),
                slot: "@b".to_string(),
                source_path: "/srv/mucd/staging/archive.tar.gz".to_string(),
                sha256: Some("bad-digest".to_string()),
            }],
        );
        assert!(validate_actuation_request(&bad_stage_web_sha, "mu-console").is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_execute_stage_static_web_archive_extracts_records_marker_and_rejects_symlink() {
        let temp = tempdir().unwrap();
        let slot_dir = temp.path().join("mu-console/@b");
        let (archive_bytes, archive_digest) = crate::sandbox_it::tests::build_test_tar_gz(&[
            ("dist/index.html", b"<html>bench</html>", 0o644),
            ("dist/assets/app.js", b"console.log('v0.1.2');", 0o644),
        ]);
        let archive_path = temp.path().join("bundle.tar.gz");
        fs::write(&archive_path, &archive_bytes).unwrap();

        execute_stage_static_web_archive(&slot_dir, &archive_path, Some(&archive_digest))
            .expect("valid static web archive extracts and records digest marker");
        assert_eq!(
            fs::read_to_string(slot_dir.join("dist/index.html")).unwrap(),
            "<html>bench</html>"
        );
        assert_eq!(
            fs::read_to_string(slot_dir.join("dist/assets/app.js")).unwrap(),
            "console.log('v0.1.2');"
        );
        assert_eq!(
            fs::read_to_string(slot_dir.join(ARTIFACT_DIGEST_MARKER)).unwrap(),
            archive_digest
        );

        let symlink_path = temp.path().join("bundle-link.tar.gz");
        std::os::unix::fs::symlink(&archive_path, &symlink_path).unwrap();
        let symlink_err =
            execute_stage_static_web_archive(&slot_dir, &symlink_path, Some(&archive_digest))
                .unwrap_err();
        assert!(matches!(symlink_err, AgentError::PathTraversal(_)));

        let mismatch_err =
            execute_stage_static_web_archive(&slot_dir, &archive_path, Some(&"0".repeat(64)))
                .unwrap_err();
        assert!(matches!(mismatch_err, AgentError::BundleVerification(_)));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_atomic_request_write_mode_0600_and_subsecond_rollback_dispatch() {
        let temp = tempdir().unwrap();
        let req_dir = temp.path().join("requests");
        let runner = Arc::new(MockCommandRunner::new(false));
        let actuator = PolkitActuator::new(&req_dir, runner.clone());

        let rollback_req = ActuationRequest::new(
            "mu-registry",
            vec![
                ActuatorOp::AtomicSwapSymlink {
                    root: "/srv/mucd".to_string(),
                    target_slot: "@a".to_string(),
                },
                ActuatorOp::InstallBinary {
                    root: "/srv/mucd".to_string(),
                    slot: "@a".to_string(),
                    staged_rel_path: "bin/mu-registry".to_string(),
                    dest_path: "/usr/local/bin/mu-registry".to_string(),
                    sha256: None,
                },
            ],
        );

        let start = Instant::now();
        actuator.execute_request(&rollback_req).unwrap();
        actuator
            .restart_unit("mu-registry", "mu-registry.service")
            .unwrap();
        let elapsed_ms = start.elapsed().as_millis();
        assert!(
            elapsed_ms < 1000,
            "Rollback actuator dispatch must stay < 1000ms, took {elapsed_ms}ms"
        );

        let written = req_dir.join("mu-registry.json");
        let mode = fs::metadata(&written).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "Actuation request must be written mode 0600");

        let (_path, parsed) = read_and_validate_request_file(&req_dir, "mu-registry").unwrap();
        assert_eq!(parsed.service, "mu-registry");
        assert_eq!(parsed.ops.len(), 2);

        let calls = runner.recorded_calls();
        assert_eq!(
            calls[0],
            vec![
                "systemctl",
                "--no-ask-password",
                "start",
                "mu-cd-slot-actuate@mu-registry.service"
            ]
        );
        assert_eq!(
            calls[1],
            vec![
                "systemctl",
                "--no-ask-password",
                "restart",
                "mu-registry.service"
            ]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_read_request_file_rejects_group_writable_and_symlink() {
        let temp = tempdir().unwrap();
        let req_dir = temp.path().join("requests");
        fs::create_dir_all(&req_dir).unwrap();

        let req = ActuationRequest::new(
            "mu-registry",
            vec![ActuatorOp::AtomicSwapSymlink {
                root: "/srv/mucd".to_string(),
                target_slot: "@a".to_string(),
            }],
        );
        let path = write_actuation_request_atomic(&req_dir, &req).unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(read_and_validate_request_file(&req_dir, "mu-registry").is_err());

        fs::remove_file(&path).unwrap();
        let target = temp.path().join("target.json");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(read_and_validate_request_file(&req_dir, "mu-registry").is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_execute_request_file_validates_digests_and_prevents_replay() {
        use sha2::{Digest, Sha256};

        let temp = tempdir().unwrap();
        let req_dir = temp.path().join("requests");
        fs::create_dir_all(&req_dir).unwrap();

        let runner = MockCommandRunner::new(false);
        let req = ActuationRequest::new(
            "mu-registry",
            vec![ActuatorOp::InstallBinary {
                root: "/srv/mucd".to_string(),
                slot: "@a".to_string(),
                staged_rel_path: "bin/mu-registry".to_string(),
                dest_path: "/usr/local/bin/mu-registry".to_string(),
                sha256: Some(hex::encode(Sha256::digest(b"expected-bytes"))),
            }],
        );
        let req_path = write_actuation_request_atomic(&req_dir, &req).unwrap();
        assert!(req_path.is_file());

        // /srv/mucd/mu-registry/@a/bin/mu-registry does not exist in temp env, so execution
        // fails closed AND removes the consumed request file to prevent replay.
        assert!(execute_request_file(&req_dir, "mu-registry", &runner).is_err());
        assert!(!req_path.exists());
    }
}
