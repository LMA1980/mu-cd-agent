//! Btrfs subvolume snapshotting and atomic candidate binary staging.

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use mu_cd_ipc::{DeploymentSlot, StageDeploymentRequest, StageDeploymentResponse};
use serde::{Deserialize, Serialize};
use tar::{Archive, EntryType};
use uuid::Uuid;

use crate::actuator::{ActuationRequest, ActuatorOp, PolkitActuator};
use crate::error::AgentError;
use crate::manifest::AbRulesConfig;
use crate::sandbox_it::{
    sanitize_relative_path, validate_sha256_digest, verify_sha256_bytes, RegistryAndCasFetcher,
};
use crate::slot::{is_production_cd_root, read_active_slot_at, Slot};

const MAX_STATIC_WEB_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const STATIC_WEB_ARCHIVE_STAGING_DIR: &str = ".dist-staging";

const ARTIFACT_DIGEST_MARKER: &str = ".artifact_sha256";
const RETENTION_MANIFEST_FILE: &str = ".retention.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
struct SnapshotManifest {
    next_seq: u64,
    entries: Vec<SnapshotRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SnapshotRecord {
    name: String,
    slot: String,
    digest: String,
    seq: u64,
}

fn validate_snapshot_tag(raw: &str) -> Result<&str, AgentError> {
    if raw.is_empty()
        || raw.starts_with('.')
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AgentError::Slot(format!(
            "Invalid snapshot digest/tag '{raw}': must match ^[A-Za-z0-9][A-Za-z0-9._-]*$"
        )));
    }
    Ok(raw)
}

fn copy_dir_contents(src: &Path, dst: &Path) -> Result<(), AgentError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let from_path = entry.path();
        let to_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_contents(&from_path, &to_path)?;
        } else if file_type.is_file() {
            fs::copy(&from_path, &to_path)?;
            if let Ok(meta) = fs::metadata(&from_path) {
                let _ = fs::set_permissions(&to_path, meta.permissions());
            }
        }
    }
    Ok(())
}

fn write_file_atomic(dest: &Path, bytes: &[u8], mode: u32) -> Result<(), AgentError> {
    let parent = dest.parent().ok_or_else(|| {
        AgentError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Destination path '{}' has no parent directory",
                dest.display()
            ),
        ))
    })?;
    fs::create_dir_all(parent)?;

    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}", Uuid::new_v4()));

    if let Err(err) = (|| -> Result<(), AgentError> {
        fs::write(&tmp_path, bytes)?;
        let mut perms = fs::metadata(&tmp_path)?.permissions();
        perms.set_mode(mode);
        fs::set_permissions(&tmp_path, perms)?;
        fs::rename(&tmp_path, dest)?;
        Ok(())
    })() {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn validate_git_commit_sha(raw: &str) -> Result<String, AgentError> {
    let trimmed = raw.trim();
    if !(trimmed.len() == 40 || trimmed.len() == 64)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(AgentError::BundleVerification(format!(
            "Invalid pinned git_commit '{raw}': expected full 40- or 64-character hex commit SHA"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Permitted platform service binaries managed by `mu-cd-agent`.
///
/// Strictly scoped to platform application binaries — never the full host OS rootfs.
/// Retains legacy pre-M8 service names alongside M8-aligned names during 3-phase transition.
pub const ALLOWED_SERVICES: &[&str] = &[
    "action-runner",
    "action-runner-worker",
    "action-runner-controller",
    "action-runner-web",
    "muconsole",
    "mu-console",
    "mu-ci-web",
    "mu-bench",
    "muregist",
    "muconde-agent",
    "muconde-controller",
    "muobserve",
    "muobservectl",
    "muobserve-collector",
    "muobserve-sentinel",
    "musentinel",
    "model-runner",
    "k3-manager",
    "jero-manager",
    "jero-engine",
    "jero-worker",
    "k3-worker",
    "jero-kv-cache",
    "k3-kv",
    "mu-ci-worker",
    "mu-ci-controller",
    "mu-registry",
    "mu-cd-agent",
    "mu-cd-controller",
    "mu-observable-hub",
    "mu-observable-collector",
    "mu-observable-sentinel",
    "jero-runner",
];

/// Returns `true` when `service` refers to a static web frontend bundle served by Nginx.
pub fn is_static_web_service(service: &str) -> bool {
    matches!(
        service,
        "muconsole" | "mu-console" | "action-runner-web" | "mu-ci-web" | "mu-bench"
    )
}

/// Maps a logical or M8-aligned service name to candidate host binary names under `/usr/local/bin`.
///
/// Canonical `mu-*` binary names are always returned first, with legacy names preserved strictly
/// as secondary aliases during transition.
pub fn candidate_binary_names(service: &str) -> &'static [&'static str] {
    match service {
        "action-runner" | "action-runner-worker" | "mu-ci-worker" => {
            &["mu-ci-worker", "action-runner"]
        }
        "action-runner-controller" | "mu-ci-controller" => {
            &["mu-ci-controller", "action-runner-controller"]
        }
        "muregist" | "mu-registry" => &["mu-registry", "muregist"],
        "muconde-agent" | "mu-cd-agent" => &["mu-cd-agent", "muconde-agent"],
        "muconde-controller" | "mu-cd-controller" => &["mu-cd-controller", "muconde-controller"],
        "muobserve" | "muobservectl" | "mu-observable-hub" => {
            &["mu-observable-hub", "muobservectl", "muobserve"]
        }
        "muobserve-collector" | "mu-observable-collector" => {
            &["mu-observable-collector", "muobserve-collector"]
        }
        "musentinel" | "muobserve-sentinel" | "mu-observable-sentinel" => {
            &["mu-observable-sentinel", "musentinel", "muobserve-sentinel"]
        }
        "jero-manager" | "k3-manager" => &["jero-manager", "k3-manager"],
        "jero-engine" | "jero-worker" | "k3-worker" => &["jero-engine", "jero-worker", "k3-worker"],
        "jero-kv-cache" | "k3-kv" => &["jero-kv-cache", "k3-kv"],
        "jero-runner" | "model-runner" => &["jero-worker", "k3-worker", "jero-engine"],
        _ => &[],
    }
}

/// Returns candidate systemd unit names in priority order (canonical `mu-*` first, legacy secondary).
/// Static web services resolve to `nginx.service`.
pub fn candidate_systemd_units(service: &str) -> Vec<String> {
    if is_static_web_service(service) {
        return vec!["nginx.service".to_string()];
    }
    let trimmed = service.trim().trim_end_matches(".service");
    let names: &[&str] = match trimmed {
        "action-runner" | "action-runner-worker" | "mu-ci-worker" => {
            &["mu-ci-worker", "action-runner", "action-runner-worker"]
        }
        "action-runner-controller" | "mu-ci-controller" => {
            &["mu-ci-controller", "action-runner-controller"]
        }
        "muregist" | "mu-registry" => &["mu-registry", "muregist"],
        "muconde-agent" | "mu-cd-agent" => &["mu-cd-agent", "muconde-agent"],
        "muconde-controller" | "mu-cd-controller" => &["mu-cd-controller", "muconde-controller"],
        "muobserve" | "muobservectl" | "mu-observable-hub" => {
            &["mu-observable-hub", "muobserve", "muobservectl"]
        }
        "muobserve-collector" | "mu-observable-collector" => {
            &["mu-observable-collector", "muobserve-collector"]
        }
        "musentinel" | "muobserve-sentinel" | "mu-observable-sentinel" => {
            &["mu-observable-sentinel", "musentinel", "muobserve-sentinel"]
        }
        "jero-manager" | "k3-manager" => &["jero-manager", "k3-manager"],
        "jero-engine" | "jero-worker" | "k3-worker" => &["jero-engine", "jero-worker"],
        "jero-kv-cache" | "k3-kv" => &["jero-kv-cache", "k3-kv"],
        "jero-runner" | "model-runner" => &["jero-runner", "model-runner"],
        other => &[other],
    };
    let mut units = Vec::with_capacity(names.len());
    for name in names {
        let unit = format!("{name}.service");
        if !units.contains(&unit) {
            units.push(unit);
        }
    }
    units
}

/// Resolves the default CAS blob root (`/var/lib/mu-registry` before legacy `/var/lib/muregist`).
pub(crate) fn resolve_default_cas_dir(is_dir: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    [
        Path::new("/var/lib/mu-registry"),
        Path::new("/var/lib/muregist"),
    ]
    .into_iter()
    .find(|p| is_dir(p))
    .map(Path::to_path_buf)
}

/// Returns ordered candidate git repository paths for static web asset staging, checking
/// `/var/lib/mu-ci-worker/workspace/repos/...` before legacy `/var/lib/action-runner/workspace/repos/...`.
/// Never references `/home/*` paths so `ProtectHome=yes` remains satisfied.
pub(crate) fn static_web_repo_candidates(service: &str) -> &'static [&'static str] {
    match service {
        "muconsole" | "mu-console" => &[
            "/var/lib/mu-ci-worker/workspace/repos/LMA1980/mu-console",
            "/var/lib/action-runner/workspace/repos/LMA1980/mu-console",
        ],
        "action-runner-web" | "mu-ci-web" => &[
            "/var/lib/mu-ci-worker/workspace/repos/LMA1980/mu-ci-web",
            "/var/lib/action-runner/workspace/repos/LMA1980/mu-ci-web",
        ],
        "mu-bench" => &[
            "/var/lib/mu-ci-worker/workspace/repos/LMA1980/mu-bench",
            "/var/lib/action-runner/workspace/repos/LMA1980/mu-bench",
        ],
        _ => &[],
    }
}

/// Validates a service name against path-traversal patterns and the platform allowlist.
pub fn validate_service_name(service: &str) -> Result<(), AgentError> {
    if service.is_empty() {
        return Err(AgentError::InvalidServiceName("empty service name".into()));
    }
    if service.contains("..") || service.contains('/') || service.contains('\\') {
        return Err(AgentError::PathTraversal(service.to_string()));
    }
    if !service
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(AgentError::InvalidServiceName(service.to_string()));
    }
    if !ALLOWED_SERVICES.contains(&service) {
        return Err(AgentError::ServiceNotAllowed(service.to_string()));
    }
    Ok(())
}

/// Output of an executed external command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Abstract runner for system operations (btrfs, install, systemctl).
pub trait CommandRunner: Send + Sync {
    fn run_command(&self, program: &str, args: &[&str]) -> Result<CommandOutput, AgentError>;
}

/// Real system command runner that executes subprocesses on host Linux environments.
#[derive(Debug, Default)]
pub struct SystemCommandRunner;

impl SystemCommandRunner {
    pub fn new() -> Self {
        Self
    }
}

impl CommandRunner for SystemCommandRunner {
    fn run_command(&self, program: &str, args: &[&str]) -> Result<CommandOutput, AgentError> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(AgentError::Io)?;

        let status = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();

        if !output.status.success() {
            return Err(AgentError::CommandFailed {
                command: format!("{} {}", program, args.join(" ")),
                exit_code: Some(status),
                stderr,
            });
        }

        Ok(CommandOutput {
            status,
            stdout,
            stderr,
        })
    }
}

/// Mock command runner recording invocations and optionally simulating filesystem effects.
#[derive(Debug, Default)]
pub struct MockCommandRunner {
    pub calls: Arc<Mutex<Vec<Vec<String>>>>,
    pub simulate_fs: bool,
    pub fail_command_prefix: Option<String>,
    pub command_outputs: Arc<Mutex<Vec<(String, CommandOutput)>>>,
}

impl MockCommandRunner {
    pub fn new(simulate_fs: bool) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            simulate_fs,
            fail_command_prefix: None,
            command_outputs: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_failure(prefix: impl Into<String>) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            simulate_fs: false,
            fail_command_prefix: Some(prefix.into()),
            command_outputs: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Registers a canned [`CommandOutput`] returned when the formatted command starts with `prefix`.
    pub fn set_command_output(&self, prefix: impl Into<String>, output: CommandOutput) {
        self.command_outputs
            .lock()
            .unwrap()
            .push((prefix.into(), output));
    }

    pub fn recorded_calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for MockCommandRunner {
    fn run_command(&self, program: &str, args: &[&str]) -> Result<CommandOutput, AgentError> {
        let full_cmd: Vec<String> = std::iter::once(program.to_string())
            .chain(args.iter().map(|s| s.to_string()))
            .collect();
        let cmd_line = full_cmd.join(" ");

        self.calls.lock().unwrap().push(full_cmd.clone());

        if let Some(ref fail_prefix) = self.fail_command_prefix {
            if cmd_line.starts_with(fail_prefix) {
                return Err(AgentError::CommandFailed {
                    command: cmd_line,
                    exit_code: Some(1),
                    stderr: "Simulated command failure".into(),
                });
            }
        }

        if let Some((_, output)) = self
            .command_outputs
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(prefix, _)| cmd_line.starts_with(prefix.as_str()))
            .cloned()
        {
            if output.status != 0 {
                return Err(AgentError::CommandFailed {
                    command: cmd_line,
                    exit_code: Some(output.status),
                    stderr: output.stderr,
                });
            }
            return Ok(output);
        }

        if self.simulate_fs {
            // Emulate btrfs subvolume snapshot [-r] <src> <dest>
            if program == "btrfs"
                && args.len() >= 4
                && args[0] == "subvolume"
                && args[1] == "snapshot"
            {
                let src = Path::new(args[args.len() - 2]);
                let dest = Path::new(args[args.len() - 1]);
                if let Some(parent) = dest.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if src.is_dir() {
                    copy_dir_contents(src, dest)?;
                } else {
                    let _ = fs::create_dir_all(dest);
                }
            } else if program == "btrfs"
                && args.len() >= 3
                && args[0] == "subvolume"
                && args[1] == "delete"
            {
                let target = Path::new(args[2]);
                if target.exists() {
                    let _ = fs::remove_dir_all(target);
                }
            } else if program == "btrfs"
                && args.len() >= 3
                && args[0] == "subvolume"
                && args[1] == "create"
            {
                let target = Path::new(args[2]);
                let _ = fs::create_dir_all(target);
            } else if program == "install" && args.len() >= 4 && args[0] == "-m" && args[1] == "755"
            {
                let src = Path::new(args[2]);
                let dest = Path::new(args[3]);
                if let Some(parent) = dest.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if src.exists() {
                    let bytes = fs::read(src).map_err(AgentError::Io)?;
                    fs::write(dest, bytes).map_err(AgentError::Io)?;
                } else {
                    fs::write(dest, b"#!/bin/sh\necho mock\n").map_err(AgentError::Io)?;
                }
                let mut perms = fs::metadata(dest).map_err(AgentError::Io)?.permissions();
                perms.set_mode(0o755);
                fs::set_permissions(dest, perms).map_err(AgentError::Io)?;
            }
        }

        Ok(CommandOutput {
            status: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

fn load_snapshot_manifest(snapshots_dir: &Path) -> SnapshotManifest {
    let manifest_path = snapshots_dir.join(RETENTION_MANIFEST_FILE);
    fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_snapshot_manifest(
    snapshots_dir: &Path,
    manifest: &SnapshotManifest,
) -> Result<(), AgentError> {
    let manifest_path = snapshots_dir.join(RETENTION_MANIFEST_FILE);
    let json = serde_json::to_vec_pretty(manifest)
        .map_err(|e| AgentError::Serialization(e.to_string()))?;
    fs::write(manifest_path, json)?;
    Ok(())
}

fn ordered_snapshot_names(snapshots_dir: &Path, manifest: &SnapshotManifest) -> Vec<String> {
    if !snapshots_dir.is_dir() {
        return Vec::new();
    }
    let seq_by_name: HashMap<&str, u64> = manifest
        .entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry.seq))
        .collect();

    let mut items: Vec<(u64, u128, String)> = Vec::new();
    if let Ok(entries) = fs::read_dir(snapshots_dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if !file_name.starts_with("@snap-") {
                continue;
            }
            let seq = seq_by_name.get(file_name.as_str()).copied().unwrap_or(0);
            let mtime_nanos = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t: SystemTime| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            items.push((seq, mtime_nanos, file_name));
        }
    }

    items.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    items.into_iter().map(|(_, _, name)| name).collect()
}

pub(crate) fn find_latest_snapshot_for_slot(
    service_dir: &Path,
    restore_slot: Slot,
) -> Result<Option<PathBuf>, AgentError> {
    let snapshots_dir = service_dir.join("snapshots");
    if !snapshots_dir.is_dir() {
        return Ok(None);
    }
    let manifest = load_snapshot_manifest(&snapshots_dir);
    let ordered = ordered_snapshot_names(&snapshots_dir, &manifest);

    // Prefer newest snapshot recorded explicitly for `restore_slot`
    for name in ordered.iter().rev() {
        if let Some(rec) = manifest.entries.iter().find(|r| &r.name == name) {
            if rec.slot == restore_slot.as_str() {
                let candidate = snapshots_dir.join(name);
                if candidate.is_dir() {
                    return Ok(Some(candidate));
                }
            }
        }
    }

    // Fallback to newest snapshot directory overall when manifest lacks slot metadata
    Ok(ordered
        .into_iter()
        .rev()
        .map(|name| snapshots_dir.join(name))
        .find(|path| path.is_dir()))
}

pub(crate) fn restore_slot_from_latest_snapshot_if_available(
    service_dir: &Path,
    restore_slot: Slot,
    runner: &dyn CommandRunner,
) -> Result<Option<PathBuf>, AgentError> {
    let Some(snapshot_path) = find_latest_snapshot_for_slot(service_dir, restore_slot)? else {
        return Ok(None);
    };
    restore_slot_from_snapshot(service_dir, restore_slot, &snapshot_path, runner)?;
    Ok(Some(snapshot_path))
}

pub(crate) fn restore_slot_from_latest_snapshot(
    service_dir: &Path,
    restore_slot: Slot,
    runner: &dyn CommandRunner,
) -> Result<PathBuf, AgentError> {
    let snapshot_path =
        find_latest_snapshot_for_slot(service_dir, restore_slot)?.ok_or_else(|| {
            AgentError::Slot(format!(
                "No read-only Btrfs snapshot available in {} for slot {}",
                service_dir.join("snapshots").display(),
                restore_slot.as_str()
            ))
        })?;
    restore_slot_from_snapshot(service_dir, restore_slot, &snapshot_path, runner)?;
    Ok(snapshot_path)
}

fn restore_slot_from_snapshot(
    service_dir: &Path,
    restore_slot: Slot,
    snapshot_path: &Path,
    runner: &dyn CommandRunner,
) -> Result<(), AgentError> {
    let target_slot_dir = service_dir.join(restore_slot.as_str());
    let target_str = target_slot_dir.to_str().unwrap_or("");
    let _ = runner.run_command("btrfs", &["subvolume", "delete", target_str]);
    if target_slot_dir.exists() {
        let _ = fs::remove_dir_all(&target_slot_dir);
    }

    let snap_str = snapshot_path.to_str().unwrap_or("");
    runner.run_command("btrfs", &["subvolume", "snapshot", snap_str, target_str])?;
    Ok(())
}

/// Safely verifies and extracts a static web `.tar.gz` bundle into `slot_dir/dist`.
pub(crate) fn stage_static_web_bundle_archive_to_slot(
    archive_path: &Path,
    expected_sha256: Option<&str>,
    slot_dir: &Path,
) -> Result<(), AgentError> {
    let archive_bytes = fs::read(archive_path)?;
    if let Some(expected) = expected_sha256 {
        verify_sha256_bytes(&archive_bytes, expected)?;
    }

    let staging_dir = slot_dir.join(format!(
        "{STATIC_WEB_ARCHIVE_STAGING_DIR}-{}",
        Uuid::new_v4()
    ));
    fs::create_dir_all(&staging_dir)?;

    let unpack_result = (|| -> Result<(), AgentError> {
        let gz = GzDecoder::new(&archive_bytes[..]);
        let mut archive = Archive::new(gz);
        let mut total_bytes: u64 = 0;
        let mut file_count: usize = 0;

        let entries = archive.entries().map_err(|e| {
            AgentError::BundleVerification(format!(
                "Invalid gzip tar static web archive '{}': {e}",
                archive_path.display()
            ))
        })?;

        for entry in entries {
            let mut entry = entry.map_err(|e| {
                AgentError::BundleVerification(format!(
                    "Corrupt entry in static web archive '{}': {e}",
                    archive_path.display()
                ))
            })?;
            let entry_type = entry.header().entry_type();
            if matches!(entry_type, EntryType::Symlink | EntryType::Link) {
                return Err(AgentError::BundleVerification(
                    "Static web archive must not contain symlinks or hardlinks".into(),
                ));
            }

            let rel = entry.path().map_err(|e| {
                AgentError::BundleVerification(format!("Invalid tar path entry: {e}"))
            })?;
            let clean_rel = sanitize_relative_path(&rel)?;
            if clean_rel.as_os_str().is_empty() {
                continue;
            }

            let dest = staging_dir.join(&clean_rel);
            if entry_type.is_dir() {
                fs::create_dir_all(&dest)?;
            } else if entry_type.is_file() {
                let size = entry.header().size().map_err(|e| {
                    AgentError::BundleVerification(format!("Invalid archive entry size: {e}"))
                })?;
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > MAX_STATIC_WEB_ARCHIVE_BYTES {
                    return Err(AgentError::BundleVerification(format!(
                        "Static web archive exceeds maximum unpacked size ({MAX_STATIC_WEB_ARCHIVE_BYTES} bytes)"
                    )));
                }
                let mut buf = Vec::with_capacity(size.min(1024 * 1024) as usize);
                entry.read_to_end(&mut buf)?;
                write_file_atomic(&dest, &buf, 0o644)?;
                file_count += 1;
            } else {
                return Err(AgentError::BundleVerification(format!(
                    "Unsupported entry type {:?} in static web archive '{}'",
                    entry_type,
                    clean_rel.display()
                )));
            }
        }

        if file_count == 0 {
            return Err(AgentError::BundleVerification(format!(
                "Static web archive '{}' contained no regular files",
                archive_path.display()
            )));
        }

        let nested_dist = staging_dir.join("dist");
        let single_top_level_dist = nested_dist.is_dir()
            && fs::read_dir(&staging_dir)?
                .filter_map(Result::ok)
                .all(|e| e.file_name() == "dist");

        let final_dist = slot_dir.join("dist");
        if final_dist.exists() {
            fs::remove_dir_all(&final_dist)?;
        }
        if single_top_level_dist {
            fs::rename(&nested_dist, &final_dist)?;
            let _ = fs::remove_dir_all(&staging_dir);
        } else {
            fs::rename(&staging_dir, &final_dist)?;
        }
        Ok(())
    })();

    if unpack_result.is_err() && staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    unpack_result
}

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELF_HEADER_MIN_LEN: usize = 20;
const ELF_MACHINE_X86_64: u16 = 62;
const ELF_MACHINE_AARCH64: u16 = 183;
const ELF_MACHINE_RISCV64: u16 = 243;

/// Returns the canonical architecture name for this agent binary's compiled target.
pub fn compiled_host_elf_arch() -> Option<&'static str> {
    if cfg!(target_arch = "x86_64") {
        Some("x86_64")
    } else if cfg!(target_arch = "aarch64") {
        Some("aarch64")
    } else if cfg!(target_arch = "riscv64") {
        Some("riscv64")
    } else {
        None
    }
}

fn elf_machine_name(e_machine: u16) -> Option<&'static str> {
    match e_machine {
        ELF_MACHINE_X86_64 => Some("x86_64"),
        ELF_MACHINE_AARCH64 => Some("aarch64"),
        ELF_MACHINE_RISCV64 => Some("riscv64"),
        _ => None,
    }
}

/// Validates an ELF header slice against `expected_arch`.
///
/// Non-ELF payloads (e.g., `#!` scripts or archives) and truncated `\x7fELF` headers shorter
/// than 20 bytes are ignored. When `bytes` starts with `\x7fELF` and is at least 20 bytes long,
/// the little-endian `u16` `e_machine` field at bytes `18..20` must match `expected_arch`.
/// If `known_foreign_only` is `true`, only recognized foreign architectures (`62`, `183`, `243`)
/// trigger [`AgentError::ElfArchMismatch`].
pub(crate) fn validate_elf_arch_header(
    service: &str,
    bytes: &[u8],
    expected_arch: &str,
    known_foreign_only: bool,
) -> Result<(), AgentError> {
    if bytes.len() < ELF_HEADER_MIN_LEN || !bytes.starts_with(ELF_MAGIC) {
        return Ok(());
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    let found_name = elf_machine_name(e_machine);
    if found_name == Some(expected_arch) {
        return Ok(());
    }
    if known_foreign_only && found_name.is_none() {
        return Ok(());
    }
    let found_arch = found_name
        .map(str::to_string)
        .unwrap_or_else(|| format!("unknown(e_machine={e_machine})"));
    Err(AgentError::ElfArchMismatch {
        service: service.to_string(),
        expected_arch: expected_arch.to_string(),
        found_arch,
        e_machine,
    })
}

/// Reads up to 20 bytes from `path` and checks its ELF `e_machine` against the compiled host arch.
pub(crate) fn validate_binary_elf_arch_for_host(
    service: &str,
    path: &Path,
    known_foreign_only: bool,
) -> Result<(), AgentError> {
    if is_static_web_service(service) {
        return Ok(());
    }
    let Some(expected_arch) = compiled_host_elf_arch() else {
        return Ok(());
    };
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; ELF_HEADER_MIN_LEN];
    let mut read_len = 0usize;
    while read_len < ELF_HEADER_MIN_LEN {
        match file.read(&mut header[read_len..]) {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(AgentError::Io(e)),
        }
    }
    validate_elf_arch_header(
        service,
        &header[..read_len],
        expected_arch,
        known_foreign_only,
    )
}

/// Builds the ordered [`ActuatorOp`] sequence for unprivileged `Polkit` slot staging.
#[allow(clippy::too_many_arguments)]
fn build_polkit_staging_ops(
    root_dir: &Path,
    service: &str,
    snapshot_source_slot: Slot,
    source_slot_exists: bool,
    candidate_slot: Slot,
    candidate_binary_path: &Path,
    digest: &str,
    snap_tag: &str,
    snapshots_enabled: bool,
) -> Result<(Vec<ActuatorOp>, Option<PathBuf>), AgentError> {
    let root_str = root_dir.to_string_lossy().into_owned();
    let mut ops = Vec::new();
    let mut snapshot_path = None;
    if snapshots_enabled && source_slot_exists {
        let snap_name = format!("@snap-{snap_tag}");
        snapshot_path = Some(root_dir.join(service).join("snapshots").join(&snap_name));
        ops.push(ActuatorOp::BtrfsSnapshot {
            root: root_str.clone(),
            source_slot: snapshot_source_slot.as_str().to_string(),
            snapshot_name: snap_name,
            readonly: true,
            digest: Some(snap_tag.to_string()),
        });
    }
    ops.push(ActuatorOp::BtrfsCreate {
        root: root_str.clone(),
        slot: candidate_slot.as_str().to_string(),
    });
    let is_static_web = is_static_web_service(service);
    let validated_sha = if is_static_web {
        Some(validate_sha256_digest(digest)?)
    } else if validate_sha256_digest(digest).is_ok() {
        Some(digest.trim().to_ascii_lowercase())
    } else {
        None
    };
    let source_path = candidate_binary_path.to_string_lossy().into_owned();
    ops.push(ActuatorOp::StageBinary {
        root: root_str.clone(),
        slot: candidate_slot.as_str().to_string(),
        source_path: source_path.clone(),
        dest_name: service.to_string(),
        sha256: validated_sha.clone(),
    });
    if is_static_web {
        ops.push(ActuatorOp::StageStaticWebArchive {
            root: root_str,
            slot: candidate_slot.as_str().to_string(),
            source_path,
            sha256: validated_sha,
        });
    }
    Ok((ops, snapshot_path))
}

/// Receipt detailing a completed staging preparation pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedStaging {
    pub active_slot_before: Option<Slot>,
    pub staged_slot: Slot,
    pub staged_binary_path: PathBuf,
    pub snapshot_path: Option<PathBuf>,
    pub pruned_snapshots: Vec<String>,
}

/// Manager for per-service Btrfs subvolumes and binary staging.
pub struct BtrfsManager {
    root_dir: PathBuf,
    runner: Arc<dyn CommandRunner>,
    actuator: Option<Arc<PolkitActuator>>,
    ab_rules: AbRulesConfig,
    cas_blobs_dir: Option<PathBuf>,
    artifact_fetcher: Option<RegistryAndCasFetcher>,
}

impl BtrfsManager {
    pub fn new(root_dir: impl Into<PathBuf>, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            root_dir: root_dir.into(),
            runner,
            actuator: None,
            ab_rules: AbRulesConfig::default(),
            cas_blobs_dir: None,
            artifact_fetcher: None,
        }
    }

    /// Configures a privilege-split [`PolkitActuator`] used on production roots when running
    /// unprivileged or with `MU_CD_ACTUATOR_MODE=polkit`.
    pub fn with_actuator(mut self, actuator: Option<Arc<PolkitActuator>>) -> Self {
        self.actuator = actuator;
        self
    }

    /// Configures declarative [`AbRulesConfig`] snapshot and rollback rules.
    pub fn with_ab_rules(mut self, ab_rules: AbRulesConfig) -> Self {
        self.ab_rules = ab_rules;
        self
    }

    /// Configures a local CAS blob directory for fail-closed artifact resolution.
    pub fn with_cas_blobs_dir(mut self, cas_blobs_dir: Option<PathBuf>) -> Self {
        self.cas_blobs_dir = cas_blobs_dir;
        self
    }

    /// Configures a [`RegistryAndCasFetcher`] for verified remote/CAS candidate downloads.
    pub fn with_artifact_fetcher(mut self, fetcher: RegistryAndCasFetcher) -> Self {
        self.artifact_fetcher = Some(fetcher);
        self
    }

    fn effective_artifact_fetcher(&self) -> Option<RegistryAndCasFetcher> {
        let skip_default_cas = self.cas_blobs_dir.is_none()
            && self.actuator.is_some()
            && self
                .artifact_fetcher
                .as_ref()
                .is_some_and(|f| f.registry_url.is_some());
        let fallback_cas = self.cas_blobs_dir.clone().or_else(|| {
            if !skip_default_cas && is_production_cd_root(&self.root_dir) {
                return resolve_default_cas_dir(|p| p.is_dir());
            }
            None
        });

        match self.artifact_fetcher {
            Some(ref fetcher) => {
                let mut cloned = fetcher.clone();
                if cloned.cas_dir.is_none() {
                    cloned.cas_dir = fallback_cas;
                }
                if cloned.cas_dir.is_none() && cloned.registry_url.is_none() {
                    None
                } else {
                    Some(cloned)
                }
            }
            None => fallback_cas.map(|cas| RegistryAndCasFetcher::default().with_cas_dir(cas)),
        }
    }

    pub fn ab_rules(&self) -> &AbRulesConfig {
        &self.ab_rules
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn service_dir(&self, service: &str) -> PathBuf {
        self.root_dir.join(service)
    }

    pub fn snapshots_dir(&self, service: &str) -> PathBuf {
        self.service_dir(service).join("snapshots")
    }

    pub fn slot_dir(&self, service: &str, slot_name: &str) -> PathBuf {
        self.service_dir(service).join(slot_name)
    }

    /// Resolves the live slot (`@a` or `@b`) from `<svc>/current`.
    pub fn read_active_slot(&self, service: &str) -> Result<Option<Slot>, AgentError> {
        validate_service_name(service)?;
        read_active_slot_at(&self.service_dir(service))
    }

    /// Reads the staged/active artifact SHA-256 marker recorded inside `<svc>/<slot>/.artifact_sha256`.
    pub fn read_slot_digest(
        &self,
        service: &str,
        slot: Slot,
    ) -> Result<Option<String>, AgentError> {
        validate_service_name(service)?;
        let marker = self
            .slot_dir(service, slot.as_str())
            .join(ARTIFACT_DIGEST_MARKER);
        if !marker.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(marker)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed.to_string()))
        }
    }

    /// Lists retained `@snap-*` snapshots for `service`, ordered oldest to newest.
    pub fn list_snapshots(&self, service: &str) -> Result<Vec<String>, AgentError> {
        validate_service_name(service)?;
        let snapshots_dir = self.snapshots_dir(service);
        let manifest = load_snapshot_manifest(&snapshots_dir);
        Ok(ordered_snapshot_names(&snapshots_dir, &manifest))
    }

    /// Prunes the oldest `@snap-*` subvolumes exceeding `keep_snapshots`.
    pub fn prune_snapshots(
        &self,
        service: &str,
        keep_snapshots: usize,
    ) -> Result<Vec<String>, AgentError> {
        validate_service_name(service)?;
        let snapshots_dir = self.snapshots_dir(service);
        if !snapshots_dir.is_dir() {
            return Ok(Vec::new());
        }

        let mut manifest = load_snapshot_manifest(&snapshots_dir);
        let ordered = ordered_snapshot_names(&snapshots_dir, &manifest);
        let excess = ordered.len().saturating_sub(keep_snapshots);
        if excess == 0 {
            return Ok(Vec::new());
        }

        let mut pruned = Vec::with_capacity(excess);
        for snap_name in ordered.into_iter().take(excess) {
            if let Some(ref actuator) = self.actuator {
                if is_production_cd_root(&self.root_dir) {
                    let req = ActuationRequest::new(
                        service,
                        vec![ActuatorOp::BtrfsDelete {
                            root: self.root_dir.to_string_lossy().into_owned(),
                            target: format!("snapshots/{snap_name}"),
                        }],
                    );
                    actuator.execute_request(&req)?;
                    manifest.entries.retain(|entry| entry.name != snap_name);
                    pruned.push(snap_name);
                    continue;
                }
            }
            let snap_path = snapshots_dir.join(&snap_name);
            let snap_str = snap_path.to_str().unwrap_or("");
            let _ = self
                .runner
                .run_command("btrfs", &["subvolume", "delete", snap_str]);
            if snap_path.exists() {
                fs::remove_dir_all(&snap_path)?;
            }
            manifest.entries.retain(|entry| entry.name != snap_name);
            pruned.push(snap_name);
        }
        save_snapshot_manifest(&snapshots_dir, &manifest)?;
        Ok(pruned)
    }

    /// Prepares the symmetric candidate slot (`active.other()`, defaulting to `@b` on
    /// uninitialized layouts) for the given service using configured `ab_rules`.
    pub fn prepare_staging_slot(
        &self,
        service: &str,
        candidate_binary_path: &Path,
        digest: &str,
        prev_digest: &str,
    ) -> Result<PathBuf, AgentError> {
        let prepared = self.prepare_staging_slot_with_rules(
            service,
            candidate_binary_path,
            digest,
            prev_digest,
            None,
            &self.ab_rules,
        )?;
        Ok(prepared.staged_binary_path)
    }

    /// Prepares the symmetric candidate slot (`live.other()` when `<svc>/current` exists,
    /// or `requested_target.unwrap_or(Slot::B)` during bootstrap), takes a read-only
    /// Btrfs snapshot of the active slot, prunes snapshots per `rules.keep_snapshots`,
    /// and installs `candidate_binary_path` into `<candidate>/bin/<service>`.
    pub fn prepare_staging_slot_with_rules(
        &self,
        service: &str,
        candidate_binary_path: &Path,
        digest: &str,
        prev_digest: &str,
        requested_target: Option<Slot>,
        rules: &AbRulesConfig,
    ) -> Result<PreparedStaging, AgentError> {
        validate_service_name(service)?;

        let srv_dir = self.service_dir(service);
        let snapshots_dir = self.snapshots_dir(service);
        let use_actuator = self.actuator.is_some() && is_production_cd_root(&self.root_dir);
        if !use_actuator {
            fs::create_dir_all(&snapshots_dir)?;
        }

        let active_slot_before = read_active_slot_at(&srv_dir)?;
        let candidate_slot = match active_slot_before {
            Some(live) => {
                let symmetric = live.other();
                if let Some(req) = requested_target {
                    if req != symmetric {
                        tracing::warn!(
                            service = service,
                            live_slot = live.as_str(),
                            requested = req.as_str(),
                            using = symmetric.as_str(),
                            "Requested target_slot matches live active slot; enforcing live.other()"
                        );
                    }
                }
                symmetric
            }
            None => requested_target.unwrap_or(Slot::B),
        };
        let snapshot_source_slot = active_slot_before.unwrap_or_else(|| candidate_slot.other());
        let source_slot_dir = self.slot_dir(service, snapshot_source_slot.as_str());
        let candidate_slot_dir = self.slot_dir(service, candidate_slot.as_str());

        // Resolve prior digest from explicit argument, active slot marker, or "initial"
        let recorded_prev = self.read_slot_digest(service, snapshot_source_slot)?;
        let raw_snap_tag = if !prev_digest.is_empty() {
            prev_digest.to_string()
        } else {
            recorded_prev.unwrap_or_else(|| "initial".to_string())
        };
        let snap_tag = validate_snapshot_tag(&raw_snap_tag)?;

        if !is_static_web_service(service) && candidate_binary_path.is_file() {
            validate_binary_elf_arch_for_host(service, candidate_binary_path, false)?;
        }

        if let Some(ref actuator) = self.actuator {
            if use_actuator {
                if !candidate_binary_path.is_file() {
                    return Err(AgentError::BundleVerification(format!(
                        "Candidate artifact for service '{service}' does not exist at '{}'",
                        candidate_binary_path.display()
                    )));
                }
                let (ops, snapshot_path) = build_polkit_staging_ops(
                    &self.root_dir,
                    service,
                    snapshot_source_slot,
                    source_slot_dir.exists(),
                    candidate_slot,
                    candidate_binary_path,
                    digest,
                    snap_tag,
                    rules.btrfs_snapshots,
                )?;
                let req = ActuationRequest::new(service, ops);
                actuator.execute_request(&req)?;
                let target_binary = candidate_slot_dir.join("bin").join(service);
                return Ok(PreparedStaging {
                    active_slot_before,
                    staged_slot: candidate_slot,
                    staged_binary_path: target_binary,
                    snapshot_path,
                    pruned_snapshots: Vec::new(),
                });
            }
        }

        // 1. Create read-only snapshot of active slot into snapshots/@snap-<prev_digest>
        let mut snapshot_path = None;
        if rules.btrfs_snapshots && (source_slot_dir.exists() || self.root_dir.is_relative()) {
            let snap_name = format!("@snap-{snap_tag}");
            let snapshot_dest = snapshots_dir.join(&snap_name);
            if snapshot_dest.exists() {
                let _ = self.runner.run_command(
                    "btrfs",
                    &["subvolume", "delete", snapshot_dest.to_str().unwrap_or("")],
                );
                if snapshot_dest.exists() {
                    let _ = fs::remove_dir_all(&snapshot_dest);
                }
            }

            let _ = self.runner.run_command(
                "btrfs",
                &[
                    "subvolume",
                    "snapshot",
                    "-r",
                    source_slot_dir
                        .to_str()
                        .unwrap_or(snapshot_source_slot.as_str()),
                    snapshot_dest.to_str().unwrap_or(""),
                ],
            )?;

            let mut manifest = load_snapshot_manifest(&snapshots_dir);
            manifest.next_seq = manifest.next_seq.saturating_add(1);
            let seq = manifest.next_seq;
            manifest.entries.retain(|entry| entry.name != snap_name);
            manifest.entries.push(SnapshotRecord {
                name: snap_name,
                slot: snapshot_source_slot.as_str().to_string(),
                digest: snap_tag.to_string(),
                seq,
            });
            save_snapshot_manifest(&snapshots_dir, &manifest)?;
            snapshot_path = Some(snapshot_dest);
        }

        // 2. Enforce retention policy on historical read-only snapshots
        let pruned_snapshots = self.prune_snapshots(service, rules.keep_snapshots)?;

        // 3. Recreate or reset writable staging subvolume (`candidate_slot`)
        let candidate_str = candidate_slot_dir
            .to_str()
            .unwrap_or(candidate_slot.as_str());
        let _ = self
            .runner
            .run_command("btrfs", &["subvolume", "delete", candidate_str]);
        if candidate_slot_dir.exists() {
            let _ = fs::remove_dir_all(&candidate_slot_dir);
        }

        self.runner
            .run_command("btrfs", &["subvolume", "create", candidate_str])?;

        if !candidate_binary_path.is_file() {
            return Err(AgentError::BundleVerification(format!(
                "Candidate artifact for service '{service}' does not exist at '{}'",
                candidate_binary_path.display()
            )));
        }

        let bin_dir = candidate_slot_dir.join("bin");
        fs::create_dir_all(&bin_dir)?;

        // 4. Install candidate artifact into <candidate_slot>/bin/<service> using install -m 755
        let target_binary = bin_dir.join(service);
        let cand_str = candidate_binary_path.to_str().unwrap_or("");
        let target_str = target_binary.to_str().unwrap_or("");

        self.runner
            .run_command("install", &["-m", "755", cand_str, target_str])?;

        if target_binary.exists() {
            let mut perms = fs::metadata(&target_binary)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&target_binary, perms)?;
        }

        if !digest.trim().is_empty() && candidate_slot_dir.is_dir() {
            write_file_atomic(
                &candidate_slot_dir.join(ARTIFACT_DIGEST_MARKER),
                digest.trim().as_bytes(),
                0o644,
            )?;
        }

        if is_static_web_service(service) {
            if is_production_cd_root(&self.root_dir) {
                validate_sha256_digest(digest)?;
            }
            let expected_sha = if validate_sha256_digest(digest).is_ok() {
                Some(digest.trim())
            } else {
                None
            };
            self.stage_static_web_bundle_archive(
                candidate_binary_path,
                expected_sha,
                &candidate_slot_dir,
            )?;
        }

        tracing::info!(
            service = service,
            digest = digest,
            staged_slot = candidate_slot.as_str(),
            target = %target_binary.display(),
            pruned_count = pruned_snapshots.len(),
            "Successfully staged candidate artifact into symmetric candidate slot"
        );

        Ok(PreparedStaging {
            active_slot_before,
            staged_slot: candidate_slot,
            staged_binary_path: target_binary,
            snapshot_path,
            pruned_snapshots,
        })
    }

    /// Safely verifies and extracts a static web `.tar.gz` bundle into `slot_dir/dist`.
    pub fn stage_static_web_bundle_archive(
        &self,
        archive_path: &Path,
        expected_sha256: Option<&str>,
        slot_dir: &Path,
    ) -> Result<(), AgentError> {
        stage_static_web_bundle_archive_to_slot(archive_path, expected_sha256, slot_dir)
    }

    /// Synchronizes pinned static web frontend assets (`dist/`) into `slot_dir/dist` from a
    /// verified exact Git commit (`git_commit`), failing closed if the commit cannot be checked out
    /// or verified via `git rev-parse HEAD`. Never fetches or resets against floating `origin/main`.
    pub fn stage_static_web_bundle(
        &self,
        service: &str,
        slot_dir: &Path,
        git_commit: &str,
    ) -> Result<(), AgentError> {
        let paths: Vec<&Path> = static_web_repo_candidates(service)
            .iter()
            .map(Path::new)
            .collect();
        self.stage_static_web_bundle_from_git_repos(slot_dir, git_commit, &paths)
    }

    /// Checkout-and-stage helper operating on explicit repository candidate paths for deterministic
    /// commit-pinned deployments and tests.
    pub fn stage_static_web_bundle_from_git_repos(
        &self,
        slot_dir: &Path,
        git_commit: &str,
        repo_candidates: &[&Path],
    ) -> Result<(), AgentError> {
        let pinned_commit = validate_git_commit_sha(git_commit)?;

        for repo_path in repo_candidates {
            if !repo_path.join(".git").exists() {
                continue;
            }
            let repo_str = repo_path.to_str().ok_or_else(|| {
                AgentError::BundleVerification(format!(
                    "Non-UTF-8 repository path: '{}'",
                    repo_path.display()
                ))
            })?;

            let commit_obj = format!("{pinned_commit}^{{commit}}");
            if self
                .runner
                .run_command("git", &["-C", repo_str, "cat-file", "-e", &commit_obj])
                .is_err()
            {
                self.runner.run_command(
                    "git",
                    &[
                        "-C",
                        repo_str,
                        "fetch",
                        "--depth=1",
                        "origin",
                        &pinned_commit,
                    ],
                )?;
                self.runner
                    .run_command("git", &["-C", repo_str, "cat-file", "-e", &commit_obj])?;
            }

            self.runner.run_command(
                "git",
                &[
                    "-C",
                    repo_str,
                    "checkout",
                    "--detach",
                    "--force",
                    &pinned_commit,
                ],
            )?;
            let head_out = self
                .runner
                .run_command("git", &["-C", repo_str, "rev-parse", "HEAD"])?;
            let actual_head = head_out.stdout.trim().to_ascii_lowercase();
            if actual_head != pinned_commit {
                return Err(AgentError::BundleVerification(format!(
                    "Static web checkout HEAD mismatch in '{}': expected {pinned_commit}, got '{actual_head}'",
                    repo_path.display()
                )));
            }

            let dist_src = repo_path.join("dist");
            if !dist_src.is_dir() {
                return Err(AgentError::BundleVerification(format!(
                    "Checked out pinned commit {pinned_commit} in '{}', but '{}' is missing",
                    repo_path.display(),
                    dist_src.display()
                )));
            }

            let staging_dist = slot_dir.join(format!(
                "{STATIC_WEB_ARCHIVE_STAGING_DIR}-{}",
                Uuid::new_v4()
            ));
            copy_dir_contents(&dist_src, &staging_dist)?;
            let final_dist = slot_dir.join("dist");
            if final_dist.exists() {
                fs::remove_dir_all(&final_dist)?;
            }
            fs::rename(&staging_dist, &final_dist)?;
            return Ok(());
        }

        Err(AgentError::BundleVerification(format!(
            "No static web repository checkout found for pinned commit {pinned_commit}"
        )))
    }

    /// Ensures `candidate_path` (`/srv/mucd/staging/<artifact_sha256>` or legacy
    /// `/srv/muconde/staging/<artifact_sha256>`) exists and strictly matches `artifact_sha256`.
    ///
    /// Fails closed on any invalid SHA-256 digest, on-disk checksum mismatch, or missing verified
    /// CAS / `mu-registry` artifact. Never synthesizes shell stubs or copies unverified host
    /// binaries.
    pub async fn ensure_candidate_artifact(
        &self,
        service: &str,
        artifact_sha256: &str,
        candidate_path: &Path,
    ) -> Result<(), AgentError> {
        validate_service_name(service)?;
        let digest = validate_sha256_digest(artifact_sha256)?;

        if let Ok(meta) = fs::symlink_metadata(candidate_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(AgentError::BundleVerification(format!(
                    "Candidate path '{}' is not a regular file",
                    candidate_path.display()
                )));
            }
            let existing = fs::read(candidate_path)?;
            if let Err(err) = verify_sha256_bytes(&existing, &digest) {
                let _ = fs::remove_file(candidate_path);
                return Err(err);
            }
            let mut perms = meta.permissions();
            if perms.mode() & 0o777 != 0o755 {
                perms.set_mode(0o755);
                fs::set_permissions(candidate_path, perms)?;
            }
            return Ok(());
        }

        let Some(fetcher) = self.effective_artifact_fetcher() else {
            return Err(AgentError::BundleVerification(format!(
                "Candidate artifact {digest} for '{service}' is absent at '{}' and no verified CAS or mu-registry source is configured",
                candidate_path.display()
            )));
        };

        let bytes = fetcher.fetch_candidate_artifact(&digest).await?;
        write_file_atomic(candidate_path, &bytes, 0o755)?;
        Ok(())
    }

    /// Handles incoming `StageDeploymentRequest` from `MuConDe-controller`, honoring symmetric
    /// `active.other()` staging whenever `<svc>/current` is set.
    pub fn handle_stage_deployment_request(
        &self,
        req: &StageDeploymentRequest,
        candidate_binary_path: &Path,
        prev_digest: &str,
    ) -> StageDeploymentResponse {
        self.handle_stage_deployment_request_with_rules(
            req,
            candidate_binary_path,
            prev_digest,
            &self.ab_rules,
        )
    }

    /// Handles `StageDeploymentRequest` under explicit [`AbRulesConfig`].
    pub fn handle_stage_deployment_request_with_rules(
        &self,
        req: &StageDeploymentRequest,
        candidate_binary_path: &Path,
        prev_digest: &str,
        rules: &AbRulesConfig,
    ) -> StageDeploymentResponse {
        let requested_slot = Slot::from(req.target_slot);
        match self.prepare_staging_slot_with_rules(
            &req.service_name,
            candidate_binary_path,
            &req.artifact_sha256,
            prev_digest,
            Some(requested_slot),
            rules,
        ) {
            Ok(prepared) => {
                let btrfs_subvolume_path =
                    self.slot_dir(&req.service_name, prepared.staged_slot.as_str());
                StageDeploymentResponse {
                    deployment_id: req.deployment_id.clone(),
                    target_slot: DeploymentSlot::from(prepared.staged_slot),
                    btrfs_subvolume_path: btrfs_subvolume_path.to_string_lossy().to_string(),
                    staged_ok: true,
                    error_message: None,
                }
            }
            Err(e) => {
                let fallback_slot = requested_slot.as_str();
                let btrfs_subvolume_path = self.slot_dir(&req.service_name, fallback_slot);
                StageDeploymentResponse {
                    deployment_id: req.deployment_id.clone(),
                    target_slot: req.target_slot,
                    btrfs_subvolume_path: btrfs_subvolume_path.to_string_lossy().to_string(),
                    staged_ok: false,
                    error_message: Some(e.to_string()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_service_name_validation() {
        assert!(validate_service_name("action-runner").is_ok());
        assert!(validate_service_name("action-runner-controller").is_ok());
        assert!(validate_service_name("muregist").is_ok());
        assert!(validate_service_name("muconde-agent").is_ok());
        assert!(validate_service_name("model-runner").is_ok());
        assert!(validate_service_name("mu-ci-worker").is_ok());
        assert!(validate_service_name("mu-ci-controller").is_ok());
        assert!(validate_service_name("mu-registry").is_ok());
        assert!(validate_service_name("mu-cd-agent").is_ok());
        assert!(validate_service_name("mu-cd-controller").is_ok());
        assert!(validate_service_name("mu-observable-hub").is_ok());
        assert!(validate_service_name("mu-observable-collector").is_ok());
        assert!(validate_service_name("mu-observable-sentinel").is_ok());
        assert!(validate_service_name("jero-runner").is_ok());
        assert!(validate_service_name("muconsole").is_ok());
        assert!(validate_service_name("mu-console").is_ok());
        assert!(validate_service_name("mu-ci-web").is_ok());
        assert!(validate_service_name("mu-bench").is_ok());
        assert!(validate_service_name("action-runner-web").is_ok());
        assert!(validate_service_name("muobserve").is_ok());
        assert!(validate_service_name("muobserve-collector").is_ok());
        assert!(validate_service_name("muconde-controller").is_ok());
        assert!(validate_service_name("k3-manager").is_ok());
        assert!(is_static_web_service("muconsole"));
        assert!(is_static_web_service("mu-ci-web"));
        assert!(is_static_web_service("mu-bench"));
        assert!(!is_static_web_service("mu-ci-worker"));

        // Path traversal attempts
        assert!(matches!(
            validate_service_name("../action-runner"),
            Err(AgentError::PathTraversal(_))
        ));
        assert!(matches!(
            validate_service_name("action-runner/evil"),
            Err(AgentError::PathTraversal(_))
        ));
        assert!(matches!(
            validate_service_name(r"action-runner\evil"),
            Err(AgentError::PathTraversal(_))
        ));

        // Invalid service not in allowlist
        assert!(matches!(
            validate_service_name("unauthorized-service"),
            Err(AgentError::ServiceNotAllowed(_))
        ));

        // Invalid characters
        assert!(matches!(
            validate_service_name("action_runner"),
            Err(AgentError::InvalidServiceName(_))
        ));
        assert!(matches!(
            validate_service_name(""),
            Err(AgentError::InvalidServiceName(_))
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_btrfs_command_construction_and_staging() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("muconde");
        fs::create_dir_all(&root).unwrap();

        // Create initial slot @a and candidate binary
        let service = "action-runner";
        let slot_a = root.join(service).join("@a");
        fs::create_dir_all(&slot_a).unwrap();

        let cand_bin = temp.path().join("candidate_binary");
        fs::write(&cand_bin, b"#!/bin/sh\necho test\n").unwrap();

        let runner = Arc::new(MockCommandRunner::new(true));
        let manager = BtrfsManager::new(&root, runner.clone());

        let staged_bin = manager
            .prepare_staging_slot(service, &cand_bin, "sha256-new", "sha256-old")
            .expect("prepare staging slot");

        assert_eq!(
            staged_bin,
            root.join(service).join("@b").join("bin").join(service)
        );
        assert!(staged_bin.exists());

        // Verify 0755 file permissions
        let perms = fs::metadata(&staged_bin).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o755);

        // Verify command sequence and arguments
        let calls = runner.recorded_calls();
        assert!(!calls.is_empty());

        // Snapshot command
        let snap_call = calls
            .iter()
            .find(|c| c.contains(&"snapshot".to_string()))
            .unwrap();
        assert_eq!(snap_call[0], "btrfs");
        assert_eq!(snap_call[1], "subvolume");
        assert_eq!(snap_call[2], "snapshot");
        assert_eq!(snap_call[3], "-r");
        assert!(snap_call[4].ends_with("@a"));
        assert!(snap_call[5].contains("@snap-sha256-old"));

        // Delete & create @b
        let create_call = calls
            .iter()
            .find(|c| c.contains(&"create".to_string()))
            .unwrap();
        assert_eq!(create_call[0], "btrfs");
        assert_eq!(create_call[1], "subvolume");
        assert_eq!(create_call[2], "create");
        assert!(create_call[3].ends_with("@b"));

        // Install command with -m 755
        let install_call = calls.iter().find(|c| c[0] == "install").unwrap();
        assert_eq!(install_call[1], "-m");
        assert_eq!(install_call[2], "755");
        assert_eq!(install_call[3], cand_bin.to_str().unwrap());
        assert_eq!(install_call[4], staged_bin.to_str().unwrap());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_handle_stage_deployment_request() {
        let temp = tempdir().unwrap();
        let root = temp.path();
        let service = "model-runner";

        let cand_bin = temp.path().join("model-runner-bin");
        fs::write(&cand_bin, b"binary_data").unwrap();

        let runner = Arc::new(MockCommandRunner::new(true));
        let manager = BtrfsManager::new(root, runner);

        let req = StageDeploymentRequest {
            deployment_id: "dep-001".into(),
            lease_id: "lease-100".into(),
            service_name: service.into(),
            artifact_sha256: "deadbeef".into(),
            target_slot: DeploymentSlot::SlotB,
        };

        let resp = manager.handle_stage_deployment_request(&req, &cand_bin, "cafebabe");
        assert!(resp.staged_ok);
        assert_eq!(resp.deployment_id, "dep-001");
        assert_eq!(resp.target_slot, DeploymentSlot::SlotB);
        assert!(resp.error_message.is_none());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ping_pong_a_to_b_to_a_staging_retention_and_snapshot_rollback() {
        use crate::slot::SlotManager;
        use std::time::Instant;

        let temp = tempdir().unwrap();
        let root = temp.path().join("muconde");
        let service = "mu-cd-agent";

        let runner = Arc::new(MockCommandRunner::new(true));
        let rules = AbRulesConfig {
            btrfs_snapshots: true,
            keep_snapshots: 2,
            auto_rollback_on_critical: true,
        };
        let btrfs = BtrfsManager::new(&root, runner.clone()).with_ab_rules(rules.clone());
        let slots = SlotManager::new(&root, runner.clone());

        // Seed initial @a production binary (v1) and point current -> @a
        let slot_a = btrfs.slot_dir(service, "@a");
        fs::create_dir_all(slot_a.join("bin")).unwrap();
        fs::write(slot_a.join("bin").join(service), b"v1-binary").unwrap();
        fs::write(slot_a.join(".artifact_sha256"), b"sha-v1").unwrap();
        slots.atomic_swap_active_slot(service, Slot::A).unwrap();
        assert_eq!(btrfs.read_active_slot(service).unwrap(), Some(Slot::A));

        // Cycle 1: Live @a -> stage v2 into @b (snapshots @a@sha-v1), promote @b
        let v2 = temp.path().join("cand-v2");
        fs::write(&v2, b"v2-binary").unwrap();
        let prep1 = btrfs
            .prepare_staging_slot_with_rules(service, &v2, "sha-v2", "", None, &rules)
            .unwrap();
        assert_eq!(prep1.active_slot_before, Some(Slot::A));
        assert_eq!(prep1.staged_slot, Slot::B);
        assert_eq!(
            fs::read(btrfs.slot_dir(service, "@b").join("bin").join(service)).unwrap(),
            b"v2-binary"
        );
        assert_eq!(
            btrfs.list_snapshots(service).unwrap(),
            vec!["@snap-sha-v1".to_string()]
        );
        slots.atomic_swap_active_slot(service, Slot::B).unwrap();
        assert_eq!(btrfs.read_active_slot(service).unwrap(), Some(Slot::B));

        // Cycle 2: Live @b -> stage v3 into @a (snapshots @b@sha-v2), promote @a
        let v3 = temp.path().join("cand-v3");
        fs::write(&v3, b"v3-binary").unwrap();
        let req_bad_slot = StageDeploymentRequest {
            deployment_id: "dep-2".into(),
            lease_id: "l-2".into(),
            service_name: service.into(),
            artifact_sha256: "sha-v3".into(),
            // Even if caller passes SlotB while @b is live, agent enforces live.other() (@a)
            target_slot: DeploymentSlot::SlotB,
        };
        let resp2 = btrfs.handle_stage_deployment_request(&req_bad_slot, &v3, "");
        assert!(resp2.staged_ok);
        assert_eq!(resp2.target_slot, DeploymentSlot::SlotA);
        assert!(resp2.btrfs_subvolume_path.ends_with("/@a"));
        assert_eq!(
            fs::read(btrfs.slot_dir(service, "@a").join("bin").join(service)).unwrap(),
            b"v3-binary"
        );
        // Live @b remains untouched until swap
        assert_eq!(
            fs::read(btrfs.slot_dir(service, "@b").join("bin").join(service)).unwrap(),
            b"v2-binary"
        );
        assert_eq!(
            btrfs.list_snapshots(service).unwrap(),
            vec!["@snap-sha-v1".to_string(), "@snap-sha-v2".to_string()]
        );
        slots.atomic_swap_active_slot(service, Slot::A).unwrap();
        assert_eq!(btrfs.read_active_slot(service).unwrap(), Some(Slot::A));

        // Cycle 3: Live @a -> stage v4 into @b; keep_snapshots=2 prunes oldest (@snap-sha-v1)
        let v4 = temp.path().join("cand-v4");
        fs::write(&v4, b"v4-binary").unwrap();
        let prep3 = btrfs
            .prepare_staging_slot_with_rules(service, &v4, "sha-v4", "", None, &rules)
            .unwrap();
        assert_eq!(prep3.staged_slot, Slot::B);
        assert_eq!(prep3.pruned_snapshots, vec!["@snap-sha-v1".to_string()]);
        assert_eq!(
            btrfs.list_snapshots(service).unwrap(),
            vec!["@snap-sha-v2".to_string(), "@snap-sha-v3".to_string()]
        );
        slots.atomic_swap_active_slot(service, Slot::B).unwrap();

        // Simulate missing @a prior slot dir and verify <1s rollback restores @snap-sha-v3 into @a
        fs::remove_dir_all(btrfs.slot_dir(service, "@a")).unwrap();
        let start = Instant::now();
        let rb_receipt = slots
            .rollback_to_prior_slot(service, Some(Slot::A))
            .expect("atomic rollback restoring read-only snapshot");
        let elapsed_ms = start.elapsed().as_millis();
        assert!(elapsed_ms < 1000, "Rollback took {}ms", elapsed_ms);
        assert_eq!(rb_receipt.active_slot, Slot::A);
        assert_eq!(btrfs.read_active_slot(service).unwrap(), Some(Slot::A));
        assert_eq!(
            fs::read(btrfs.slot_dir(service, "@a").join("bin").join(service)).unwrap(),
            b"v3-binary"
        );
    }

    #[test]
    fn test_canonical_binary_and_systemd_unit_priority_order() {
        assert_eq!(
            candidate_binary_names("action-runner-controller")[0],
            "mu-ci-controller"
        );
        assert_eq!(
            candidate_binary_names("mu-ci-controller"),
            &["mu-ci-controller", "action-runner-controller"]
        );
        assert_eq!(candidate_binary_names("muregist")[0], "mu-registry");
        assert_eq!(candidate_binary_names("muobserve")[0], "mu-observable-hub");
        assert_eq!(
            candidate_binary_names("muobservectl")[0],
            "mu-observable-hub"
        );
        assert_eq!(
            candidate_binary_names("muobserve-collector"),
            &["mu-observable-collector", "muobserve-collector"]
        );
        assert_eq!(
            candidate_binary_names("mu-observable-collector"),
            &["mu-observable-collector", "muobserve-collector"]
        );
        assert_eq!(
            candidate_systemd_units("mu-observable-collector"),
            vec![
                "mu-observable-collector.service".to_string(),
                "muobserve-collector.service".to_string(),
            ]
        );
        assert_eq!(
            candidate_binary_names("muobserve-sentinel"),
            &["mu-observable-sentinel", "musentinel", "muobserve-sentinel"]
        );
        assert_eq!(
            candidate_binary_names("musentinel"),
            &["mu-observable-sentinel", "musentinel", "muobserve-sentinel"]
        );
        assert_eq!(
            candidate_systemd_units("mu-observable-sentinel"),
            vec![
                "mu-observable-sentinel.service".to_string(),
                "musentinel.service".to_string(),
                "muobserve-sentinel.service".to_string(),
            ]
        );
        assert_eq!(
            candidate_binary_names("muconde-agent"),
            &["mu-cd-agent", "muconde-agent"]
        );
        assert_eq!(
            candidate_binary_names("muconde-controller"),
            &["mu-cd-controller", "muconde-controller"]
        );
        assert_eq!(candidate_binary_names("action-runner")[0], "mu-ci-worker");

        // AI runtime services separated cleanly with canonical names first
        assert_eq!(
            candidate_binary_names("jero-manager"),
            &["jero-manager", "k3-manager"]
        );
        assert_eq!(
            candidate_binary_names("k3-manager"),
            &["jero-manager", "k3-manager"]
        );
        assert_eq!(
            candidate_systemd_units("jero-manager"),
            vec![
                "jero-manager.service".to_string(),
                "k3-manager.service".to_string(),
            ]
        );

        assert_eq!(
            candidate_binary_names("jero-engine"),
            &["jero-engine", "jero-worker", "k3-worker"]
        );
        assert_eq!(
            candidate_binary_names("jero-worker"),
            &["jero-engine", "jero-worker", "k3-worker"]
        );
        assert_eq!(
            candidate_binary_names("k3-worker"),
            &["jero-engine", "jero-worker", "k3-worker"]
        );
        assert_eq!(
            candidate_systemd_units("jero-engine"),
            vec![
                "jero-engine.service".to_string(),
                "jero-worker.service".to_string(),
            ]
        );

        assert_eq!(
            candidate_binary_names("jero-kv-cache"),
            &["jero-kv-cache", "k3-kv"]
        );
        assert_eq!(candidate_binary_names("k3-kv"), &["jero-kv-cache", "k3-kv"]);
        assert_eq!(
            candidate_systemd_units("jero-kv-cache"),
            vec![
                "jero-kv-cache.service".to_string(),
                "k3-kv.service".to_string(),
            ]
        );

        assert_eq!(
            candidate_binary_names("jero-runner"),
            &["jero-worker", "k3-worker", "jero-engine"]
        );
        assert_eq!(
            candidate_binary_names("model-runner"),
            &["jero-worker", "k3-worker", "jero-engine"]
        );
        assert_eq!(
            candidate_systemd_units("jero-runner"),
            vec![
                "jero-runner.service".to_string(),
                "model-runner.service".to_string(),
            ]
        );

        for svc in [
            "jero-engine",
            "jero-worker",
            "k3-worker",
            "jero-kv-cache",
            "k3-kv",
            "musentinel",
        ] {
            assert!(
                validate_service_name(svc).is_ok(),
                "{svc} must be allowlisted in ALLOWED_SERVICES"
            );
        }

        // CAS default prefers /var/lib/mu-registry before /var/lib/muregist
        assert_eq!(resolve_default_cas_dir(|_| false), None);
        assert_eq!(
            resolve_default_cas_dir(|p| p == Path::new("/var/lib/muregist")),
            Some(PathBuf::from("/var/lib/muregist"))
        );
        assert_eq!(
            resolve_default_cas_dir(|_| true),
            Some(PathBuf::from("/var/lib/mu-registry"))
        );

        // Static web repo candidates prioritize mu-ci-worker workspace ahead of action-runner
        // and never reference /home/* paths (ProtectHome=yes compatibility).
        let console_repos = static_web_repo_candidates("mu-console");
        assert!(console_repos.iter().all(|p| !p.starts_with("/home/")));
        let ci_worker_idx = console_repos
            .iter()
            .position(|p| p.contains("/var/lib/mu-ci-worker/"))
            .unwrap();
        let action_runner_idx = console_repos
            .iter()
            .position(|p| p.contains("/var/lib/action-runner/"))
            .unwrap();
        assert!(ci_worker_idx < action_runner_idx);

        let web_repos = static_web_repo_candidates("mu-ci-web");
        assert!(web_repos.iter().all(|p| !p.starts_with("/home/")));
        let web_ci_idx = web_repos
            .iter()
            .position(|p| p.contains("/var/lib/mu-ci-worker/"))
            .unwrap();
        let web_ar_idx = web_repos
            .iter()
            .position(|p| p.contains("/var/lib/action-runner/"))
            .unwrap();
        assert!(web_ci_idx < web_ar_idx);

        let bench_repos = static_web_repo_candidates("mu-bench");
        assert_eq!(
            bench_repos,
            &[
                "/var/lib/mu-ci-worker/workspace/repos/LMA1980/mu-bench",
                "/var/lib/action-runner/workspace/repos/LMA1980/mu-bench",
            ]
        );
        assert!(bench_repos.iter().all(|p| !p.starts_with("/home/")));
        let bench_ci_idx = bench_repos
            .iter()
            .position(|p| p.contains("/var/lib/mu-ci-worker/"))
            .unwrap();
        let bench_ar_idx = bench_repos
            .iter()
            .position(|p| p.contains("/var/lib/action-runner/"))
            .unwrap();
        assert!(bench_ci_idx < bench_ar_idx);

        assert_eq!(
            candidate_systemd_units("mu-console"),
            vec!["nginx.service".to_string()]
        );
        assert_eq!(
            candidate_systemd_units("mu-bench"),
            vec!["nginx.service".to_string()]
        );
        assert_eq!(
            candidate_systemd_units("muobserve"),
            vec![
                "mu-observable-hub.service".to_string(),
                "muobserve.service".to_string(),
                "muobservectl.service".to_string(),
            ]
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_ensure_candidate_artifact_verifies_cas_and_fails_closed() {
        use sha2::{Digest, Sha256};

        let temp = tempdir().unwrap();
        let cas_dir = temp.path().join("cas");
        let root = temp.path().join("muconde");
        let payload = b"#!/bin/sh\necho verified-binary\n";
        let digest = hex::encode(Sha256::digest(payload));

        let blob_path = cas_dir.join("blobs").join("sha256").join(&digest[..2]);
        fs::create_dir_all(&blob_path).unwrap();
        fs::write(blob_path.join(&digest), payload).unwrap();

        let runner = Arc::new(MockCommandRunner::new(true));
        let btrfs = BtrfsManager::new(&root, runner).with_cas_blobs_dir(Some(cas_dir));

        let candidate_path = root.join("staging").join(&digest);
        btrfs
            .ensure_candidate_artifact("mu-cd-agent", &digest, &candidate_path)
            .await
            .expect("CAS blob should stage and verify");
        assert_eq!(fs::read(&candidate_path).unwrap(), payload);
        assert_eq!(
            fs::metadata(&candidate_path).unwrap().permissions().mode() & 0o777,
            0o755
        );

        // Tampered on-disk candidate must fail closed and be removed
        let bad_candidate = root.join("staging").join("tampered");
        fs::write(&bad_candidate, b"corrupted").unwrap();
        let err = btrfs
            .ensure_candidate_artifact("mu-cd-agent", &digest, &bad_candidate)
            .await
            .unwrap_err();
        assert!(matches!(err, AgentError::BundleVerification(_)));
        assert!(!bad_candidate.exists());

        // Non-hex digest or missing CAS/registry must fail closed
        let err_invalid = btrfs
            .ensure_candidate_artifact("mu-cd-agent", "not-a-sha256", &candidate_path)
            .await
            .unwrap_err();
        assert!(matches!(err_invalid, AgentError::BundleVerification(_)));

        let missing_digest = "a".repeat(64);
        let err_missing = btrfs
            .ensure_candidate_artifact(
                "mu-cd-agent",
                &missing_digest,
                &root.join("staging").join(&missing_digest),
            )
            .await
            .unwrap_err();
        assert!(matches!(err_missing, AgentError::BundleVerification(_)));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_static_web_archive_staging_and_mismatch_fail_closed() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("muconde");
        let (archive_bytes, archive_digest) = crate::sandbox_it::tests::build_test_tar_gz(&[
            ("dist/index.html", b"<html>v1</html>", 0o644),
            ("dist/assets/app.js", b"console.log('ok');", 0o644),
        ]);

        let cand_archive = temp.path().join("mu-console.tar.gz");
        fs::write(&cand_archive, &archive_bytes).unwrap();

        let runner = Arc::new(MockCommandRunner::new(true));
        let btrfs = BtrfsManager::new(&root, runner);

        let prep = btrfs
            .prepare_staging_slot_with_rules(
                "mu-console",
                &cand_archive,
                &archive_digest,
                "initial",
                Some(Slot::B),
                &AbRulesConfig::default(),
            )
            .expect("valid verified static web tarball stages cleanly");
        assert_eq!(prep.staged_slot, Slot::B);
        let staged_dist = btrfs.slot_dir("mu-console", "@b").join("dist");
        assert_eq!(
            fs::read_to_string(staged_dist.join("index.html")).unwrap(),
            "<html>v1</html>"
        );
        assert_eq!(
            fs::read_to_string(staged_dist.join("assets/app.js")).unwrap(),
            "console.log('ok');"
        );

        // Non-archive bogus shell script fails closed
        let bogus_stamp = temp.path().join("bogus-stamp.sh");
        fs::write(&bogus_stamp, b"#!/bin/sh\nexit 0\n").unwrap();
        let err = btrfs
            .prepare_staging_slot_with_rules(
                "mu-console",
                &bogus_stamp,
                &archive_digest,
                "initial",
                Some(Slot::A),
                &AbRulesConfig::default(),
            )
            .unwrap_err();
        assert!(matches!(err, AgentError::BundleVerification(_)));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_stage_static_web_bundle_pins_exact_git_commit_and_rejects_floating_refs() {
        let temp = tempdir().unwrap();
        let repo = temp.path().join("mu-console");
        let slot_dir = temp.path().join("slot-b");
        fs::create_dir_all(repo.join("dist")).unwrap();
        fs::create_dir_all(&slot_dir).unwrap();

        let runner = Arc::new(SystemCommandRunner::new());
        let btrfs = BtrfsManager::new(temp.path().join("muconde"), runner.clone());

        runner
            .run_command("git", &["init", repo.to_str().unwrap()])
            .unwrap();

        let make_commit = |parent: Option<&str>, content: &str| -> String {
            fs::write(repo.join("dist/version.txt"), content).unwrap();
            runner
                .run_command(
                    "git",
                    &["-C", repo.to_str().unwrap(), "add", "dist/version.txt"],
                )
                .unwrap();
            let tree = runner
                .run_command("git", &["-C", repo.to_str().unwrap(), "write-tree"])
                .unwrap()
                .stdout
                .trim()
                .to_string();
            let mut commit_args = vec![
                "-C",
                repo.to_str().unwrap(),
                "-c",
                "user.email=ci@example.com",
                "-c",
                "user.name=CI",
                "commit-tree",
                &tree,
                "-m",
                content,
            ];
            if let Some(p) = parent {
                commit_args.push("-p");
                commit_args.push(p);
            }
            let sha = runner
                .run_command("git", &commit_args)
                .unwrap()
                .stdout
                .trim()
                .to_string();
            runner
                .run_command(
                    "git",
                    &["-C", repo.to_str().unwrap(), "update-ref", "HEAD", &sha],
                )
                .unwrap();
            sha
        };

        let c1 = make_commit(None, "v1-pinned");
        let _c2 = make_commit(Some(&c1), "v2-floating");
        runner
            .run_command(
                "git",
                &[
                    "-C",
                    repo.to_str().unwrap(),
                    "checkout",
                    "--detach",
                    "--force",
                    &_c2,
                ],
            )
            .unwrap();

        // Floating branch ref must fail closed
        let branch_err = btrfs
            .stage_static_web_bundle_from_git_repos(&slot_dir, "main", &[repo.as_path()])
            .unwrap_err();
        assert!(matches!(branch_err, AgentError::BundleVerification(_)));

        // Pinned commit 1 restores exact v1 assets instead of floating v2
        btrfs
            .stage_static_web_bundle_from_git_repos(&slot_dir, &c1, &[repo.as_path()])
            .expect("pinned commit should checkout and copy dist");
        assert_eq!(
            fs::read_to_string(slot_dir.join("dist/version.txt")).unwrap(),
            "v1-pinned"
        );
    }

    #[test]
    fn test_effective_artifact_fetcher_skips_default_cas_in_polkit_mode_with_registry() {
        let runner = Arc::new(MockCommandRunner::new(false));
        let actuator = Arc::new(PolkitActuator::new("/var/lib/mu-cd-agent/requests", runner));
        let reg_fetcher = RegistryAndCasFetcher::default()
            .with_registry_url("https://registry.example.invalid:8444");

        // Polkit mode + registry_url + no explicit cas_blobs_dir: never auto-inject default CAS root.
        let polkit_mgr = BtrfsManager::new("/srv/mucd", Arc::new(MockCommandRunner::new(false)))
            .with_actuator(Some(actuator.clone()))
            .with_artifact_fetcher(reg_fetcher.clone());
        let resolved = polkit_mgr.effective_artifact_fetcher().unwrap();
        assert_eq!(
            resolved.registry_url.as_deref(),
            Some("https://registry.example.invalid:8444")
        );
        assert_eq!(resolved.cas_dir, None);

        // Explicit cas_blobs_dir is preserved even in Polkit mode.
        let polkit_explicit =
            BtrfsManager::new("/srv/mucd", Arc::new(MockCommandRunner::new(false)))
                .with_actuator(Some(actuator))
                .with_cas_blobs_dir(Some(PathBuf::from("/srv/custom-cas")))
                .with_artifact_fetcher(reg_fetcher);
        assert_eq!(
            polkit_explicit
                .effective_artifact_fetcher()
                .unwrap()
                .cas_dir,
            Some(PathBuf::from("/srv/custom-cas"))
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_prepare_staging_slot_polkit_emits_stage_static_web_archive_and_requires_sha256() {
        let temp = tempdir().unwrap();
        let req_dir = temp.path().join("requests");
        let runner = Arc::new(MockCommandRunner::new(false));
        let actuator = Arc::new(PolkitActuator::new(&req_dir, runner));
        let btrfs = BtrfsManager::new("/srv/mucd", Arc::new(MockCommandRunner::new(false)))
            .with_actuator(Some(actuator));

        let (archive_bytes, archive_digest) = crate::sandbox_it::tests::build_test_tar_gz(&[(
            "dist/index.html",
            b"<html>ok</html>",
            0o644,
        )]);
        let cand_archive = temp.path().join("mu-bench.tar.gz");
        fs::write(&cand_archive, &archive_bytes).unwrap();

        // Missing/invalid SHA-256 on production root static web service fails closed.
        let err = btrfs
            .prepare_staging_slot_with_rules(
                "mu-bench",
                &cand_archive,
                "not-a-sha256",
                "initial",
                Some(Slot::B),
                &AbRulesConfig::default(),
            )
            .unwrap_err();
        assert!(matches!(err, AgentError::BundleVerification(_)));

        // Valid SHA-256 emits BtrfsCreate, StageBinary, then StageStaticWebArchive.
        let staging_src = PathBuf::from(format!("/srv/mucd/staging/{archive_digest}"));
        let (ops, snap_path) = build_polkit_staging_ops(
            Path::new("/srv/mucd"),
            "mu-bench",
            Slot::A,
            false,
            Slot::B,
            &staging_src,
            &archive_digest,
            "initial",
            true,
        )
        .unwrap();
        assert!(snap_path.is_none());
        assert_eq!(
            ops,
            vec![
                ActuatorOp::BtrfsCreate {
                    root: "/srv/mucd".to_string(),
                    slot: "@b".to_string(),
                },
                ActuatorOp::StageBinary {
                    root: "/srv/mucd".to_string(),
                    slot: "@b".to_string(),
                    source_path: format!("/srv/mucd/staging/{archive_digest}"),
                    dest_name: "mu-bench".to_string(),
                    sha256: Some(archive_digest.clone()),
                },
                ActuatorOp::StageStaticWebArchive {
                    root: "/srv/mucd".to_string(),
                    slot: "@b".to_string(),
                    source_path: format!("/srv/mucd/staging/{archive_digest}"),
                    sha256: Some(archive_digest),
                },
            ]
        );
        assert!(crate::actuator::validate_actuation_request(
            &ActuationRequest::new("mu-bench", ops),
            "mu-bench"
        )
        .is_ok());
    }

    fn make_elf_header(e_machine: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf
    }

    #[test]
    fn test_validate_elf_arch_header_cases() {
        let x86_elf = make_elf_header(ELF_MACHINE_X86_64);
        let arm_elf = make_elf_header(ELF_MACHINE_AARCH64);
        let rv_elf = make_elf_header(ELF_MACHINE_RISCV64);
        let unknown_elf = make_elf_header(40); // EM_ARM (32-bit)

        // Matching ELF for each supported architecture passes.
        assert!(
            validate_elf_arch_header("mu-observable-collector", &x86_elf, "x86_64", false).is_ok()
        );
        assert!(
            validate_elf_arch_header("mu-observable-collector", &arm_elf, "aarch64", false).is_ok()
        );
        assert!(
            validate_elf_arch_header("mu-observable-collector", &rv_elf, "riscv64", false).is_ok()
        );

        // Mismatched ELFs fail closed with AgentError::ElfArchMismatch.
        let err_x86_on_rv =
            validate_elf_arch_header("mu-observable-collector", &x86_elf, "riscv64", false)
                .unwrap_err();
        assert!(matches!(
            err_x86_on_rv,
            AgentError::ElfArchMismatch {
                ref expected_arch,
                ref found_arch,
                e_machine: 62,
                ..
            } if expected_arch == "riscv64" && found_arch == "x86_64"
        ));

        let err_rv_on_x86 =
            validate_elf_arch_header("mu-observable-collector", &rv_elf, "x86_64", false)
                .unwrap_err();
        assert!(matches!(
            err_rv_on_x86,
            AgentError::ElfArchMismatch {
                ref expected_arch,
                ref found_arch,
                e_machine: 243,
                ..
            } if expected_arch == "x86_64" && found_arch == "riscv64"
        ));

        let err_arm_on_x86 =
            validate_elf_arch_header("mu-observable-collector", &arm_elf, "x86_64", false)
                .unwrap_err();
        assert!(matches!(
            err_arm_on_x86,
            AgentError::ElfArchMismatch {
                ref expected_arch,
                ref found_arch,
                e_machine: 183,
                ..
            } if expected_arch == "x86_64" && found_arch == "aarch64"
        ));

        // Unknown e_machine fails during staging (known_foreign_only = false), skipped in swap guard.
        assert!(
            validate_elf_arch_header("mu-observable-collector", &unknown_elf, "x86_64", false)
                .is_err()
        );
        assert!(
            validate_elf_arch_header("mu-observable-collector", &unknown_elf, "x86_64", true)
                .is_ok()
        );

        // Short/truncated \x7fELF headers (< 20 bytes) and #! scripts are unaffected.
        assert!(
            validate_elf_arch_header("mu-observable-collector", b"\x7fELF", "x86_64", false)
                .is_ok()
        );
        assert!(validate_elf_arch_header(
            "mu-observable-collector",
            b"\x7fELF123456789012345",
            "riscv64",
            false
        )
        .is_ok());
        assert!(validate_elf_arch_header(
            "mu-observable-collector",
            b"#!/bin/sh\nexit 0\n",
            "x86_64",
            false
        )
        .is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_prepare_staging_slot_rejects_foreign_elf_before_snapshot_or_slot_mutation() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("mucd");
        let service = "mu-observable-collector";
        let srv_dir = root.join(service);
        fs::create_dir_all(srv_dir.join("@a/bin")).unwrap();
        let live_bin = srv_dir.join("@a/bin/mu-observable-collector");
        fs::write(&live_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("@a", srv_dir.join("current")).unwrap();

        let foreign_machine = if cfg!(target_arch = "x86_64") {
            ELF_MACHINE_RISCV64
        } else {
            ELF_MACHINE_X86_64
        };
        let foreign_bin = temp.path().join("foreign-bin");
        fs::write(&foreign_bin, make_elf_header(foreign_machine)).unwrap();

        let runner = Arc::new(MockCommandRunner::new(true));
        let mgr = BtrfsManager::new(&root, runner.clone());
        let err = mgr
            .prepare_staging_slot_with_rules(
                service,
                &foreign_bin,
                "a".repeat(64).as_str(),
                "initial",
                Some(Slot::B),
                &AbRulesConfig::default(),
            )
            .unwrap_err();
        assert!(matches!(err, AgentError::ElfArchMismatch { .. }));
        assert!(
            runner.recorded_calls().is_empty(),
            "foreign ELF must be rejected before issuing btrfs or install commands"
        );
        assert!(!srv_dir.join("@b").exists());
    }
}
