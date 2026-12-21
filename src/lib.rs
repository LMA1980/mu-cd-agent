//! mu-cd-agent: Node-level continuous delivery daemon executing atomic
//! filesystem operations, dual A/B root subvolume switching, health probes,
//! and autonomous watchdog rollbacks.

#![deny(unsafe_code)]

pub mod actuator;
pub mod agent;
pub mod btrfs;
pub mod error;
pub mod gate;
pub mod manifest;
pub mod sandbox_it;
pub mod slot;
pub mod telemetry;
pub mod watchdog;

pub use actuator::{
    current_effective_uid, execute_request_file, execute_validated_request,
    read_and_validate_request_file, resolve_actuator_mode, resolve_actuator_mode_with,
    resolve_request_dir_with, validate_actuation_request, write_actuation_request_atomic,
    ActuationRequest, ActuatorMode, ActuatorOp, PolkitActuator, ACTUATOR_MODE_ENV,
    ACTUATOR_REQUEST_DIR_ENV, ACTUATOR_SCHEMA_VERSION, ACTUATOR_UNIT_PREFIX, ALLOWED_BIN_PREFIXES,
    ALLOWED_CD_ROOTS, ALLOWED_WEB_ROOT_PREFIXES, DEFAULT_REQUEST_DIR, MAX_ACTUATOR_OPS,
    MAX_ACTUATOR_REQUEST_BYTES,
};

pub use agent::{build_tls_server_config, send_it_progress, MuConDeAgent, MuConDeAgentConfig};
pub use btrfs::{
    validate_service_name, BtrfsManager, CommandOutput, CommandRunner, MockCommandRunner,
    PreparedStaging, SystemCommandRunner, ALLOWED_SERVICES,
};
pub use error::AgentError;
pub use gate::{
    builtin_catalog, expand_integration_tests, GateTest, GateTracker, IntegrationTestSelection,
    TEST_HEALTH_ENDPOINT_READY, TEST_SYSTEMD_UNIT_ACTIVE,
};
pub use manifest::{
    AbRulesConfig, DeploymentConfig, MuCdManifest, RawIntegrationTestsField, DEFAULT_KEEP_SNAPSHOTS,
};
pub use sandbox_it::{
    build_it_sandbox_plan, canonical_sandbox_arch, normalize_sandbox_arch, resolve_gate_plan,
    resolve_gate_plan_with_base, sanitize_and_bound_log_excerpt, unpack_verified_it_archive,
    validate_allowlisted_env, validate_ro_mounts, validate_scenario_args, validate_sha256_digest,
    verify_sha256_bytes, DiscoveredItTest, ItArchiveFetcher, ItArchiveManifest, ItManifestEntry,
    ItSandboxConfig, KernelSandboxedExecutor, RegistryAndCasFetcher, SandboxedCommandExecutor,
    SandboxedExecutionOutput, UnpackedItBundle, ALLOWED_SCENARIO_ENV_KEYS,
    DEFAULT_CANARY_PROFILE_PATH, DEFAULT_HOST_CEILING_PATH, DEFAULT_IT_MEMLOCK_KB,
    MAX_IT_ARCHIVE_UNCOMPRESSED_BYTES, MAX_IT_SANDBOX_PIDS, MAX_LOG_EXCERPT_BYTES,
    MAX_SCENARIO_ARGS, MAX_SCENARIO_ARG_BYTES,
};
pub use slot::{
    default_cd_root, is_production_cd_root, Slot, SlotManager, SwapReceipt, LEGACY_CD_ROOT,
    PRIMARY_CD_ROOT,
};
pub use telemetry::{
    now_unix_nano, trace_context_for_deployment, MuObserveCollectorSink, RecordingTelemetrySink,
    TelemetrySink, AGENT_SERVICE_NAME, DEFAULT_COLLECTOR_ADDR,
};
pub use watchdog::{
    now_epoch_ms, HealthProber, MockHealthProber, ProbeResult, SystemHealthProber, WatchdogMonitor,
    WatchdogOutcome,
};

/// Returns the first non-empty trimmed value across `keys` using `lookup`.
pub fn first_non_empty_var(
    lookup: &dyn Fn(&str) -> Option<String>,
    keys: &[&str],
) -> Option<String> {
    for key in keys {
        if let Some(val) = lookup(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Returns the first non-empty trimmed environment variable value across `keys`.
pub fn first_non_empty_env(keys: &[&str]) -> Option<String> {
    first_non_empty_var(&|key| std::env::var(key).ok(), keys)
}

/// Returns the compiled crate version.
pub fn agent_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
