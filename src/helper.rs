// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Authenticated local control of dedicated macOS sandbox accounts.
//!
//! The operator supplies logical sandbox identifiers and workload arguments.
//! Only this root helper selects host paths, allocates accounts, or executes
//! privileged programs. A persisted lease precedes every account mutation; an
//! interrupted generation is quarantined and never silently launched again.

use crate::{
    backoff::Backoff,
    descriptor::{NativeAssuranceHashes, NativeDescriptor, RUNNER_RELATIVE_PATH},
    uid::{self, DedicatedUid},
};
use async_trait::async_trait;
use openshell_core::{
    jwt::{SandboxLaunchAuthentication, SessionVerificationKey, SupervisorAuthBundle},
    proto::{
        compute::v1::{DriverFenceEvidence, ResolvedWorkloadIdentity},
        sandbox::v1::SandboxPolicy,
    },
};
use prost::Message;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};
use tonic::Status;
use uuid::Uuid;

const MAX_FRAME: usize = 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
// The driver writes its request right after connecting. An idle client must
// not hold one of the few control-socket slots for the full IO_TIMEOUT.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(2);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(180);
// Pauses before the second and third attempts of a failed qualification.
const QUALIFICATION_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_secs(30), Duration::from_secs(60)];
// Before the operator logs in, launchd has no user/<operator> domain to
// control the observer with. No create can arrive before that login.
const OPERATOR_DOMAIN_WAIT: Duration = Duration::from_secs(600);
// launchctl bootout returns before launchd drops the domain from its snapshot.
const DOMAIN_REMOVAL_WAIT: Duration = Duration::from_secs(10);
// How long cleanup waits for the dedicated UID's process inventory to empty.
const CLEANUP_PROOF_WAIT: Duration = Duration::from_secs(5);
// How long the cleanup worker repeats its broadcast. With the account check
// before it, the worker stays well inside the limit of a fenced command.
const CLEANUP_SWEEP_WAIT: Duration = Duration::from_secs(5);
// A scheduler slot outlives a create that failed before it saved a lease, so
// the bound is twice the number of dedicated accounts. A create on a full
// installation then reaches `provision_capacity`, which explains the account
// lifetime limit, instead of stopping at the registry.
const MAX_LEASE_SLOTS: usize = 2 * (uid::MAX_DEDICATED_ID - uid::MIN_DEDICATED_ID + 1) as usize;
// How long a new operation waits for a forked child of another helper thread
// to exec and drop its copy of the previous operation's fence.
const FENCE_HANDOVER_WAIT: Duration = Duration::from_millis(250);
const CONTROL_SOCKET: &str = "/private/var/lib/os-asb/run/control.sock";
const CONNECT_FAILURE: &str = "connect root helper";
const INSTALL_ROOT: &str = "/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox";
const HELPER_CONFIG_VERSION: u32 = 2;
// Version 2 added `launch_epoch` and `attached`. Version 1 leases still load,
// with epoch zero and not attached.
const LEASE_VERSION: u32 = 2;
// Darwin's sockaddr_un.sun_path includes the terminating NUL in 104 bytes.
const DARWIN_SOCKET_PATH_BYTES: usize = 104;
/// The helper never reads configuration from an operator-selected path.
pub const CONFIG_PATH: &str = "/Library/Application Support/OpenShellAppSandbox/helper.json";
/// Launch format 6 binds native execution options, broker address and per-generation policy.
pub const LAUNCH_VERSION: u32 = 6;
/// The supervisor serves its isolation backend on this socket in its private
/// runtime directory, next to the health and SSH sockets.
pub const BACKEND_SOCKET_NAME: &str = "backend.sock";
/// Control socket requests never name it; its lease file is
/// `leases/host-qualification.json`.
pub use crate::descriptor::QUALIFICATION_ID;
/// Root-owned host-qualification record, relative to the state root.
pub const QUALIFICATION_RECORD: &str = "qualification.json";

/// Logical workload input; host paths and account credentials are helper-owned.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLaunchRequest {
    pub sandbox_id: String,
    pub sandbox_name: String,
    pub runtime_identity: String,
    pub generation_id: String,
    pub workspace: String,
    pub launch_authentication: Vec<u8>,
    pub command: Vec<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub await_main_process_attachment: bool,
    #[serde(default)]
    pub runtime_options: crate::profile::NativeRuntimeOptions,
    pub policy: Vec<u8>,
    pub log_level: String,
}

impl HostLaunchRequest {
    /// Preserve fingerprints of retained pre-v5 leases for their default
    /// environment and pipe launch; bind every new non-default launch input.
    fn digest(&self) -> Result<String, Status> {
        let policy = SandboxPolicy::decode(self.policy.as_slice())
            .map_err(|_| Status::invalid_argument("invalid launch policy"))?;
        let policy_identity =
            if policy.network_policies.is_empty() && policy.network_middlewares.is_empty() {
                self.policy.clone()
            } else {
                format!(
                    "native-policy-v1:{}",
                    openshell_core::policy_identity::deterministic_policy_hash(&policy)
                )
                .into_bytes()
            };
        let mut bytes = serde_json::to_vec(&(
            &self.sandbox_id,
            &self.sandbox_name,
            &self.runtime_identity,
            &self.workspace,
            &self.generation_id,
            &self.command,
            &policy_identity,
            &self.log_level,
        ))
        .map_err(|_| Status::internal("fingerprint launch request"))?;
        if !self.environment.is_empty() || self.tty || self.await_main_process_attachment {
            bytes = serde_json::to_vec(&(
                bytes,
                &self.environment,
                self.tty,
                self.await_main_process_attachment,
            ))
            .map_err(|_| Status::internal("fingerprint workload launch options"))?;
        }
        if self.runtime_options != crate::profile::NativeRuntimeOptions::default() {
            bytes = serde_json::to_vec(&(bytes, &self.runtime_options))
                .map_err(|_| Status::internal("fingerprint native runtime options"))?;
        }
        Ok(sha256(&bytes))
    }
}

/// A sandbox and its immutable, independently checked runtime lease identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostTarget {
    pub sandbox_id: String,
    pub runtime_identity: String,
}

impl HostTarget {
    fn validate(&self) -> Result<(), Status> {
        if !logical_name(&self.sandbox_id) || !logical_name(&self.runtime_identity) {
            return Err(Status::invalid_argument("invalid helper target"));
        }
        Ok(())
    }
}

/// Observed ownership, without an assertion that protocol attachment is ready.
#[derive(Clone, Debug)]
pub struct HostInstance {
    pub runtime_identity: String,
    pub generation_id: String,
    pub pid: u32,
    pub running: bool,
    /// The current generation's supervisor passed the boundary confirm and
    /// then started its gateway session. It stays true after that supervisor
    /// exits.
    pub attached: bool,
    pub resolved_identity: ResolvedWorkloadIdentity,
    pub fence_evidence: Option<DriverFenceEvidence>,
}

/// Privileged host operations used by the compute manager.
#[async_trait]
pub trait HostRuntime: Send + Sync + 'static {
    async fn provision(&self, request: HostLaunchRequest) -> Result<HostInstance, Status>;
    async fn start(&self, request: HostLaunchRequest) -> Result<HostInstance, Status>;
    async fn stop(&self, target: HostTarget) -> Result<(), Status>;
    async fn delete(&self, target: HostTarget) -> Result<(), Status>;
    async fn inspect(&self, target: HostTarget) -> Result<Option<HostInstance>, Status>;
}

/// Root-authenticated launch document delivered on an inherited read-only FD.
///
/// This document contains credentials and must never appear in argv, logs, or
/// persistent lease records. Its regular file is unlinked before child launch.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisorLaunchConfig {
    pub version: u32,
    pub mode: LaunchMode,
    /// Pending only in the initial root-worker document; supervisor entry
    /// requires the digest of the sealed proof inherited on descriptor 6.
    pub task_access_proof_sha256: Option<String>,
    /// Set only after the root daemon authenticates its system Taskgated slot.
    /// The root worker carries this observation across the `asuser` transition.
    pub system_taskgated_authenticated: bool,
    pub operator_uid: u32,
    pub expected_uid: u32,
    pub expected_gid: u32,
    pub helper_pid: i32,
    pub sandbox_id: String,
    pub sandbox_name: String,
    pub endpoint: String,
    pub command: Vec<String>,
    pub workload_environment: BTreeMap<String, String>,
    pub interactive: bool,
    pub proxy_addr: Option<std::net::SocketAddr>,
    pub workdir: String,
    pub timeout_secs: u64,
    pub await_main_process_attachment: bool,
    pub policy_rules: Option<PathBuf>,
    pub policy_data: Option<PathBuf>,
    pub ssh_socket_path: Option<PathBuf>,
    pub health_socket_path: PathBuf,
    pub main_exit_marker: PathBuf,
    pub descriptor: NativeDescriptor,
    pub auth_bundle: SupervisorAuthBundle,
    /// Keys that verify the supervisor's Sandbox Protocol bearer. Present only
    /// for a sandbox launch; qualification never contacts the gateway.
    pub gateway: Option<GatewayVerification>,
    pub tls_ca: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_server_name: Option<String>,
    pub ocsf_enabled: bool,
    pub ocsf_schema: String,
    pub log_level: String,
    pub cleanup: HelperCleanupConfig,
}

/// Gateway identity and public keys from the launch authentication.
///
/// The supervisor's isolation backend verifies the Sandbox Protocol bearer
/// with them. They are public, but they still travel only in the protected
/// launch document, so nothing else can substitute its own gateway.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayVerification {
    pub gateway_id: String,
    pub verification_keys: Vec<SessionVerificationKey>,
}

/// What the helper launched a supervisor to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMode {
    /// Confirm the per-sandbox subset, then run the gateway's workload.
    Sandbox,
    /// Run the full assurance suite once, report it with
    /// [`submit_qualification`], and exit. No gateway, credentials or workload.
    Qualify,
}

/// Kernel-observed process identity; a start time distinguishes PID reuse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time_micros: u64,
    pub uid: u32,
    pub gid: u32,
}

/// Failure injected into an owned, disposable supervision process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupCaseKind {
    SupervisorLoss,
    HelperLoss,
}

/// Raw controller exit and descendant inventory from one actual cleanup test.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupCase {
    pub kind: CleanupCaseKind,
    pub controller: ProcessIdentity,
    pub controller_exit_code: Option<i32>,
    pub controller_exit_signal: Option<i32>,
    pub descendants: Vec<ProcessIdentity>,
    pub elapsed_millis: u64,
    pub remaining_uid_processes: Vec<ProcessIdentity>,
}

/// Measured prelaunch cleanup transcript bound to this exact native descriptor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupReceipt {
    pub version: u32,
    pub descriptor_sha256: String,
    pub test_nonce: String,
    pub uid: u32,
    pub gid: u32,
    pub generation: String,
    pub session_id: openshell_core::SandboxSessionId,
    pub cases: Vec<CleanupCase>,
    pub transcript_sha256: String,
}

impl CleanupReceipt {
    /// Hash the complete transcript with its digest field cleared.
    pub fn digest(&self) -> Result<String, Status> {
        let mut content = self.clone();
        content.transcript_sha256.clear();
        serde_json::to_vec(&content)
            .map(|bytes| sha256(&bytes))
            .map_err(|_| Status::internal("encode cleanup transcript"))
    }

    /// Require both measured failure cases and exact current launch bindings.
    pub fn validate(&self, descriptor: &NativeDescriptor) -> Result<(), Status> {
        if self.version != 1
            || self.descriptor_sha256 != descriptor_digest(descriptor)?
            || self.uid != descriptor.uid
            || self.gid != descriptor.gid
            || self.generation != descriptor.generation.as_str()
            || self.session_id != descriptor.session_id
            || !valid_nonce(&self.test_nonce)
            || self.transcript_sha256 != self.digest()?
            || self.cases.len() != 2
        {
            return Err(Status::failed_precondition(
                "cleanup transcript has stale launch bindings",
            ));
        }
        let mut kinds = BTreeSet::new();
        for case in &self.cases {
            let controller_uid = match case.kind {
                CleanupCaseKind::SupervisorLoss => self.uid,
                CleanupCaseKind::HelperLoss => 0,
            };
            let controller_gid = match case.kind {
                CleanupCaseKind::SupervisorLoss => self.gid,
                CleanupCaseKind::HelperLoss => 0,
            };
            if !kinds.insert(case.kind)
                || case.controller.pid == 0
                || case.controller.pid > i32::MAX as u32
                || case.controller.start_time_micros == 0
                || case.controller.uid != controller_uid
                || case.controller.gid != controller_gid
                || case.controller_exit_code.is_some() == case.controller_exit_signal.is_some()
                || case
                    .controller_exit_code
                    .is_some_and(|value| !(0..=255).contains(&value))
                || case
                    .controller_exit_signal
                    .is_some_and(|value| !(1..=31).contains(&value))
                || case.elapsed_millis > 10_000
                || case.descendants.is_empty()
                || case.descendants.len() > 64
                || !case.remaining_uid_processes.is_empty()
            {
                return Err(Status::failed_precondition(
                    "cleanup failure test lacks complete observed termination",
                ));
            }
            let mut identities = BTreeSet::new();
            for descendant in &case.descendants {
                if descendant.pid == 0
                    || descendant.pid > i32::MAX as u32
                    || descendant.start_time_micros == 0
                    || descendant.pid == case.controller.pid
                    || descendant.uid != self.uid
                    || descendant.gid != self.gid
                    || !identities.insert((descendant.pid, descendant.start_time_micros))
                {
                    return Err(Status::failed_precondition(
                        "cleanup descendant observation is invalid",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Fresh root-helper observation of the current supervisor's registered monitor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatcherProof {
    pub version: u32,
    pub nonce: String,
    pub descriptor_sha256: String,
    pub receipt_sha256: String,
    pub helper: ProcessIdentity,
    pub supervisor: ProcessIdentity,
    pub generation: String,
    pub session_id: openshell_core::SandboxSessionId,
}

/// Assurance input authenticated by the inherited root-owned launch document.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperCleanupConfig {
    pub socket: PathBuf,
    /// Digest of the host qualification's cleanup receipt. In a qualification
    /// launch it names the receipt measured for that launch's own descriptor.
    pub receipt_sha256: String,
    pub helper: ProcessIdentity,
    pub helper_audit_token: HelperAuditToken,
}

/// Opaque Darwin audit identity, including the kernel's PID generation.
///
/// The layout is `audit_token_t` from public mach/message.h. Only public BSM
/// accessors interpret its fields; socket authentication compares every word.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperAuditToken {
    words: [u32; 8],
}

impl HelperCleanupConfig {
    /// Validate the helper identity in an authenticated launch document.
    ///
    /// This checks the sealed claim without a cross-UID process query. The
    /// client separately compares the connected peer's complete audit token.
    ///
    /// # Errors
    /// Rejects a non-root helper, missing birth time, or inconsistent token.
    pub fn validate_helper_identity(&self) -> Result<(), Status> {
        if self.helper.uid != 0 || self.helper.gid != 0 {
            return Err(Status::permission_denied("cleanup helper is not root"));
        }
        self.helper_audit_token.validate_process(&self.helper)
    }

    /// Check the receipt reference before collecting any evidence.
    ///
    /// A sandbox launch must name the receipt of the host qualification its
    /// descriptor names. A qualification launch's receipt binds its own
    /// descriptor, which [`collect_cleanup_evidence`] checks on arrival.
    ///
    /// # Errors
    /// Rejects a malformed digest or a receipt of another qualification.
    pub fn validate_receipt(
        &self,
        descriptor: &NativeDescriptor,
        mode: LaunchMode,
    ) -> Result<(), Status> {
        let named = match mode {
            LaunchMode::Sandbox => {
                self.receipt_sha256 == descriptor.qualification.cleanup_receipt_sha256
            }
            LaunchMode::Qualify => {
                descriptor.qualification.cleanup_receipt_sha256
                    == crate::descriptor::RECEIPT_MEASURED_BY_THIS_LAUNCH
            }
        };
        if !valid_digest(&self.receipt_sha256) || !named {
            return Err(Status::failed_precondition(
                "cleanup receipt is not the host qualification's",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssuranceRequest {
    version: u32,
    nonce: String,
    descriptor_sha256: String,
    receipt_sha256: String,
    generation: String,
    session_id: openshell_core::SandboxSessionId,
}

/// One supervisor message on the assurance socket.
#[derive(Serialize, Deserialize)]
#[serde(
    tag = "message",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum AssuranceMessage {
    Challenge(AssuranceRequest),
    Qualification(QualificationReport),
    /// The supervisor's gateway session started.
    Attached,
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "result",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[allow(clippy::large_enum_variant)] // Decoded once per confirmation and consumed immediately.
enum AssuranceResponse {
    Evidence(crate::backend::NativeCleanupEvidence),
    Accepted,
    Error { code: i32, message: String },
}

/// Outcome a `LaunchMode::Qualify` supervisor reports to the root helper.
///
/// The helper writes it to `state/qualification.json`. A failure names the
/// stage that failed, and `appsandbox-helper qualify` prints it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "result",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum QualificationReport {
    Passed(Box<crate::backend::NativePreflightEvidence>),
    Failed { stage: String, message: String },
}

async fn connect_assurance(
    config: &HelperCleanupConfig,
    descriptor: &NativeDescriptor,
) -> Result<UnixStream, Status> {
    config.validate_helper_identity()?;
    verify_assurance_socket(&config.socket, descriptor.gid)?;
    let stream = tokio::time::timeout(IO_TIMEOUT, UnixStream::connect(&config.socket))
        .await
        .map_err(|_| Status::deadline_exceeded("cleanup assurance connection timed out"))?
        .map_err(io_status("connect cleanup assurance"))?;
    config
        .helper_audit_token
        .validate_peer(socket_peer_audit_token(&stream)?)?;
    Ok(stream)
}

/// Obtain measured cleanup results and a fresh observation of this supervisor.
///
/// The sealed launch document pins the root helper's audit token, PID, and
/// birth time. The unprivileged client compares the complete socket peer token;
/// Darwin does not allow its full BSD query against the root helper. The root
/// listener can inspect its caller and serves only after persisting Running
/// and registering the actual supervisor in its live monitor map.
///
/// The returned receipt is the host qualification's. It is either the one the
/// descriptor names or, in a qualification launch, one measured for exactly
/// this descriptor.
///
/// # Errors
/// Rejects a mutable socket path, stale receipt, changed peer, replayed nonce,
/// or monitor that is absent or no longer watches this process.
pub async fn collect_cleanup_evidence(
    config: &HelperCleanupConfig,
    descriptor: &NativeDescriptor,
    nonce: &str,
) -> Result<crate::backend::NativeCleanupEvidence, Status> {
    if !valid_nonce(nonce) || !valid_digest(&config.receipt_sha256) {
        return Err(Status::permission_denied(
            "invalid cleanup challenge identity",
        ));
    }
    let mut stream = connect_assurance(config, descriptor).await?;
    let supervisor = observed_process(std::process::id() as i32)?;
    if supervisor.uid != descriptor.uid || supervisor.gid != descriptor.gid {
        return Err(Status::permission_denied(
            "cleanup assurance caller is not the supervisor UID",
        ));
    }
    let request = AssuranceRequest {
        version: 1,
        nonce: nonce.to_owned(),
        descriptor_sha256: descriptor_digest(descriptor)?,
        receipt_sha256: config.receipt_sha256.clone(),
        generation: descriptor.generation.as_str().to_owned(),
        session_id: descriptor.session_id,
    };
    write_frame(&mut stream, &AssuranceMessage::Challenge(request.clone())).await?;
    let evidence = match read_frame(&mut stream).await? {
        AssuranceResponse::Evidence(evidence) => evidence,
        AssuranceResponse::Error { code, message } => {
            return Err(Status::new(tonic::Code::from_i32(code), message));
        }
        AssuranceResponse::Accepted => {
            return Err(Status::data_loss("cleanup assurance omitted its evidence"));
        }
    };
    let proof = &evidence.watcher;
    if evidence.receipt.digest()? != request.receipt_sha256
        || (request.receipt_sha256 != descriptor.qualification.cleanup_receipt_sha256
            && evidence.receipt.validate(descriptor).is_err())
        || proof.version != 1
        || proof.nonce != request.nonce
        || proof.descriptor_sha256 != request.descriptor_sha256
        || proof.receipt_sha256 != request.receipt_sha256
        || proof.helper != config.helper
        || proof.supervisor != supervisor
        || proof.generation != request.generation
        || proof.session_id != request.session_id
        || config.helper_audit_token != socket_peer_audit_token(&stream)?
        || observed_process(supervisor.pid as i32)? != supervisor
    {
        return Err(Status::permission_denied(
            "cleanup assurance response is stale or mismatched",
        ));
    }
    Ok(evidence)
}

/// Report a qualification launch's outcome to the root helper.
///
/// Call once from a `LaunchMode::Qualify` supervisor, after
/// [`collect_cleanup_evidence`] answered its challenge. The helper rechecks
/// the evidence against the qualification descriptor and the challenge it
/// answered, then writes the record.
///
/// # Errors
/// Fails if the helper is not the authenticated root peer or rejects the report.
pub async fn submit_qualification(
    config: &HelperCleanupConfig,
    descriptor: &NativeDescriptor,
    report: &QualificationReport,
) -> Result<(), Status> {
    notify_helper(
        config,
        descriptor,
        &AssuranceMessage::Qualification(report.clone()),
    )
    .await
}

/// Tell the root helper that this supervisor's gateway session started.
///
/// Until then, a supervisor exit is a startup failure, not a stop.
///
/// # Errors
/// Fails if the helper is not the authenticated root peer or rejects it.
pub async fn report_gateway_attachment(
    config: &HelperCleanupConfig,
    descriptor: &NativeDescriptor,
) -> Result<(), Status> {
    notify_helper(config, descriptor, &AssuranceMessage::Attached).await
}

async fn notify_helper(
    config: &HelperCleanupConfig,
    descriptor: &NativeDescriptor,
    message: &AssuranceMessage,
) -> Result<(), Status> {
    let mut stream = connect_assurance(config, descriptor).await?;
    write_frame(&mut stream, message).await?;
    match read_frame(&mut stream).await? {
        AssuranceResponse::Accepted => Ok(()),
        AssuranceResponse::Error { code, message } => {
            Err(Status::new(tonic::Code::from_i32(code), message))
        }
        AssuranceResponse::Evidence(_) => Err(Status::data_loss(
            "helper answered a supervisor report with evidence",
        )),
    }
}

fn descriptor_digest(descriptor: &NativeDescriptor) -> Result<String, Status> {
    descriptor
        .encode()
        .map(|value| sha256(&value.payload))
        .map_err(|_| Status::invalid_argument("invalid native descriptor"))
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn valid_nonce(nonce: &str) -> bool {
    (32..=128).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn validate_assurance_request(
    request: &AssuranceRequest,
    descriptor: &NativeDescriptor,
    receipt_sha256: &str,
    supervisor: &ProcessIdentity,
    peer: &ProcessIdentity,
    used_nonces: &BTreeSet<String>,
) -> Result<(), Status> {
    if request.version != 1
        || request.generation != descriptor.generation.as_str()
        || request.session_id != descriptor.session_id
        || request.descriptor_sha256 != descriptor_digest(descriptor)?
        || request.receipt_sha256 != receipt_sha256
        || !valid_nonce(&request.nonce)
        || used_nonces.contains(&request.nonce)
        || peer != supervisor
        || peer.uid != descriptor.uid
        || peer.gid != descriptor.gid
    {
        return Err(Status::permission_denied(
            "cleanup challenge is stale, replayed, or unregistered",
        ));
    }
    if used_nonces.len() >= 64 {
        return Err(Status::resource_exhausted(
            "cleanup challenge budget exhausted",
        ));
    }
    Ok(())
}

/// Convert only a complete, permanently adopted kernel credential record.
pub(crate) fn process_identity(process: &uid::UidProcess) -> Result<ProcessIdentity, Status> {
    if process.pid <= 0
        || process.start_time_microseconds >= 1_000_000
        || process.real_uid != process.effective_uid
        || process.real_uid != process.saved_uid
        || process.real_gid != process.effective_gid
        || process.real_gid != process.saved_gid
    {
        return Err(Status::permission_denied(
            "process retains unexpected saved credentials",
        ));
    }
    let start_time_micros = process
        .start_time_seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(process.start_time_microseconds))
        .ok_or_else(|| Status::data_loss("invalid process birth time"))?;
    if start_time_micros == 0 {
        return Err(Status::data_loss("missing process birth time"));
    }
    Ok(ProcessIdentity {
        pid: process.pid as u32,
        start_time_micros,
        uid: process.real_uid,
        gid: process.real_gid,
    })
}
fn observed_process(pid: i32) -> Result<ProcessIdentity, Status> {
    process_identity(
        &uid::inspect_process(pid)
            .map_err(|_| Status::permission_denied("cannot inspect process identity"))?,
    )
}

/// Arm the same liveness cleanup primitive exercised by the disposable test.
pub fn arm_parent_liveness(pipe: File, uid: DedicatedUid) -> Result<(), Status> {
    crate::cleanup_test::arm_parent_liveness(pipe, uid)
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "operation",
    content = "input",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Request {
    Provision(HostLaunchRequest),
    Start(HostLaunchRequest),
    Stop(HostTarget),
    Delete(HostTarget),
    Inspect(HostTarget),
    /// Run host qualification now and wait for its result.
    Qualify,
    /// Read the current qualification and account capacity without launching probes.
    Status,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    runtime_identity: String,
    generation_id: String,
    pid: u32,
    running: bool,
    // Absent from older helpers, which never report attachment.
    #[serde(default)]
    attached: bool,
    identity: Vec<u8>,
    fence: Option<Vec<u8>>,
}
impl From<HostInstance> for Snapshot {
    fn from(value: HostInstance) -> Self {
        Self {
            runtime_identity: value.runtime_identity,
            generation_id: value.generation_id,
            pid: value.pid,
            running: value.running,
            attached: value.attached,
            identity: value.resolved_identity.encode_to_vec(),
            fence: value.fence_evidence.map(|fence| fence.encode_to_vec()),
        }
    }
}
impl TryFrom<Snapshot> for HostInstance {
    type Error = Status;
    fn try_from(value: Snapshot) -> Result<Self, Self::Error> {
        Ok(Self {
            runtime_identity: value.runtime_identity,
            generation_id: value.generation_id,
            pid: value.pid,
            running: value.running,
            attached: value.attached,
            resolved_identity: ResolvedWorkloadIdentity::decode(value.identity.as_slice())
                .map_err(|_| Status::data_loss("invalid helper identity"))?,
            fence_evidence: value
                .fence
                .map(|bytes| DriverFenceEvidence::decode(bytes.as_slice()))
                .transpose()
                .map_err(|_| Status::data_loss("invalid helper evidence"))?,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
enum Response {
    Instance {
        value: Option<Snapshot>,
    },
    Done,
    Status {
        value: HelperStatus,
    },
    /// The record written by the requested run, without its evidence.
    Qualified {
        sha256: String,
        record: Box<QualificationRecord>,
    },
    Error {
        code: i32,
        message: String,
    },
}

/// Operator diagnostics. No credentials, workload inputs or privileged evidence.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperStatus {
    pub version: String,
    pub account_capacity: usize,
    pub reserved_accounts: usize,
    /// None while qualification is pending. A recorded pass can become stale;
    /// launches still validate the current host inputs independently.
    pub qualification: Option<QualificationResult>,
    pub qualification_finished_at: Option<u64>,
}

/// Client which authenticates root on every new local connection.
pub struct HelperClient {
    socket: PathBuf,
}
impl HelperClient {
    #[must_use]
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }
    async fn request(&self, request: Request) -> Result<Response, Status> {
        self.request_within(request, OPERATION_TIMEOUT).await
    }
    async fn request_within(&self, request: Request, limit: Duration) -> Result<Response, Status> {
        tokio::time::timeout(limit, async {
            let mut stream = UnixStream::connect(&self.socket).await.map_err(|error| {
                Status::unavailable(format!(
                    "{CONNECT_FAILURE} at {}: {error}",
                    self.socket.display()
                ))
            })?;
            authenticate_peer(&stream, 0)?;
            write_frame(&mut stream, &request).await?;
            match read_frame_with_timeout(&mut stream, limit).await? {
                Response::Error { code, message } => {
                    Err(Status::new(tonic::Code::from_i32(code), message))
                }
                response => Ok(response),
            }
        })
        .await
        .map_err(|_| Status::deadline_exceeded("root helper operation timed out"))?
    }
    async fn launch(&self, request: Request) -> Result<HostInstance, Status> {
        match self.request(request).await? {
            Response::Instance { value: Some(value) } => value.try_into(),
            _ => Err(Status::data_loss("helper omitted launch ownership")),
        }
    }
    async fn change(&self, request: Request) -> Result<(), Status> {
        match self.request(request).await? {
            Response::Done => Ok(()),
            _ => Err(Status::data_loss("unexpected helper response")),
        }
    }

    /// Run host qualification and return the record digest and summary.
    ///
    /// A failed qualification is a successful call; inspect `record.result`.
    ///
    /// # Errors
    /// Fails if the helper is unreachable or cannot write a record.
    pub async fn qualify(&self) -> Result<(String, QualificationRecord), Status> {
        // A run includes the cleanup rehearsal and, after install, the first
        // LaunchServices seed; it is bounded inside the helper.
        match self
            .request_within(Request::Qualify, 4 * OPERATION_TIMEOUT)
            .await?
        {
            Response::Qualified { sha256, record } => Ok((sha256, *record)),
            _ => Err(Status::data_loss(
                "unexpected helper qualification response",
            )),
        }
    }

    /// Read helper state without requalifying the host or allocating an account.
    ///
    /// # Errors
    /// Fails if the helper is unreachable or does not support status requests.
    pub async fn status(&self) -> Result<HelperStatus, Status> {
        match self.request(Request::Status).await? {
            Response::Status { value } => Ok(value),
            _ => Err(Status::data_loss("unexpected helper status response")),
        }
    }
}

/// Print the installed helper's current status as JSON without changing it.
///
/// # Errors
/// Returns connection, protocol or encoding failures.
pub fn request_host_status() -> Result<(), Status> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Status::internal("build status client runtime"))?;
    let client = HelperClient::new(PathBuf::from(CONTROL_SOCKET));
    let status = runtime.block_on(client.status())?;
    println!(
        "{}",
        serde_json::to_string(&status).map_err(|_| Status::internal("encode helper status"))?
    );
    Ok(())
}

/// Ask the installed helper to qualify this host, as the operator, and print
/// the result. This adds no authority: the operator already controls launches.
///
/// # Errors
/// Returns the failed stage and reason, or why the helper was unreachable.
pub fn request_host_qualification() -> Result<(), Status> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Status::internal("build qualification client runtime"))?;
    let client = HelperClient::new(PathBuf::from(CONTROL_SOCKET));
    // A LaunchDaemon that was just installed or restarted refuses connections
    // until it listens. A helper that is not installed is reported after the wait.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let (sha256, record) = runtime.block_on(async {
        loop {
            match client.qualify().await {
                Err(error)
                    if error.code() == tonic::Code::Unavailable
                        && error.message().starts_with(CONNECT_FAILURE)
                        && std::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                result => break result,
            }
        }
    })?;
    let inputs = &record.inputs;
    // A run that fails before it records the host has no platform to report.
    if !inputs.os_build.is_empty() {
        println!(
            "macOS {} ({}, {}), boot session {}",
            inputs.os_product_version,
            inputs.os_build,
            inputs.architecture,
            inputs.boot_session_uuid
        );
    }
    println!(
        "record sha256 {sha256}, took {} ms",
        record.finished_at.saturating_sub(record.started_at)
    );
    match record.result {
        QualificationResult::Passed => {
            println!("host qualification passed");
            Ok(())
        }
        QualificationResult::Failed { stage, message } => Err(Status::failed_precondition(
            format!("host qualification failed at {stage}: {message}"),
        )),
    }
}
#[async_trait]
impl HostRuntime for HelperClient {
    async fn provision(&self, request: HostLaunchRequest) -> Result<HostInstance, Status> {
        self.launch(Request::Provision(request)).await
    }
    async fn start(&self, request: HostLaunchRequest) -> Result<HostInstance, Status> {
        self.launch(Request::Start(request)).await
    }
    async fn stop(&self, target: HostTarget) -> Result<(), Status> {
        self.change(Request::Stop(target)).await
    }
    async fn delete(&self, target: HostTarget) -> Result<(), Status> {
        self.change(Request::Delete(target)).await
    }
    async fn inspect(&self, target: HostTarget) -> Result<Option<HostInstance>, Status> {
        match self.request(Request::Inspect(target)).await? {
            Response::Instance { value } => value.map(TryInto::try_into).transpose(),
            _ => Err(Status::data_loss("unexpected helper observation")),
        }
    }
}

fn authenticate_peer(stream: &UnixStream, expected: u32) -> Result<(), Status> {
    #[cfg(target_os = "macos")]
    {
        let mut uid = 0;
        let mut gid = 0;
        // SAFETY: the live socket and output pointers are valid for getpeereid.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0
            || uid != expected
        {
            return Err(Status::permission_denied("unexpected Unix socket peer"));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (stream, expected);
        Err(Status::unimplemented("App Sandbox helper requires macOS"))
    }
}

#[cfg(target_os = "macos")]
#[link(name = "bsm")]
unsafe extern "C" {
    // Public bsm/libbsm.h accessors accept audit_token_t by value. Do not
    // replace them with assumptions about individual words in the token.
    fn audit_token_to_pid(token: HelperAuditToken) -> libc::pid_t;
    fn audit_token_to_euid(token: HelperAuditToken) -> libc::uid_t;
    fn audit_token_to_egid(token: HelperAuditToken) -> libc::gid_t;
    fn audit_token_to_ruid(token: HelperAuditToken) -> libc::uid_t;
    fn audit_token_to_rgid(token: HelperAuditToken) -> libc::gid_t;
    #[cfg(test)]
    fn audit_token_to_pidversion(token: HelperAuditToken) -> libc::c_int;
}

impl HelperAuditToken {
    /// Preserve the complete opaque kernel token in the fixed proof encoding.
    pub(crate) fn wire_words(&self) -> [u32; 8] {
        self.words
    }

    /// Reconstruct wire bytes without interpreting or authenticating them.
    pub(crate) fn from_wire_words(words: [u32; 8]) -> Self {
        Self { words }
    }

    fn validate_process(&self, process: &ProcessIdentity) -> Result<(), Status> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: the public accessors read a complete audit_token_t by
            // value; even a malformed serialized token contains no pointers.
            let matches = unsafe {
                audit_token_to_pid(*self) > 0
                    && audit_token_to_pid(*self) as u32 == process.pid
                    && audit_token_to_euid(*self) == process.uid
                    && audit_token_to_ruid(*self) == process.uid
                    && audit_token_to_egid(*self) == process.gid
                    && audit_token_to_rgid(*self) == process.gid
            };
            if !matches || process.start_time_micros == 0 {
                return Err(Status::permission_denied(
                    "cleanup helper token and process identity disagree",
                ));
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = process;
            Err(Status::unimplemented("audit token requires macOS"))
        }
    }

    fn validate_peer(&self, peer: Self) -> Result<(), Status> {
        // Equality includes the opaque PID generation and audit session, so a
        // different process with root credentials cannot inherit this claim.
        if *self != peer {
            return Err(Status::permission_denied(
                "cleanup assurance helper audit token changed",
            ));
        }
        Ok(())
    }
}

fn current_audit_token() -> Result<HelperAuditToken, Status> {
    #[cfg(target_os = "macos")]
    {
        // Public mach/task_info.h defines this flavor and its count as the
        // audit_token_t size in natural_t words. libc does not expose it.
        const TASK_AUDIT_TOKEN: libc::task_flavor_t = 15;
        let mut token = HelperAuditToken {
            words: [u32::MAX; 8],
        };
        let expected_count = (std::mem::size_of::<HelperAuditToken>()
            / std::mem::size_of::<libc::natural_t>())
            as libc::mach_msg_type_number_t;
        let mut count = expected_count;
        // Public mach/mach_init.h defines mach_task_self() as this symbol.
        // libc deprecates its binding in favor of mach2, not the Darwin API.
        #[allow(deprecated)]
        // SAFETY: read the task-self port initialized by the Mach runtime.
        let task = unsafe { libc::mach_task_self_ };
        // SAFETY: this is our own task port, and the complete initialized
        // buffer has the size advertised by count. No external task is read.
        if unsafe {
            libc::task_info(
                task,
                TASK_AUDIT_TOKEN,
                token.words.as_mut_ptr().cast(),
                &mut count,
            )
        } != libc::KERN_SUCCESS
            || count != expected_count
        {
            return Err(Status::permission_denied(
                "cannot capture helper audit token",
            ));
        }
        Ok(token)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(Status::unimplemented("audit token requires macOS"))
    }
}

fn socket_peer_audit_token(stream: &UnixStream) -> Result<HelperAuditToken, Status> {
    #[cfg(target_os = "macos")]
    {
        let mut token = HelperAuditToken {
            words: [u32::MAX; 8],
        };
        let mut size = std::mem::size_of_val(&token) as libc::socklen_t;
        // SAFETY: LOCAL_PEERTOKEN writes one public audit_token_t to valid
        // local storage. Reject partial output before accepting its identity.
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                0, // SOL_LOCAL from public sys/un.h.
                libc::LOCAL_PEERTOKEN,
                (&mut token as *mut HelperAuditToken).cast(),
                &mut size,
            )
        } != 0
            || size as usize != std::mem::size_of_val(&token)
        {
            return Err(Status::permission_denied(
                "cannot authenticate assurance socket audit token",
            ));
        }
        Ok(token)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = stream;
        Err(Status::unimplemented("audit token requires macOS"))
    }
}

// Only the root listener uses full BSD records to inspect its unprivileged
// caller. Clients authenticate the root listener through its socket token.
fn socket_peer_identity(stream: &UnixStream) -> Result<ProcessIdentity, Status> {
    #[cfg(target_os = "macos")]
    {
        let mut uid = 0;
        let mut gid = 0;
        let mut pid: libc::pid_t = 0;
        let mut size = std::mem::size_of_val(&pid) as libc::socklen_t;
        // SAFETY: all output pointers refer to initialized local storage. On
        // Darwin SOL_LOCAL is zero and LOCAL_PEERPID returns a pid_t; validate
        // its returned length before using the kernel-reported peer PID.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0
            || unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    0,
                    libc::LOCAL_PEERPID,
                    (&mut pid as *mut libc::pid_t).cast(),
                    &mut size,
                )
            } != 0
            || size as usize != std::mem::size_of_val(&pid)
            || pid <= 0
        {
            return Err(Status::permission_denied(
                "cannot authenticate assurance socket peer",
            ));
        }
        let process = observed_process(pid)?;
        if process.uid != uid || process.gid != gid {
            return Err(Status::permission_denied(
                "assurance peer credentials changed",
            ));
        }
        Ok(process)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = stream;
        Err(Status::unimplemented(
            "App Sandbox assurance requires macOS",
        ))
    }
}

fn verify_assurance_socket(socket: &Path, gid: u32) -> Result<(), Status> {
    use std::os::unix::fs::FileTypeExt;
    check_socket_path(socket)?;
    let parent = socket
        .parent()
        .ok_or_else(|| Status::permission_denied("assurance socket lacks a protected parent"))?;
    crate::account::protected_path(parent, true)?;
    let metadata =
        std::fs::symlink_metadata(socket).map_err(io_status("inspect assurance socket"))?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != 0
        || metadata.gid() != gid
        || metadata.mode() & 0o7777 != 0o660
    {
        return Err(Status::permission_denied(
            "assurance socket ownership is invalid",
        ));
    }
    Ok(())
}

fn bind_assurance_socket(
    socket: &Path,
    gid: u32,
) -> Result<std::os::unix::net::UnixListener, Status> {
    let parent = socket
        .parent()
        .ok_or_else(|| Status::permission_denied("assurance socket lacks a protected parent"))?;
    crate::account::protected_path(parent, true)?;
    // Each generation has a new protected directory. Never unlink or replace
    // a previous socket; finding one here means generation creation is stale.
    let listener = std::os::unix::net::UnixListener::bind(socket)
        .map_err(io_status("bind cleanup assurance socket"))?;
    let path = std::ffi::CString::new(socket.as_os_str().as_encoded_bytes())
        .map_err(|_| Status::invalid_argument("invalid assurance socket path"))?;
    // SAFETY: root owns this newly bound socket and its immutable parent.
    if unsafe { libc::chown(path.as_ptr(), 0, gid) } != 0 {
        return Err(io_status("assign assurance socket")(
            std::io::Error::last_os_error(),
        ));
    }
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))
        .map_err(io_status("restrict assurance socket"))?;
    listener
        .set_nonblocking(true)
        .map_err(io_status("prepare assurance listener"))?;
    verify_assurance_socket(socket, gid)?;
    Ok(listener)
}

async fn read_frame<T: serde::de::DeserializeOwned>(stream: &mut UnixStream) -> Result<T, Status> {
    read_frame_with_timeout(stream, IO_TIMEOUT).await
}
async fn read_frame_with_timeout<T: serde::de::DeserializeOwned>(
    stream: &mut UnixStream,
    timeout: Duration,
) -> Result<T, Status> {
    tokio::time::timeout(timeout, async {
        let size = stream
            .read_u32()
            .await
            .map_err(|_| Status::unavailable("read helper frame size"))?
            as usize;
        if size == 0 || size > MAX_FRAME {
            return Err(Status::resource_exhausted("helper frame size out of range"));
        }
        let mut bytes = vec![0; size];
        stream
            .read_exact(&mut bytes)
            .await
            .map_err(|_| Status::unavailable("read helper frame"))?;
        serde_json::from_slice(&bytes).map_err(|_| Status::invalid_argument("invalid helper frame"))
    })
    .await
    .map_err(|_| Status::deadline_exceeded("helper frame read timed out"))?
}
async fn write_frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<(), Status> {
    let bytes = serde_json::to_vec(value).map_err(|_| Status::internal("encode helper frame"))?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(Status::resource_exhausted("helper frame exceeds limit"));
    }
    tokio::time::timeout(IO_TIMEOUT, async {
        stream
            .write_u32(bytes.len() as u32)
            .await
            .map_err(|_| Status::unavailable("write helper frame size"))?;
        stream
            .write_all(&bytes)
            .await
            .map_err(|_| Status::unavailable("write helper frame"))
    })
    .await
    .map_err(|_| Status::deadline_exceeded("helper frame write timed out"))?
}

/// Installed artifact whose digest is pinned in root-owned configuration.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedArtifact {
    pub path: PathBuf,
    pub sha256: String,
}

/// Root-owned configuration prepared during installation.
///
/// Changing these paths or hashes requires root. No request can replace them.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperConfig {
    pub version: u32,
    pub operator_uid: u32,
    pub socket: PathBuf,
    pub state_root: PathBuf,
    pub home_root: PathBuf,
    pub helper: TrustedArtifact,
    pub supervisor: TrustedArtifact,
    pub preflight_control: TrustedArtifact,
    pub runner: TrustedArtifact,
    pub inherit_helper: TrustedArtifact,
    pub assurance: NativeAssuranceHashes,
    pub runner_bundle: PathBuf,
    pub endpoint: String,
    pub tls_server_name: String,
    pub tls_ca: TrustedArtifact,
    pub tls_cert: TrustedArtifact,
    pub tls_key: TrustedArtifact,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    AccountPending,
    Stopped,
    Testing,
    Launching,
    Running,
    Quarantined,
    Retired,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    version: u32,
    sandbox_id: String,
    runtime_identity: String,
    account: crate::account::AccountLease,
    phase: Phase,
    generation: String,
    generations: BTreeSet<String>,
    // Credential epoch of the launch that consumed `generation`. The gateway
    // restarts a stopped sandbox with the same generation and a higher epoch. Zero in leases written before epochs were tracked.
    #[serde(default)]
    launch_epoch: u64,
    // The supervisor of `generation` passed the cleanup assurance challenge
    // and then reported that its gateway session started.
    #[serde(default)]
    attached: bool,
    // This fingerprint excludes bearer bytes, which are never persisted.
    request_digest: String,
    descriptor: Option<NativeDescriptor>,
    test_nonce: Option<String>,
    cleanup: Option<HelperCleanupConfig>,
}

/// Decode a lease file, reading `version` first so a newer format fails with
/// its version instead of an unknown-field error.
fn decode_lease(path: &Path, bytes: &[u8]) -> Result<Lease, Status> {
    #[derive(Deserialize)]
    struct Versioned {
        version: u32,
    }
    let path = path.display();
    let version = serde_json::from_slice::<Versioned>(bytes)
        .map_err(|error| Status::data_loss(format!("lease {path} has no format version: {error}")))?
        .version;
    if version > LEASE_VERSION {
        return Err(Status::data_loss(format!(
            "lease {path} has format v{version}; this helper reads up to v{LEASE_VERSION}; \
             restore the archived installation or upgrade the helper"
        )));
    }
    if version == 0 {
        return Err(Status::data_loss(format!(
            "lease {path} has unsupported format v0"
        )));
    }
    let mut lease: Lease = serde_json::from_slice(bytes)
        .map_err(|error| Status::data_loss(format!("lease {path} is invalid: {error}")))?;
    lease.version = LEASE_VERSION;
    Ok(lease)
}

/// Whether Delete may try to retire `lease` on proof that its account is
/// already gone, without the Stop that needs a verified account.
///
/// Delete persists Quarantined before it removes the account, so a helper
/// that stops between the removal and the Retired record leaves exactly this
/// state, whether or not the sandbox ever launched. The launch history is
/// not a gate: `verify_completed_removal` proves the records absent, no
/// process of the UID left and the launch domain revoked for any lease.
fn completed_removal_candidate(lease: &Lease, has_live_launcher: bool) -> bool {
    lease.phase == Phase::Quarantined && !has_live_launcher
}

fn verify_completed_removal(
    mut account_absent: impl FnMut() -> Result<bool, Status>,
    mut domain_state: impl FnMut() -> Result<UserDomainState, Status>,
    revoke_domain: impl FnOnce() -> Result<(), Status>,
) -> Result<bool, Status> {
    if !account_absent()? {
        return Ok(false);
    }
    if domain_state()? == UserDomainState::Present {
        // A surviving launchd domain can admit work after directory deletion.
        // Recheck the complete account/process proof immediately before the
        // fenced revocation; an unknown observation never permits bootout.
        if !account_absent()? {
            return Err(Status::failed_precondition(
                "account removal changed before domain revocation",
            ));
        }
        revoke_domain()?;
        if domain_state()? != UserDomainState::Absent {
            return Err(Status::failed_precondition(
                "dedicated user bootstrap domain remains present after revocation",
            ));
        }
    }
    if !account_absent()? {
        return Err(Status::failed_precondition(
            "account removal changed during recovery",
        ));
    }
    // Admission remains independently absent after the repeated complete
    // directory/process observation. No missing account implies this fact.
    if domain_state()? != UserDomainState::Absent {
        return Err(Status::failed_precondition(
            "dedicated user bootstrap domain became present during recovery",
        ));
    }
    Ok(true)
}

fn persist_completed_removal(
    proven: bool,
    persist_retired: impl FnOnce() -> Result<(), Status>,
) -> Result<bool, Status> {
    if proven {
        persist_retired()?;
    }
    Ok(proven)
}

fn complete_delete_request(
    recovered: Result<bool, Status>,
    ordinary_delete: impl FnOnce() -> Result<(), Status>,
) -> Result<Response, Status> {
    if !recovered? {
        ordinary_delete()?;
    }
    Ok(Response::Done)
}

/// Exact persisted generation that a cleanup operation is allowed to revoke.
#[derive(Clone, Debug)]
pub(crate) struct CleanupAuthority {
    pub sandbox_id: String,
    pub generation: String,
    pub test_nonce: Option<String>,
}
impl CleanupAuthority {
    fn for_lease(lease: &Lease) -> Self {
        Self {
            sandbox_id: lease.sandbox_id.clone(),
            generation: lease.generation.clone(),
            test_nonce: lease.test_nonce.clone(),
        }
    }
    fn validate(&self, lease: &Lease) -> Result<(), Status> {
        if self.sandbox_id != lease.sandbox_id
            || self.generation != lease.generation
            || self.test_nonce != lease.test_nonce
        {
            return Err(Status::permission_denied(
                "cleanup authority names a different generation",
            ));
        }
        Ok(())
    }
}

/// An exclusive lease-operation lock shared only with trusted root workers.
///
/// Closing the last inherited descriptor releases the lock. Never explicitly
/// unlock it: flock ownership belongs to the shared open-file description, so
/// LOCK_UN in one worker would revoke every other actor's generation fence.
pub(crate) struct LeaseFence {
    file: File,
    sandbox_id: String,
}

fn lease_fence_path(config: &HelperConfig, sandbox_id: &str) -> Result<PathBuf, Status> {
    if !logical_name(sandbox_id) {
        return Err(Status::invalid_argument("invalid lease fence identifier"));
    }
    Ok(config
        .state_root
        .join("leases")
        .join(format!("{sandbox_id}.lock")))
}

fn lock_fence_file(file: &File) -> Result<(), Status> {
    // SAFETY: file is a live owned regular-file descriptor. Nonblocking failure
    // retains the old generation's exclusion instead of waiting past cleanup.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Status::failed_precondition(
            "a previous root lease actor still owns the generation fence",
        ));
    }
    Ok(())
}

/// Lock the fence for a new operation of this helper.
///
/// A child that another helper thread forked holds a copy of every descriptor
/// of this process until its exec closes them. That includes the fence of the
/// operation that just ended for this sandbox, and the copy keeps the lock.
/// The window lasts milliseconds, so wait for it before concluding that a
/// root worker of an older generation still owns the fence.
fn lock_new_fence_file(file: &File, wait: Duration) -> Result<(), Status> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match lock_fence_file(file) {
            Err(_) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

impl LeaseFence {
    fn acquire(config: &HelperConfig, sandbox_id: &str, wait: Duration) -> Result<Self, Status> {
        let path = lease_fence_path(config, sandbox_id)?;
        crate::account::protected_path(
            path.parent()
                .ok_or_else(|| Status::internal("lease fence has no parent"))?,
            true,
        )?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(io_status("open lease generation fence"))?;
        let fence = Self {
            file,
            sandbox_id: sandbox_id.to_owned(),
        };
        fence.matches_installed(config, sandbox_id)?;
        lock_new_fence_file(&fence.file, wait)?;
        Ok(fence)
    }

    fn inherited(config: &HelperConfig, sandbox_id: &str) -> Result<Self, Status> {
        // SAFETY: F_GETFD checks the fixed inherited descriptor before taking
        // ownership. Hidden workers run before threads and adopt it only once.
        if unsafe { libc::fcntl(6, libc::F_GETFD) } < 0 {
            return Err(Status::permission_denied(
                "root worker lacks a generation fence",
            ));
        }
        // SAFETY: descriptor6 is transferred once into this root worker's guard.
        let file = unsafe { File::from_raw_fd(6) };
        // SAFETY: further execs may inherit the fence only through explicit
        // inherit_lease_fence calls, never accidental descriptor propagation.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io_status("protect inherited generation fence")(
                std::io::Error::last_os_error(),
            ));
        }
        let fence = Self {
            file,
            sandbox_id: sandbox_id.to_owned(),
        };
        fence.validate(config, sandbox_id)?;
        Ok(fence)
    }

    fn validate(&self, config: &HelperConfig, sandbox_id: &str) -> Result<(), Status> {
        self.matches_installed(config, sandbox_id)?;
        lock_fence_file(&self.file)
    }

    /// Check that the held descriptor is the protected fence of `sandbox_id`.
    fn matches_installed(&self, config: &HelperConfig, sandbox_id: &str) -> Result<(), Status> {
        let path = lease_fence_path(config, sandbox_id)?;
        crate::account::protected_path(&path, false)?;
        let held = self
            .file
            .metadata()
            .map_err(io_status("inspect held generation fence"))?;
        let installed = std::fs::symlink_metadata(path)
            .map_err(io_status("inspect installed generation fence"))?;
        if self.sandbox_id != sandbox_id
            || !held.is_file()
            || held.uid() != 0
            || held.mode() & 0o7777 != 0o600
            || held.nlink() != 1
            || held.dev() != installed.dev()
            || held.ino() != installed.ino()
        {
            return Err(Status::permission_denied(
                "generation fence does not match its protected lease inode",
            ));
        }
        Ok(())
    }
}

pub(crate) fn inherit_lease_fence(command: &mut Command, fence: &LeaseFence) -> Result<(), Status> {
    let file = duplicate_high(&fence.file)?;
    // SAFETY: dup2 is async-signal-safe; the duplicated source is above fd6 and
    // owned by the pre_exec closure until spawn_launch_command drops Command.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(file.as_raw_fd(), 6) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}
struct LiveProcess {
    child: Child,
    _liveness: File,
    _proxy_listener: Option<std::net::TcpListener>,
    supervisor: ProcessIdentity,
    cleanup: HelperCleanupConfig,
    /// The host qualification's receipt, which `cleanup.receipt_sha256` names.
    receipt: CleanupReceipt,
    nonces: BTreeSet<String>,
    pending_assurance: Option<PendingAssurance>,
    /// A qualification launch's report, taken once by the qualification run.
    report: Option<tokio::sync::oneshot::Receiver<QualificationReport>>,
    _assurance_cancel: tokio::sync::oneshot::Sender<()>,
}
struct PendingAssurance {
    listener: std::os::unix::net::UnixListener,
    cancel: tokio::sync::oneshot::Receiver<()>,
    sandbox_id: String,
    generation: String,
    report: Option<tokio::sync::oneshot::Sender<QualificationReport>>,
}
struct Engine {
    config: HelperConfig,
    leases: BTreeMap<String, Lease>,
    live: BTreeMap<String, LiveProcess>,
    // Retain root socket credentials through failed cleanup and quarantine.
    proxy_reservations: BTreeMap<String, std::net::TcpListener>,
    last_recovery_attempt: std::time::Instant,
    // A flock on this root-owned descriptor excludes another helper daemon.
    _ownership: Arc<File>,
    reserved_uids: Arc<std::sync::Mutex<BTreeSet<u32>>>,
    operation_fence: Option<LeaseFence>,
}

// The registry mutex protects routing only. Every operation and monitor for
// one sandbox uses its own slot; another sandbox's slow launch cannot hold it.
struct LeaseSlot<T> {
    state: std::sync::Mutex<T>,
    monitoring: AtomicBool,
}
impl<T> LeaseSlot<T> {
    fn new(state: T) -> Self {
        Self {
            state: std::sync::Mutex::new(state),
            monitoring: AtomicBool::new(false),
        }
    }
}
struct LeaseScheduler<T> {
    slots: std::sync::Mutex<BTreeMap<String, Arc<LeaseSlot<T>>>>,
}
impl<T> LeaseScheduler<T> {
    fn get(&self, id: &str) -> Result<Option<Arc<LeaseSlot<T>>>, Status> {
        Ok(self
            .slots
            .lock()
            .map_err(|_| Status::internal("lease registry poisoned"))?
            .get(id)
            .cloned())
    }

    fn get_or_insert(
        &self,
        id: &str,
        create: impl FnOnce() -> T,
    ) -> Result<Arc<LeaseSlot<T>>, Status> {
        if !logical_name(id) {
            return Err(Status::invalid_argument(
                "invalid scheduled lease identifier",
            ));
        }
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| Status::internal("lease registry poisoned"))?;
        if let Some(slot) = slots.get(id) {
            return Ok(slot.clone());
        }
        if slots.len() >= MAX_LEASE_SLOTS {
            return Err(Status::resource_exhausted(
                "lease registry capacity exhausted; restart the helper to drop the slots of \
                 creates that failed",
            ));
        }
        let slot = Arc::new(LeaseSlot::new(create()));
        slots.insert(id.to_owned(), slot.clone());
        Ok(slot)
    }

    fn snapshot(&self) -> Result<Vec<Arc<LeaseSlot<T>>>, Status> {
        Ok(self
            .slots
            .lock()
            .map_err(|_| Status::internal("lease registry poisoned"))?
            .values()
            .cloned()
            .collect())
    }
}

async fn run_lease_operation<T: Send + 'static, R: Send + 'static>(
    slot: Arc<LeaseSlot<T>>,
    operation: impl FnOnce(&mut T) -> Result<R, Status> + Send + 'static,
) -> Result<R, Status> {
    tokio::task::spawn_blocking(move || {
        let mut state = slot
            .state
            .lock()
            .map_err(|_| Status::internal("lease state poisoned"))?;
        operation(&mut state)
    })
    .await
    .map_err(|_| Status::internal("lease operation task failed"))?
}

fn schedule_lease_monitor<T: Send + 'static>(
    slot: Arc<LeaseSlot<T>>,
    monitor: impl FnOnce(&mut T) -> Result<(), Status> + Send + 'static,
) {
    // At most one queued/running monitor per lease. A busy lease is skipped;
    // each other lease receives its own worker and can revoke independently.
    if slot.monitoring.swap(true, Ordering::AcqRel) {
        return;
    }
    tokio::spawn(async move {
        let target = slot.clone();
        let result = tokio::task::spawn_blocking(move || match target.state.try_lock() {
            Ok(mut state) => monitor(&mut state),
            Err(std::sync::TryLockError::WouldBlock) => Ok(()),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                Err(Status::internal("lease state poisoned"))
            }
        })
        .await;
        slot.monitoring.store(false, Ordering::Release);
        if !matches!(result, Ok(Ok(()))) {
            tracing::error!("lease monitor could not complete cleanup; lease remains unavailable");
        }
    });
}

struct EngineRegistry {
    config: HelperConfig,
    ownership: Arc<File>,
    reserved_uids: Arc<std::sync::Mutex<BTreeSet<u32>>>,
    scheduler: LeaseScheduler<Engine>,
    /// `None` while a qualification runs or before the first one finishes.
    qualification: tokio::sync::watch::Sender<Option<Arc<Qualified>>>,
    qualifying: std::sync::Mutex<bool>,
}
impl EngineRegistry {
    fn from_engine(engine: Engine) -> Self {
        let mut slots = BTreeMap::new();
        for (id, lease) in engine.leases {
            slots.insert(
                id.clone(),
                Arc::new(LeaseSlot::new(Engine {
                    config: engine.config.clone(),
                    leases: BTreeMap::from([(id, lease)]),
                    live: BTreeMap::new(),
                    proxy_reservations: BTreeMap::new(),
                    last_recovery_attempt: std::time::Instant::now(),
                    _ownership: engine._ownership.clone(),
                    reserved_uids: engine.reserved_uids.clone(),
                    operation_fence: None,
                })),
            );
        }
        Self {
            config: engine.config,
            ownership: engine._ownership,
            reserved_uids: engine.reserved_uids,
            scheduler: LeaseScheduler {
                slots: std::sync::Mutex::new(slots),
            },
            qualification: tokio::sync::watch::Sender::new(None),
            qualifying: std::sync::Mutex::new(false),
        }
    }

    fn slot(&self, id: &str) -> Result<Arc<LeaseSlot<Engine>>, Status> {
        self.scheduler.get_or_insert(id, || Engine {
            config: self.config.clone(),
            leases: BTreeMap::new(),
            live: BTreeMap::new(),
            proxy_reservations: BTreeMap::new(),
            last_recovery_attempt: std::time::Instant::now(),
            _ownership: self.ownership.clone(),
            reserved_uids: self.reserved_uids.clone(),
            operation_fence: None,
        })
    }
}

fn io_status(operation: &'static str) -> impl FnOnce(std::io::Error) -> Status {
    move |error| Status::internal(format!("{operation}: {error}"))
}
fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn logical_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

// A successful retry observes the existing generation. It never grants a new
// launch, including when the original process already exited successfully.
fn generation_is_retry(
    lease: &Lease,
    generation: &str,
    epoch: u64,
    digest: &str,
) -> Result<bool, Status> {
    if matches!(
        lease.phase,
        Phase::Quarantined
            | Phase::AccountPending
            | Phase::Retired
            | Phase::Launching
            | Phase::Testing
    ) {
        return Err(Status::failed_precondition(
            "account lease is quarantined or retired",
        ));
    }
    if lease.generations.contains(generation) {
        if lease.generation == generation && lease.request_digest == digest {
            if lease.launch_epoch == epoch {
                return Ok(true);
            }
            // Only a stopped lease may relaunch its current generation, and
            // only for a strictly newer credential epoch.
            if epoch > lease.launch_epoch && lease.phase == Phase::Stopped {
                return Ok(false);
            }
        }
        return Err(Status::already_exists(
            "native generation was already consumed",
        ));
    }
    if epoch <= lease.launch_epoch {
        return Err(Status::failed_precondition(
            "new runtime generation requires a newer credential epoch",
        ));
    }
    Ok(false)
}
/// Fail Provision clearly once every dedicated UID has been used. Retired UIDs
/// are never reused, so this is a lifetime limit of the installation.
fn provision_capacity(reserved: &BTreeSet<u32>) -> Result<(), Status> {
    let capacity = (uid::MIN_DEDICATED_ID..=uid::MAX_DEDICATED_ID).count();
    if reserved.len() >= capacity {
        return Err(Status::resource_exhausted(format!(
            "all {capacity} dedicated accounts (UIDs {}-{}) are leased or retired; retired \
             accounts are never reused, see docs/operations.md on the account lifetime limit",
            uid::MIN_DEDICATED_ID,
            uid::MAX_DEDICATED_ID
        )));
    }
    Ok(())
}

fn require_root() -> Result<(), Status> {
    // SAFETY: getuid/geteuid have no pointer arguments or side effects.
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
        return Err(Status::permission_denied(
            "helper requires real and effective root",
        ));
    }
    #[cfg(not(target_os = "macos"))]
    return Err(Status::unimplemented("App Sandbox requires macOS"));
    #[cfg(target_os = "macos")]
    Ok(())
}

fn authenticate_system_taskgated() -> Result<(), Status> {
    require_root()?;
    // SAFETY: getuid and getppid have no arguments or side effects.
    require_launch_daemon(unsafe { libc::getuid() }, unsafe { libc::getppid() })?;
    crate::descriptor::NativePlatform::current()
        .and_then(|platform| platform.validate())
        .map_err(|error| Status::failed_precondition(error.to_string()))?;
    let contract = crate::descriptor::NativeTaskgatedContract::pinned();
    contract
        .validate()
        .map_err(|_| Status::failed_precondition("invalid native signing-service contract"))?;
    #[cfg(target_os = "macos")]
    {
        system_taskgated::authenticate(&contract)
    }
    #[cfg(not(target_os = "macos"))]
    Err(Status::unimplemented(
        "system Taskgated authentication requires macOS",
    ))
}

#[cfg(target_os = "macos")]
mod system_taskgated {
    use super::Status;
    use crate::descriptor::NativeTaskgatedContract;
    use std::ffi::{CString, c_char, c_void};

    type CfRef = *const c_void;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(value: CfRef);
        fn CFGetTypeID(value: CfRef) -> usize;
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: CfRef,
            bytes: *const u8,
            length: isize,
            directory: u8,
        ) -> CfRef;
        fn CFStringCreateWithCString(
            allocator: CfRef,
            bytes: *const c_char,
            encoding: u32,
        ) -> CfRef;
        fn CFDictionaryGetValue(dictionary: CfRef, key: CfRef) -> CfRef;
        fn CFNumberGetTypeID() -> usize;
        fn CFNumberGetValue(number: CfRef, number_type: isize, value: *mut c_void) -> u8;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecStaticCodeCreateWithPath(path: CfRef, flags: u32, code: *mut CfRef) -> i32;
        fn SecRequirementCreateWithString(text: CfRef, flags: u32, requirement: *mut CfRef) -> i32;
        fn SecStaticCodeCheckValidity(code: CfRef, flags: u32, requirement: CfRef) -> i32;
        fn SecCodeCopySigningInformation(code: CfRef, flags: u32, info: *mut CfRef) -> i32;
        static kSecCodeInfoPlatformIdentifier: CfRef;
    }

    unsafe extern "C" {
        fn bootstrap_look_up(bootstrap: u32, name: *const c_char, service: *mut u32) -> i32;
        fn task_get_special_port(task: u32, selector: i32, port: *mut u32) -> i32;
        fn mach_port_type(task: u32, name: u32, kind: *mut u32) -> i32;
        fn mach_port_deallocate(task: u32, name: u32) -> i32;
    }

    struct CfOwned(CfRef);

    impl CfOwned {
        fn new(pointer: CfRef) -> Result<Self, Status> {
            if pointer.is_null() {
                return Err(Status::failed_precondition(
                    "cannot allocate signing-service identity",
                ));
            }
            Ok(Self(pointer))
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            // SAFETY: this wrapper owns exactly one retained, non-null CF object.
            unsafe { CFRelease(self.0) };
        }
    }

    /// Require a valid Apple platform signature that meets `requirement`.
    ///
    /// On a sealed system volume this identifies Apple's own program without
    /// pinning its bytes, so any qualified macOS build passes.
    pub(super) fn verify_apple_program(path: &str, requirement: &str) -> Result<(), Status> {
        let invalid = || {
            Status::permission_denied(format!(
                "{path} is not an Apple platform program meeting \"{requirement}\""
            ))
        };
        let path_bytes = path.as_bytes();
        let requirement_text = CString::new(requirement).map_err(|_| invalid())?;
        // SAFETY: bounded byte slices and the CString remain live for these
        // copying constructors. Null allocator selects the system allocator.
        let url = CfOwned::new(unsafe {
            CFURLCreateFromFileSystemRepresentation(
                std::ptr::null(),
                path_bytes.as_ptr(),
                path_bytes.len() as isize,
                0,
            )
        })?;
        let text = CfOwned::new(unsafe {
            CFStringCreateWithCString(std::ptr::null(), requirement_text.as_ptr(), 0x0800_0100)
        })?;
        let mut code = std::ptr::null();
        let mut compiled = std::ptr::null();
        // SAFETY: object inputs have the API's required types; output storage
        // is valid. Successful calls return uniquely retained CF references.
        if unsafe { SecStaticCodeCreateWithPath(url.0, 0, &mut code) } != 0 {
            return Err(invalid());
        }
        let code = CfOwned::new(code)?;
        if unsafe { SecRequirementCreateWithString(text.0, 0, &mut compiled) } != 0 {
            return Err(invalid());
        }
        let compiled = CfOwned::new(compiled)?;
        // kSecCSNoNetworkAccess and kSecCSStrictValidate are public Security
        // flags. Root validation never fetches signing material over a network.
        if unsafe { SecStaticCodeCheckValidity(code.0, (1 << 29) | (1 << 4), compiled.0) } != 0 {
            return Err(invalid());
        }
        let mut info = std::ptr::null();
        // SAFETY: kSecCSSigningInformation asks for a retained CF dictionary.
        if unsafe { SecCodeCopySigningInformation(code.0, 1 << 1, &mut info) } != 0 {
            return Err(invalid());
        }
        let info = CfOwned::new(info)?;
        // SAFETY: the key is an exported CFString; the returned object stays
        // alive while its owning dictionary is retained. Check its type first.
        let platform = unsafe { CFDictionaryGetValue(info.0, kSecCodeInfoPlatformIdentifier) };
        if platform.is_null() || unsafe { CFGetTypeID(platform) != CFNumberGetTypeID() } {
            return Err(invalid());
        }
        let mut platform_id = 0_i32;
        // SAFETY: kCFNumberSInt32Type writes exactly one initialized i32 slot.
        // The identifier tracks the OS release; only non-platform code has 0.
        if unsafe { CFNumberGetValue(platform, 3, (&raw mut platform_id).cast()) } == 0
            || platform_id == 0
        {
            return Err(invalid());
        }
        Ok(())
    }

    struct SendRight {
        task: u32,
        name: u32,
    }

    impl SendRight {
        fn release(&mut self) -> Result<(), Status> {
            if self.name == 0 || self.name == u32::MAX {
                return Ok(());
            }
            // SAFETY: this object owns one getter/lookup reference in our task.
            if unsafe { mach_port_deallocate(self.task, self.name) } != 0 {
                return Err(Status::failed_precondition(
                    "cannot release signing-service reference",
                ));
            }
            self.name = 0;
            Ok(())
        }
    }

    impl Drop for SendRight {
        fn drop(&mut self) {
            let _ = self.release();
        }
    }

    pub(super) fn authenticate(contract: &NativeTaskgatedContract) -> Result<(), Status> {
        verify_apple_program(&contract.executable_path, &contract.designated_requirement)?;
        let service_name = CString::new(contract.service_name.as_str())
            .map_err(|_| Status::failed_precondition("invalid fixed signing-service name"))?;
        #[allow(deprecated)]
        // SAFETY: Mach initializes this process-local task-self name.
        let task = unsafe { libc::mach_task_self_ };
        let mut bootstrap = SendRight { task, name: 0 };
        let mut bootstrap_after = SendRight { task, name: 0 };
        let mut endpoint = SendRight { task, name: 0 };
        let mut inherited = SendRight { task, name: 0 };
        // The lookup alone is not trusted: a root process orphaned from a
        // sudo shell also has parent PID 1 and keeps the caller's bootstrap,
        // where a user agent could register this name. What authenticates
        // taskgated is the equality below with slot 9, which launchd sets
        // once for every process. Numeric names never enter the launch proof.
        // SAFETY: all calls query our own task and write valid output slots.
        let bootstrap_status = unsafe { task_get_special_port(task, 4, &mut bootstrap.name) };
        let lookup_status = if bootstrap_status == 0 {
            unsafe { bootstrap_look_up(bootstrap.name, service_name.as_ptr(), &mut endpoint.name) }
        } else {
            bootstrap_status
        };
        let bootstrap_after_status =
            unsafe { task_get_special_port(task, 4, &mut bootstrap_after.name) };
        let inherited_status = unsafe { task_get_special_port(task, 9, &mut inherited.name) };
        let mut endpoint_type = 0;
        let mut inherited_type = 0;
        let endpoint_status = unsafe { mach_port_type(task, endpoint.name, &mut endpoint_type) };
        let type_status = unsafe { mach_port_type(task, inherited.name, &mut inherited_type) };
        if lookup_status != 0
            || bootstrap_after_status != 0
            || bootstrap.name == 0
            || bootstrap.name == u32::MAX
            || bootstrap.name != bootstrap_after.name
            || inherited_status != 0
            || endpoint_status != 0
            || type_status != 0
            || !super::taskgated_ports_match(
                endpoint.name,
                endpoint_type,
                inherited.name,
                inherited_type,
            )
        {
            return Err(Status::permission_denied(
                "inherited task-access right is not the system Taskgated endpoint",
            ));
        }
        endpoint.release()?;
        inherited.release()?;
        bootstrap_after.release()?;
        bootstrap.release()?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn system_programs_pass_signature_checks_on_any_qualified_build() -> Result<(), Status> {
            let contract = NativeTaskgatedContract::pinned();
            verify_apple_program(&contract.executable_path, &contract.designated_requirement)?;
            for (path, requirement) in super::super::DOMAIN_OBSERVER_PROGRAMS {
                verify_apple_program(path, requirement)?;
            }
            for (path, requirement) in [
                (
                    "/usr/libexec/taskgated",
                    "identifier com.apple.xpc.launchd and anchor apple",
                ),
                ("/bin/ls", "identifier com.apple.taskgated and anchor apple"),
                ("/nonexistent/taskgated", "anchor apple"),
            ] {
                assert!(verify_apple_program(path, requirement).is_err(), "{path}");
            }
            Ok(())
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn taskgated_ports_match(
    endpoint: u32,
    endpoint_type: u32,
    inherited: u32,
    inherited_type: u32,
) -> bool {
    // MACH_PORT_TYPE_SEND is the public mach/port.h send-right bit. A combined
    // receive/send, send-once, dead, or null name is outside this contract.
    const SEND: u32 = 1 << 16;
    endpoint != 0
        && endpoint != u32::MAX
        && endpoint == inherited
        && endpoint_type == SEND
        && inherited_type == SEND
}

fn open_bounded(path: &Path, maximum: usize) -> Result<(File, std::fs::Metadata), Status> {
    crate::account::protected_path(path, false)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(io_status("open protected file"))?;
    let metadata = file
        .metadata()
        .map_err(io_status("inspect protected file"))?;
    if metadata.uid() != 0
        || metadata.mode() & 0o6022 != 0
        || metadata.nlink() != 1
        || !metadata.is_file()
        || metadata.len() > maximum as u64
    {
        return Err(Status::failed_precondition(format!(
            "{} is not a root-owned, single-link regular file within {maximum} bytes",
            path.display()
        )));
    }
    Ok((file, metadata))
}

fn read_opened(file: &mut File, path: &Path, maximum: usize) -> Result<Vec<u8>, Status> {
    let mut bytes = Vec::new();
    Read::by_ref(file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_status("read protected file"))?;
    if bytes.len() > maximum {
        return Err(Status::resource_exhausted(format!(
            "{} exceeds {maximum} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

fn bounded_file(path: &Path, maximum: usize) -> Result<Vec<u8>, Status> {
    let (mut file, _) = open_bounded(path, maximum)?;
    read_opened(&mut file, path, maximum)
}

/// Metadata that changes whenever a file's bytes can have changed.
///
/// Writing a file updates its `mtime` and `ctime`; replacing it changes `ino`
/// (or `dev`). `ctime` cannot be set from user space: changing it back takes
/// the system clock or raw disk writes, which need root. Installed artifacts
/// are root-owned below root-owned directories, and root on this host is
/// outside the threat model (see docs/security-model.md).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    uid: u32,
    gid: u32,
    mode: u32,
    nlink: u64,
}

impl FileStamp {
    fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.size(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
            nlink: metadata.nlink(),
        }
    }
}

/// Artifact verifications this helper process has already completed.
///
/// An entry lets a later launch skip re-reading a file only while the file's
/// stamp, taken by `fstat` on the descriptor that would be hashed, and the
/// pinned digest are both unchanged. Any difference re-hashes in full and
/// replaces or drops the entry. The cache lives in memory only, so every
/// helper start (boot, upgrade, restart) hashes everything again.
#[derive(Default)]
struct VerificationCache {
    files: BTreeMap<PathBuf, (FileStamp, String)>,
    bundles: BTreeMap<PathBuf, Vec<(PathBuf, FileStamp)>>,
    #[cfg(test)]
    hashes: usize,
}

static VERIFIED_ARTIFACTS: std::sync::Mutex<VerificationCache> =
    std::sync::Mutex::new(VerificationCache {
        files: BTreeMap::new(),
        bundles: BTreeMap::new(),
        #[cfg(test)]
        hashes: 0,
    });

fn verification_cache() -> Result<std::sync::MutexGuard<'static, VerificationCache>, Status> {
    VERIFIED_ARTIFACTS
        .lock()
        .map_err(|_| Status::internal("artifact verification cache poisoned"))
}

/// Check that `file`, opened at `path` with stamp `before`, holds bytes with
/// digest `expected`. Skips the read only on an exact cache hit.
fn verify_opened_artifact(
    cache: &std::sync::Mutex<VerificationCache>,
    path: &Path,
    file: &mut File,
    before: &FileStamp,
    maximum: usize,
    expected: &str,
) -> Result<(), Status> {
    let lock = || {
        cache
            .lock()
            .map_err(|_| Status::internal("artifact verification cache poisoned"))
    };
    if lock()?
        .files
        .get(path)
        .is_some_and(|(stamp, digest)| stamp == before && digest == expected)
    {
        return Ok(());
    }
    let bytes = read_opened(file, path, maximum)?;
    let measured = sha256(&bytes);
    let mut cache = lock()?;
    #[cfg(test)]
    {
        cache.hashes += 1;
    }
    if measured != expected {
        cache.files.remove(path);
        return Err(Status::failed_precondition(format!(
            "{} sha256 is {measured}, expected {expected}",
            path.display()
        )));
    }
    // Cache only bytes that did not change while they were read.
    let after = FileStamp::of(&file.metadata().map_err(io_status("inspect hashed file"))?);
    if after == *before {
        cache
            .files
            .insert(path.to_path_buf(), (after, expected.to_owned()));
    } else {
        cache.files.remove(path);
    }
    Ok(())
}

fn verify_artifact(artifact: &TrustedArtifact, executable: bool) -> Result<(), Status> {
    if artifact.sha256.len() != 64
        || !artifact
            .sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Status::failed_precondition(format!(
            "pinned digest of {} is not lowercase sha256 hex",
            artifact.path.display()
        )));
    }
    let maximum = if executable {
        512 * 1024 * 1024
    } else {
        MAX_FRAME
    };
    let (mut file, metadata) = open_bounded(&artifact.path, maximum)?;
    verify_opened_artifact(
        &VERIFIED_ARTIFACTS,
        &artifact.path,
        &mut file,
        &FileStamp::of(&metadata),
        maximum,
        &artifact.sha256,
    )?;
    if executable
        && std::fs::metadata(&artifact.path)
            .map_err(io_status("inspect executable"))?
            .mode()
            & 0o111
            == 0
    {
        return Err(Status::failed_precondition(format!(
            "{} is not executable",
            artifact.path.display()
        )));
    }
    Ok(())
}

/// Check every member of a bundle and return their sorted stamps.
fn bundle_members(path: &Path) -> Result<Vec<(PathBuf, FileStamp)>, Status> {
    let mut pending = vec![path.to_path_buf()];
    let mut members = Vec::new();
    while let Some(item) = pending.pop() {
        if members.len() >= 1024 {
            return Err(Status::resource_exhausted(
                "runner bundle exceeds file limit",
            ));
        }
        let meta = std::fs::symlink_metadata(&item).map_err(io_status("inspect runner bundle"))?;
        if meta.file_type().is_symlink()
            || meta.uid() != 0
            || meta.mode() & 0o6022 != 0
            || (!meta.is_file() && !meta.is_dir())
        {
            return Err(Status::failed_precondition(format!(
                "unsafe runner bundle member {}",
                item.display()
            )));
        }
        if meta.is_dir() {
            for child in std::fs::read_dir(&item).map_err(io_status("list runner bundle"))? {
                pending.push(child.map_err(io_status("read bundle entry"))?.path());
            }
        } else if meta.nlink() != 1 {
            return Err(Status::failed_precondition(
                "hard-linked runner bundle member",
            ));
        }
        members.push((item, FileStamp::of(&meta)));
    }
    members.sort();
    Ok(members)
}

/// Whether `members` equal the stamps of a bundle whose signature this
/// helper already verified. Directory stamps cover added, removed and renamed
/// members; file stamps cover changed bytes.
fn bundle_already_verified(
    cache: &VerificationCache,
    path: &Path,
    members: &[(PathBuf, FileStamp)],
) -> bool {
    cache
        .bundles
        .get(path)
        .is_some_and(|verified| verified.as_slice() == members)
}

fn verify_bundle(path: &Path) -> Result<(), Status> {
    let members = bundle_members(path)?;
    crate::account::protected_path(path, true)?;
    if bundle_already_verified(&*verification_cache()?, path, &members) {
        return Ok(());
    }
    fixed_command(
        "/usr/bin/codesign",
        &[
            "--verify".into(),
            "--deep".into(),
            "--strict".into(),
            path.as_os_str().to_owned(),
        ],
    )?;
    // Cache the result only for a bundle that did not change during codesign.
    let after = bundle_members(path)?;
    let mut cache = verification_cache()?;
    if after == members {
        cache.bundles.insert(path.to_path_buf(), members);
    } else {
        cache.bundles.remove(path);
    }
    Ok(())
}

impl HelperConfig {
    /// Name the first field of helper.json that this helper does not support.
    fn check_fixed_fields(&self) -> Result<(), Status> {
        let unsupported = |field: &str| {
            Err(Status::failed_precondition(format!(
                "{CONFIG_PATH}: unsupported {field}"
            )))
        };
        if self.version != HELPER_CONFIG_VERSION {
            return unsupported(&format!(
                "version {}, expected {HELPER_CONFIG_VERSION}",
                self.version
            ));
        }
        for (field, supported) in [
            (
                "operator_uid",
                self.operator_uid != 0
                    && !(uid::MIN_DEDICATED_ID..=uid::MAX_DEDICATED_ID)
                        .contains(&self.operator_uid),
            ),
            ("socket", self.socket == Path::new(CONTROL_SOCKET)),
            (
                "state_root",
                self.state_root
                    == Path::new("/Library/Application Support/OpenShellAppSandbox/state"),
            ),
            (
                "home_root",
                self.home_root == Path::new("/private/var/lib/openshell-appsandbox/homes"),
            ),
        ] {
            if !supported {
                return unsupported(field);
            }
        }
        let server_name = gateway_server_name(&self.endpoint).map_err(|error| {
            Status::failed_precondition(format!("{CONFIG_PATH}: endpoint: {}", error.message()))
        })?;
        if server_name != self.tls_server_name {
            return unsupported(&format!(
                "tls_server_name {:?}, expected the endpoint host {server_name:?}",
                self.tls_server_name
            ));
        }
        Ok(())
    }

    fn verify_installed_programs(&self) -> Result<(), Status> {
        let installation = Path::new(INSTALL_ROOT);
        if self.runner_bundle != installation.join("AppSandboxRunner.app")
            || self.runner.path != installation.join(RUNNER_RELATIVE_PATH)
            || self.inherit_helper.path
                != installation.join("AppSandboxRunner.app/Contents/MacOS/helper")
        {
            return Err(Status::failed_precondition(
                "runner installation does not match the fixed artifact layout",
            ));
        }
        for program in [
            &self.helper,
            &self.supervisor,
            &self.preflight_control,
            &self.runner,
            &self.inherit_helper,
        ] {
            verify_artifact(program, true)?;
        }
        self.assurance
            .validate()
            .map_err(|_| Status::failed_precondition("invalid assurance artifact digests"))?;
        // Compare against configuration captured at installation. Rehashing a
        // changed root-owned program must never issue a new trusted identity.
        for (relative_path, digest, executable) in self.assurance.installed_files() {
            verify_artifact(
                &TrustedArtifact {
                    path: installation.join(relative_path),
                    sha256: digest.to_owned(),
                },
                executable,
            )?;
        }
        // Hash pins identify the expected bytes; signature verification also
        // checks the complete signed bundle and its resource manifest.
        verify_bundle(&self.runner_bundle)?;
        verify_bundle(&installation.join("AssuranceHandler.app"))
    }

    /// Read and validate the fixed root-owned installation configuration.
    ///
    /// # Errors
    /// Rejects unsafe paths, mutable installed artifacts, or a different helper
    /// executable. This method performs no account or process mutation.
    pub fn load_installed() -> Result<Self, Status> {
        let config = Self::load_for_worker()?;
        config.verify_installed_programs()?;
        Ok(config)
    }

    /// Load the configuration in a hidden worker the daemon just started.
    ///
    /// The daemon hashed every installed program for this operation, and only
    /// root can change them, so the worker does not hash them again.
    fn load_for_worker() -> Result<Self, Status> {
        require_root()?;
        let bytes = bounded_file(Path::new(CONFIG_PATH), MAX_FRAME)?;
        // helper.json holds paths and digests only; serde errors expose no secret.
        let config: Self = serde_json::from_slice(&bytes).map_err(|error| {
            Status::failed_precondition(format!("{CONFIG_PATH} is invalid: {error}"))
        })?;
        config.check_fixed_fields()?;
        for path in [&config.state_root, &config.home_root, &config.runner_bundle] {
            crate::account::protected_path(path, true)?;
        }
        let socket_parent = config
            .socket
            .parent()
            .ok_or_else(|| Status::failed_precondition("invalid helper socket path"))?;
        crate::account::protected_path(socket_parent, true)?;
        check_socket_path(&config.socket)?;
        for credentials in [&config.tls_ca, &config.tls_cert, &config.tls_key] {
            verify_artifact(credentials, false)?;
        }
        let current = std::env::current_exe().map_err(io_status("resolve helper executable"))?;
        if current != config.helper.path || !config.runner.path.starts_with(&config.runner_bundle) {
            return Err(Status::failed_precondition(
                "helper executable does not match installation",
            ));
        }
        Ok(config)
    }
}

/// Return the TLS server name for an `https://host[:port]` gateway endpoint.
///
/// The supervisor connects to the endpoint exactly as stored, so a path,
/// query, user name or empty port is rejected rather than normalized.
fn gateway_server_name(endpoint: &str) -> Result<String, Status> {
    let invalid = || {
        Status::invalid_argument(format!(
            "gateway endpoint {endpoint:?} is not an https://host[:port] URL"
        ))
    };
    let uri: tonic::transport::Uri = endpoint.parse().map_err(|_| invalid())?;
    let authority = uri.authority().ok_or_else(invalid)?;
    let raw_host = uri.host().ok_or_else(invalid)?;
    // Rebuilding the authority rejects user names, empty or zero ports, and
    // ports outside u16, which `Authority::port` silently drops.
    let canonical = match authority.port_u16() {
        Some(0) => return Err(invalid()),
        Some(port) => format!("{raw_host}:{port}"),
        None => raw_host.to_owned(),
    };
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    if uri.scheme_str() != Some("https")
        || authority.as_str() != canonical
        || endpoint != format!("https://{canonical}")
        || rustls::pki_types::ServerName::try_from(host).is_err()
    {
        return Err(invalid());
    }
    Ok(host.to_owned())
}

/// Whether a gateway host is this machine. Remote gateways are supported, but
/// every supervisor authenticates to one with the helper's client certificate.
fn loopback_host(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Pin the already-installed programs and credentials into root configuration.
///
/// This installer entry point does not start services or create accounts. It
/// refuses to replace an existing configuration, preserving existing leases.
///
/// # Errors
/// Requires root-owned, immutable installation files at the fixed paths, a
/// non-root operator outside the reserved dedicated-account range, and an
/// `https://host[:port]` gateway endpoint.
pub fn configure(operator_uid: u32, gateway_endpoint: &str) -> Result<(), Status> {
    require_root()?;
    if operator_uid == 0 || (uid::MIN_DEDICATED_ID..=uid::MAX_DEDICATED_ID).contains(&operator_uid)
    {
        return Err(Status::invalid_argument("operator UID is not eligible"));
    }
    let tls_server_name = gateway_server_name(gateway_endpoint)?;
    if !loopback_host(&tls_server_name) {
        eprintln!(
            "appsandbox-helper: warning: gateway endpoint {gateway_endpoint} is not loopback; \
             every supervisor authenticates to it with the helper's client certificate"
        );
    }
    let install = Path::new(INSTALL_ROOT);
    let credentials = Path::new("/Library/Application Support/OpenShellAppSandbox/tls");
    let artifact = |path: PathBuf, executable: bool| -> Result<TrustedArtifact, Status> {
        let bytes = bounded_file(
            &path,
            if executable {
                512 * 1024 * 1024
            } else {
                MAX_FRAME
            },
        )?;
        let result = TrustedArtifact {
            path,
            sha256: sha256(&bytes),
        };
        verify_artifact(&result, executable)?;
        Ok(result)
    };
    let config = HelperConfig {
        version: HELPER_CONFIG_VERSION,
        operator_uid,
        socket: PathBuf::from(CONTROL_SOCKET),
        state_root: PathBuf::from("/Library/Application Support/OpenShellAppSandbox/state"),
        home_root: PathBuf::from("/private/var/lib/openshell-appsandbox/homes"),
        helper: artifact(install.join("appsandbox-helper"), true)?,
        supervisor: artifact(install.join("appsandbox-supervisor"), true)?,
        preflight_control: artifact(install.join("appsandbox-preflight-control"), true)?,
        runner: artifact(install.join(RUNNER_RELATIVE_PATH), true)?,
        inherit_helper: artifact(
            install.join("AppSandboxRunner.app/Contents/MacOS/helper"),
            true,
        )?,
        assurance: NativeAssuranceHashes {
            native_probe: artifact(install.join("assurance-probe"), true)?.sha256,
            native_ls: artifact(install.join("assurance-ls"), true)?.sha256,
            native_capabilities: artifact(install.join("assurance-capabilities"), true)?.sha256,
            inherited_probe: artifact(
                install.join("AppSandboxRunner.app/Contents/MacOS/AssuranceProbe"),
                true,
            )?
            .sha256,
            inherited_ls: artifact(
                install.join("AppSandboxRunner.app/Contents/MacOS/AssuranceLS"),
                true,
            )?
            .sha256,
            inherited_capabilities: artifact(
                install.join("AppSandboxRunner.app/Contents/MacOS/AssuranceCapabilities"),
                true,
            )?
            .sha256,
            handler_executable: artifact(
                install.join("AssuranceHandler.app/Contents/MacOS/AssuranceHandler"),
                true,
            )?
            .sha256,
            handler_info_plist: artifact(
                install.join("AssuranceHandler.app/Contents/Info.plist"),
                false,
            )?
            .sha256,
            handler_code_resources: artifact(
                install.join("AssuranceHandler.app/Contents/_CodeSignature/CodeResources"),
                false,
            )?
            .sha256,
        },
        runner_bundle: install.join("AppSandboxRunner.app"),
        endpoint: gateway_endpoint.to_owned(),
        tls_server_name,
        tls_ca: artifact(credentials.join("ca.crt"), false)?,
        tls_cert: artifact(credentials.join("client.crt"), false)?,
        tls_key: artifact(credentials.join("client.key"), false)?,
    };
    config.verify_installed_programs()?;
    let bytes = serde_json::to_vec_pretty(&config)
        .map_err(|_| Status::internal("encode installed configuration"))?;
    write_new(Path::new(CONFIG_PATH), &bytes, 0, 0o600)?;
    HelperConfig::load_installed()?;
    Ok(())
}

// Only fixed system programs or hash-verified helper programs reach this path.
// Child::kill addresses our unreaped child, never a PID recovered from a lease.
pub(crate) fn fixed_command(program: &str, args: &[std::ffi::OsString]) -> Result<Vec<u8>, Status> {
    fixed_command_with_fence(program, args, None)
}

pub(crate) fn fixed_command_with_fence(
    program: &str,
    args: &[std::ffi::OsString],
    fence: Option<&LeaseFence>,
) -> Result<Vec<u8>, Status> {
    crate::account::protected_path(Path::new(program), false)?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(fence) = fence {
        inherit_lease_fence(&mut command, fence)?;
    }
    let mut child = spawn_launch_command(command)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    // Most fixed programs exit within a few milliseconds; polling from 1 ms
    // observes that sooner than a fixed 20 ms tick. The deadline is unchanged.
    let mut backoff = Backoff::new(Duration::from_millis(1), Duration::from_millis(20));
    loop {
        if child
            .try_wait()
            .map_err(io_status("observe trusted program"))?
            .is_some()
        {
            break;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Status::deadline_exceeded(
                "trusted system program timed out",
            ));
        }
        backoff.sleep_until(deadline);
    }
    let output = child
        .wait_with_output()
        .map_err(io_status("read trusted program result"))?;
    if !output.status.success() {
        // Fixed programs and helper modes never print credentials; keep a
        // bounded diagnostic so the failed operation is identifiable.
        let program_name = Path::new(program)
            .file_name()
            .map_or_else(|| program.into(), |name| name.to_string_lossy());
        let operation = args
            .first()
            .map(|arg| arg.to_string_lossy())
            .unwrap_or_default();
        let stderr = String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(1024)]);
        let message = format!(
            "trusted system program failed: {program_name} {operation} ({}): {}",
            output.status,
            stderr.trim()
        );
        tracing::warn!("{message}");
        return Err(Status::failed_precondition(message));
    }
    if output.stdout.len() > 65536 {
        return Err(Status::resource_exhausted(
            "trusted program output exceeds limit",
        ));
    }
    Ok(output.stdout)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UserDomainState {
    Present,
    Absent,
}

#[derive(Clone, Copy)]
enum LaunchctlOperation {
    PrintSystem,
    BootoutUser(DedicatedUid),
}

impl LaunchctlOperation {
    fn arguments(self) -> [String; 2] {
        match self {
            Self::PrintSystem => ["print".into(), "system".into()],
            Self::BootoutUser(uid) => ["bootout".into(), format!("user/{}", uid.get())],
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::PrintSystem => "system query",
            Self::BootoutUser(_) => "user revocation",
        }
    }
}

struct LaunchctlObservation {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[derive(Clone, Copy)]
enum DomainObservationFailure {
    Poll,
    BeforeControl,
    AfterControl,
    ChangedSnapshots,
    Revocation,
}

impl DomainObservationFailure {
    fn status(self, value: &LaunchctlObservation) -> Status {
        self.with_detail(value, "unexpected command result")
    }

    fn with_detail(self, value: &LaunchctlObservation, detail: &'static str) -> Status {
        let reason = match self {
            Self::Poll => "polling system snapshot failed",
            Self::BeforeControl => "initial system snapshot failed",
            Self::AfterControl => "final system snapshot failed",
            Self::ChangedSnapshots => "user presence changed between system snapshots",
            Self::Revocation => "user revocation failed",
        };
        // Command output can contain unrelated launchd data. Fixed labels and
        // bounded numeric fields preserve the failure without exporting it.
        Status::failed_precondition(format!(
            "dedicated domain {reason}: {detail}; exit={}, stdout_bytes={}, stderr_bytes={}",
            value.code,
            value.stdout.len(),
            value.stderr.len()
        ))
    }
}

fn observe_user_domain(
    uid: DedicatedUid,
    operator_uid: u32,
    fence: &LeaseFence,
) -> Result<UserDomainState, Status> {
    // A user-target query can recreate the very domain whose absence matters.
    // The qualified system formatter walks existing children without resolving
    // each UID. Recheck its implementation before trusting either snapshot.
    let (before, after) = system_snapshots(fence)?;
    classify_user_domain(uid, operator_uid, &before, &after)
}

fn system_snapshots(
    fence: &LeaseFence,
) -> Result<(LaunchctlObservation, LaunchctlObservation), Status> {
    qualify_domain_observer()?;
    let before = launchctl_operation(LaunchctlOperation::PrintSystem, fence)?;
    let after = launchctl_operation(LaunchctlOperation::PrintSystem, fence)?;
    qualify_domain_observer()?;
    Ok((before, after))
}

/// launchd and launchctl as Apple ships them; qualification also checks the
/// observer's behavior on each build.
const DOMAIN_OBSERVER_PROGRAMS: [(&str, &str); 2] = [
    (
        "/bin/launchctl",
        "identifier com.apple.xpc.launchctl and anchor apple",
    ),
    (
        "/sbin/launchd",
        "identifier com.apple.xpc.launchd and anchor apple",
    ),
];

fn qualify_domain_observer() -> Result<(), Status> {
    // launchctl text is not an API. The strict parser fails closed on a
    // format change, and qualification checks that a bootstrapped domain
    // appears and a booted-out one disappears on this build.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        for (path, requirement) in DOMAIN_OBSERVER_PROGRAMS {
            system_taskgated::verify_apple_program(path, requirement)?;
        }
        Ok(())
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    Err(Status::failed_precondition(format!(
        "dedicated domain observer runs on {} {}, expected macos aarch64",
        std::env::consts::OS,
        std::env::consts::ARCH
    )))
}

const NO_OPERATOR_DOMAIN: &str = "system snapshot lacks the operator user-domain control";

fn system_snapshot_users(stdout: &[u8], operator_uid: u32) -> Result<BTreeSet<u32>, &'static str> {
    // The client uses a one-MiB print buffer. A result near that ceiling cannot
    // establish completeness even when the helper's larger capture limit holds.
    if stdout.is_empty() || stdout.len() >= MAX_FRAME - 1 {
        return Err("system snapshot is empty or reaches the client limit");
    }
    let text = std::str::from_utf8(stdout).map_err(|_| "system snapshot is not UTF-8")?;
    if text
        .bytes()
        .any(|byte| (byte < b' ' && byte != b'\t' && byte != b'\n') || byte == 0x7f)
    {
        return Err("system snapshot contains unexpected control characters");
    }
    let body = text
        .strip_prefix("system = {\n")
        .and_then(|text| text.strip_suffix("\n}\n"))
        .ok_or("system snapshot framing is incomplete")?;
    let mut depth = 1;
    let mut in_subdomains = false;
    let mut saw_subdomains = false;
    let mut identities = BTreeSet::new();
    let mut domains = BTreeSet::new();
    let mut users = BTreeSet::new();
    for line in body.lines() {
        if line.is_empty() {
            if in_subdomains {
                return Err("system snapshot contains a blank subdomain entry");
            }
            continue;
        }
        let indent = line.bytes().take_while(|byte| *byte == b'\t').count();
        let value = &line[indent..];
        if value == "}" {
            if depth <= 1 || indent + 1 != depth {
                return Err("system snapshot closing block is unbalanced");
            }
            if in_subdomains {
                in_subdomains = false;
            }
            depth -= 1;
            continue;
        }
        if indent < depth {
            return Err("system snapshot field indentation is invalid");
        }
        if in_subdomains {
            let (kind, raw_id) = value
                .split_once('/')
                .ok_or("system snapshot subdomain entry is malformed")?;
            if indent != 2 || !matches!(kind, "user" | "pid" | "gui" | "loginwindow") {
                return Err("system snapshot subdomain kind or indentation is unknown");
            }
            let id = raw_id
                .parse::<u32>()
                .map_err(|_| "system snapshot subdomain identifier is invalid")?;
            if id.to_string() != raw_id || (kind == "pid" && id == 0) {
                return Err("system snapshot subdomain identifier is not canonical");
            }
            if !domains.insert(value) {
                return Err("system snapshot contains a duplicate subdomain");
            }
            if kind == "user" {
                users.insert(id);
            }
            continue;
        }
        if depth == 1
            && let Some((key, actual)) = value.split_once(" = ")
        {
            let expected = match key {
                "type" => Some(("system", 1)),
                "handle" | "creator euid" => Some(("0", 1)),
                // This formatter indents the creator twice without opening
                // another block. Other identity fields use one tab.
                "creator" => Some(("launchd[1]", 2)),
                _ => None,
            };
            if let Some((expected, expected_indent)) = expected {
                if actual != expected || indent != expected_indent {
                    return Err("system snapshot identity field does not match");
                }
                if !identities.insert(key) {
                    return Err("system snapshot contains a duplicate identity field");
                }
            }
        }
        if value.ends_with(" = {") {
            if indent != depth || depth >= 64 {
                return Err("system snapshot opening block is invalid");
            }
            if depth == 1 && value == "subdomains = {" {
                if saw_subdomains {
                    return Err("system snapshot contains duplicate subdomain blocks");
                }
                saw_subdomains = true;
                in_subdomains = true;
            }
            depth += 1;
        } else if value.contains(['{', '}']) {
            return Err("system snapshot contains an unexpected brace");
        }
    }
    if depth != 1 || in_subdomains || !saw_subdomains {
        return Err("system snapshot structure or subdomain block is incomplete");
    }
    if identities.len() != 4 {
        return Err("system snapshot identity is incomplete");
    }
    if !users.contains(&operator_uid) {
        return Err(NO_OPERATOR_DOMAIN);
    }
    Ok(users)
}

/// Wait, up to `OPERATOR_DOMAIN_WAIT`, for the operator's user domain. Any
/// other snapshot result is left for the observer to judge.
fn wait_for_operator_domain(operator_uid: u32, fence: &LeaseFence) -> Result<(), Status> {
    let deadline = std::time::Instant::now() + OPERATOR_DOMAIN_WAIT;
    loop {
        let snapshot = launchctl_operation(LaunchctlOperation::PrintSystem, fence)?;
        let absent =
            system_snapshot_users(&snapshot.stdout, operator_uid) == Err(NO_OPERATOR_DOMAIN);
        if !absent || std::time::Instant::now() >= deadline {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// Observe the domain until it is absent, up to `DOMAIN_REMOVAL_WAIT`, and
/// return the last proven observation.
///
/// Each poll takes one strictly parsed system snapshot. That glance only
/// decides when to look closely: absence counts only when the complete proof
/// (observer signature check, two snapshots, observer check again) agrees,
/// and the proof also decides at the deadline. A glance can therefore make
/// this return sooner, never accept a state the proof rejects.
fn await_user_domain_absent(
    uid: DedicatedUid,
    operator_uid: u32,
    fence: &LeaseFence,
) -> Result<UserDomainState, Status> {
    qualify_domain_observer()?;
    poll_until_absent(
        DOMAIN_REMOVAL_WAIT,
        Backoff::new(Duration::from_millis(25), Duration::from_millis(200)),
        || {
            let snapshot = launchctl_operation(LaunchctlOperation::PrintSystem, fence)?;
            snapshot_user_state(uid, operator_uid, &snapshot, DomainObservationFailure::Poll)
        },
        || {
            let (before, after) = system_snapshots(fence)?;
            let first = snapshot_user_state(
                uid,
                operator_uid,
                &before,
                DomainObservationFailure::BeforeControl,
            )?;
            let last = snapshot_user_state(
                uid,
                operator_uid,
                &after,
                DomainObservationFailure::AfterControl,
            )?;
            removal_pair_state(first, last)
                .ok_or_else(|| DomainObservationFailure::ChangedSnapshots.status(&after))
        },
    )
}

/// Poll `glance` with `backoff` until it reports absence or `wait` expires,
/// then let `prove` decide. A proof of presence before the deadline keeps
/// polling. Errors from either observation end the wait.
fn poll_until_absent(
    wait: Duration,
    mut backoff: Backoff,
    mut glance: impl FnMut() -> Result<UserDomainState, Status>,
    mut prove: impl FnMut() -> Result<UserDomainState, Status>,
) -> Result<UserDomainState, Status> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        let expired = std::time::Instant::now() >= deadline;
        if expired || glance()? == UserDomainState::Absent {
            let proven = prove()?;
            if proven == UserDomainState::Absent || std::time::Instant::now() >= deadline {
                return Ok(proven);
            }
        }
        backoff.sleep_until(deadline);
    }
}

/// During a removal, Present then Absent is the drop itself: still present.
/// Absent then Present means the domain came back, which stays an error.
fn removal_pair_state(first: UserDomainState, last: UserDomainState) -> Option<UserDomainState> {
    match (first, last) {
        (UserDomainState::Present, UserDomainState::Absent) => Some(UserDomainState::Present),
        _ if first == last => Some(first),
        _ => None,
    }
}

fn snapshot_user_state(
    uid: DedicatedUid,
    operator_uid: u32,
    value: &LaunchctlObservation,
    failure: DomainObservationFailure,
) -> Result<UserDomainState, Status> {
    if value.code != 0 || !value.stderr.is_empty() {
        return Err(failure.status(value));
    }
    let users = system_snapshot_users(&value.stdout, operator_uid)
        .map_err(|reason| failure.with_detail(value, reason))?;
    Ok(if users.contains(&uid.get()) {
        UserDomainState::Present
    } else {
        UserDomainState::Absent
    })
}

fn classify_user_domain(
    uid: DedicatedUid,
    operator_uid: u32,
    before: &LaunchctlObservation,
    after: &LaunchctlObservation,
) -> Result<UserDomainState, Status> {
    let first = snapshot_user_state(
        uid,
        operator_uid,
        before,
        DomainObservationFailure::BeforeControl,
    )?;
    let last = snapshot_user_state(
        uid,
        operator_uid,
        after,
        DomainObservationFailure::AfterControl,
    )?;
    if first != last {
        return Err(DomainObservationFailure::ChangedSnapshots.status(after));
    }
    Ok(first)
}

fn revoke_user_domain(uid: DedicatedUid, fence: &LeaseFence) -> Result<(), Status> {
    let result = launchctl_operation(LaunchctlOperation::BootoutUser(uid), fence)?;
    verify_domain_revocation_command(&result)
}

fn verify_domain_revocation_command(result: &LaunchctlObservation) -> Result<(), Status> {
    if result.code != 0 || !result.stdout.is_empty() || !result.stderr.is_empty() {
        return Err(DomainObservationFailure::Revocation.status(result));
    }
    // This proves command completion only. The caller must freshly observe
    // exact domain absence before relying on the removal of admission sources.
    Ok(())
}

fn launchctl_operation(
    operation: LaunchctlOperation,
    fence: &LeaseFence,
) -> Result<LaunchctlObservation, Status> {
    let result = (|| {
        crate::account::protected_path(Path::new("/bin/launchctl"), false)?;
        let mut command = Command::new("/bin/launchctl");
        command
            .args(operation.arguments())
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        inherit_lease_fence(&mut command, fence)?;
        capture_launchctl(spawn_launch_command(command)?, Duration::from_secs(20))
    })();
    result.map_err(|error: Status| {
        let detail: String = error.message().chars().take(256).collect();
        Status::new(
            error.code(),
            format!("dedicated domain {}: {detail}", operation.label()),
        )
    })
}

fn capture_launchctl(mut child: Child, timeout: Duration) -> Result<LaunchctlObservation, Status> {
    // Read both pipes while the owned child runs. Waiting for exit before
    // draining a full print-system response can deadlock the child on stdout.
    let result = (|| {
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| Status::internal("domain observation stdout is missing"))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| Status::internal("domain observation stderr is missing"))?;
        for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
            // SAFETY: both descriptors are owned live pipes. Nonblocking reads
            // let one deadline cover pipe EOF as well as the child's exit.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(io_status("configure domain observation pipe")(
                    std::io::Error::last_os_error(),
                ));
            }
        }
        let deadline = std::time::Instant::now() + timeout;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (mut out_done, mut err_done) = (false, false);
        let mut backoff = Backoff::new(Duration::from_millis(1), Duration::from_millis(10));
        loop {
            if !out_done {
                out_done = drain_launchctl_pipe(&mut stdout, &mut out, deadline)?;
            }
            if !err_done {
                err_done = drain_launchctl_pipe(&mut stderr, &mut err, deadline)?;
            }
            if let Some(status) = child
                .try_wait()
                .map_err(io_status("observe domain query exit"))?
                && out_done
                && err_done
            {
                let code = status.code().ok_or_else(|| {
                    Status::failed_precondition("domain observation terminated by signal")
                })?;
                return Ok(LaunchctlObservation {
                    code,
                    stdout: out,
                    stderr: err,
                });
            }
            if std::time::Instant::now() >= deadline {
                return Err(Status::deadline_exceeded("domain observation timed out"));
            }
            backoff.sleep_until(deadline);
        }
    })();
    if result.is_err() {
        // Only this invocation's unreaped child can be killed. Never signal a
        // PID from a lease or from command output, including on failed probes.
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn drain_launchctl_pipe(
    stream: &mut impl Read,
    bytes: &mut Vec<u8>,
    deadline: std::time::Instant,
) -> Result<bool, Status> {
    let mut chunk = [0_u8; 8192];
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(Status::deadline_exceeded("domain observation timed out"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(size) => {
                if bytes.len() + size > 4 * MAX_FRAME {
                    return Err(Status::resource_exhausted(
                        "domain observation exceeds limit",
                    ));
                }
                bytes.extend_from_slice(&chunk[..size]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(io_status("read domain observation")(error)),
        }
    }
}

fn create_directory(path: &Path, gid: u32, mode: libc::mode_t) -> Result<(), Status> {
    let parent = path
        .parent()
        .ok_or_else(|| Status::failed_precondition("directory has no parent"))?;
    crate::account::protected_path(parent, true)?;
    std::fs::create_dir(path).map_err(io_status("create lease directory"))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(io_status("open lease directory"))?;
    // SAFETY: file is an owned, non-following descriptor to our new directory.
    if unsafe { libc::fchown(file.as_raw_fd(), 0, gid) } != 0
        || unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0
    {
        return Err(io_status("set lease directory ownership")(
            std::io::Error::last_os_error(),
        ));
    }
    file.sync_all().map_err(io_status("sync lease directory"))
}
fn write_new(path: &Path, bytes: &[u8], gid: u32, mode: libc::mode_t) -> Result<(), Status> {
    let parent = path
        .parent()
        .ok_or_else(|| Status::failed_precondition("file has no parent"))?;
    crate::account::protected_path(parent, true)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(io_status("create protected file"))?;
    file.write_all(bytes)
        .map_err(io_status("write protected file"))?;
    // SAFETY: file is newly created in a root-protected parent directory.
    if unsafe { libc::fchown(file.as_raw_fd(), 0, gid) } != 0
        || unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0
    {
        return Err(io_status("set protected file ownership")(
            std::io::Error::last_os_error(),
        ));
    }
    file.sync_all().map_err(io_status("sync protected file"))
}
fn persist(config: &HelperConfig, lease: &Lease) -> Result<(), Status> {
    let bytes = serde_json::to_vec(lease).map_err(|_| Status::internal("encode account lease"))?;
    if bytes.len() > MAX_FRAME {
        return Err(Status::resource_exhausted("account lease exceeds limit"));
    }
    let directory = config.state_root.join("leases");
    let temporary = directory.join(format!(".{}.tmp", Uuid::new_v4()));
    write_new(&temporary, &bytes, 0, 0o600)?;
    let destination = directory.join(format!("{}.json", lease.sandbox_id));
    std::fs::rename(&temporary, destination).map_err(io_status("replace account lease"))?;
    File::open(&directory)
        .and_then(|file| file.sync_all())
        .map_err(io_status("sync lease store"))
}

/// Host facts a qualification measured. Any change requires requalification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualificationInputs {
    pub os_product_version: String,
    pub os_build: String,
    pub architecture: String,
    pub boot_session_uuid: String,
    /// Digest of the helper configuration this daemon loaded.
    pub helper_config_sha256: String,
    pub application_profile_sha256: String,
    pub sbpl_sha256: String,
}

impl QualificationInputs {
    fn measure(config: &HelperConfig) -> Result<Self, Status> {
        let invalid = |error: openshell_isolation_interface::contract::BackendError| {
            Status::failed_precondition(error.to_string())
        };
        let profile = crate::descriptor::NativeProfileIdentity::measure(
            &crate::descriptor::NativeMainEntitlements::strict(),
        )
        .map_err(invalid)?;
        Ok(Self {
            os_product_version: profile.platform.product_version,
            os_build: profile.platform.build_version,
            architecture: profile.platform.architecture,
            boot_session_uuid: crate::descriptor::current_boot_session().map_err(invalid)?,
            helper_config_sha256: sha256(
                &serde_json::to_vec(config)
                    .map_err(|_| Status::internal("encode helper configuration"))?,
            ),
            application_profile_sha256: profile.application_profile_sha256,
            sbpl_sha256: profile.sbpl_sha256,
        })
    }

    fn sha256(&self) -> Result<String, Status> {
        serde_json::to_vec(self)
            .map(|bytes| sha256(&bytes))
            .map_err(|_| Status::internal("encode qualification inputs"))
    }

    fn platform(&self) -> crate::descriptor::NativePlatform {
        crate::descriptor::NativePlatform {
            product_version: self.os_product_version.clone(),
            build_version: self.os_build.clone(),
            architecture: self.architecture.clone(),
        }
    }
}

/// Whether the host passed, or the first stage that failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum QualificationResult {
    Passed,
    Failed { stage: String, message: String },
}

/// `state/qualification.json`: root-owned, mode 0600, replaced atomically.
///
/// It holds no secrets. The full evidence lets a reviewer recheck a passed
/// record offline.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualificationRecord {
    pub version: u32,
    pub inputs: QualificationInputs,
    pub result: QualificationResult,
    pub evidence_sha256: Option<String>,
    pub cleanup_receipt_sha256: Option<String>,
    /// Unix time in milliseconds.
    pub started_at: u64,
    pub finished_at: u64,
    pub evidence: Option<crate::backend::NativePreflightEvidence>,
}

/// The current record and, if it passed, the receipt every launch names.
struct Qualified {
    sha256: String,
    record: QualificationRecord,
    receipt: Option<CleanupReceipt>,
}

/// Stage label and cause of a failed qualification step.
type Staged<T> = Result<T, (&'static str, Status)>;

fn at<T>(stage: &'static str, result: Result<T, Status>) -> Staged<T> {
    result.map_err(|error| (stage, error))
}

fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// What a create does with the current record and the live host inputs.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    Admit,
    Requalify,
    Refuse(String),
}

fn admission(record: &QualificationRecord, live: &QualificationInputs) -> Admission {
    match &record.result {
        QualificationResult::Failed { stage, message } => Admission::Refuse(format!(
            "host qualification failed at {stage}: {message}; fix it and run appsandbox-helper \
             qualify"
        )),
        QualificationResult::Passed if &record.inputs == live => Admission::Admit,
        QualificationResult::Passed => Admission::Requalify,
    }
}

/// Replace the record through `.new` and rename. A `.new` left by a crash is
/// discarded first; readers only ever see a complete record.
fn replace_record(
    path: &Path,
    bytes: &[u8],
    write: impl FnOnce(&Path, &[u8]) -> Result<(), Status>,
) -> Result<(), Status> {
    let mut staged = path.as_os_str().to_owned();
    staged.push(".new");
    let staged = PathBuf::from(staged);
    match std::fs::remove_file(&staged) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_status("discard torn qualification record")(error)),
    }
    write(&staged, bytes)?;
    std::fs::rename(&staged, path).map_err(io_status("replace qualification record"))?;
    File::open(
        path.parent()
            .ok_or_else(|| Status::internal("qualification record has no parent"))?,
    )
    .and_then(|directory| directory.sync_all())
    .map_err(io_status("sync qualification record"))
}

fn write_record(config: &HelperConfig, record: &QualificationRecord) -> Result<String, Status> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|_| Status::internal("encode qualification record"))?;
    if bytes.len() > 2 * MAX_FRAME {
        return Err(Status::resource_exhausted(
            "qualification record exceeds its size limit",
        ));
    }
    replace_record(
        &config.state_root.join(QUALIFICATION_RECORD),
        &bytes,
        |path, bytes| write_new(path, bytes, 0, 0o600),
    )?;
    Ok(sha256(&bytes))
}

/// Refuse the common `sudo` case, which keeps the caller's bootstrap port.
/// The parent PID does not prove the system domain; the taskgated lookup is
/// authenticated by its equality with the inherited slot 9.
fn require_launch_daemon(uid: u32, parent: i32) -> Result<(), Status> {
    if uid != 0 || parent != 1 {
        return Err(Status::failed_precondition(format!(
            "helper runs as UID {uid} with parent PID {parent}; run the helper as the \
             com.nvidia.openshell.appsandbox LaunchDaemon"
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
#[repr(C)]
struct RootVolumeAttributes {
    length: u32,
    capabilities: libc::vol_capabilities_attr_t,
}

#[cfg(target_os = "macos")]
fn validate_sealed_volume(
    filesystem: &libc::statfs,
    attributes: &RootVolumeAttributes,
) -> Result<(), Status> {
    let required_flags = (libc::MNT_ROOTFS | libc::MNT_SNAPSHOT | libc::MNT_RDONLY) as u32;
    let format = libc::VOL_CAPABILITIES_FORMAT;
    if !filesystem
        .f_fstypename
        .starts_with(&b"apfs\0".map(|byte| byte as libc::c_char))
        || !filesystem
            .f_mntonname
            .starts_with(&[b'/' as libc::c_char, 0])
        || filesystem.f_flags & required_flags != required_flags
        || attributes.length as usize != std::mem::size_of::<RootVolumeAttributes>()
        || attributes.capabilities.valid[format] & libc::VOL_CAP_FMT_SEALED == 0
        || attributes.capabilities.capabilities[format] & libc::VOL_CAP_FMT_SEALED == 0
    {
        return Err(Status::failed_precondition(
            "the root volume is not a sealed system snapshot",
        ));
    }
    Ok(())
}

/// Inspect the mounted root itself, rather than diskutil's parent-volume summary.
fn require_sealed_volume() -> Result<(), Status> {
    #[cfg(target_os = "macos")]
    {
        let root = File::open("/").map_err(|error| {
            Status::failed_precondition(format!("cannot open the root volume: {error}"))
        })?;
        // SAFETY: statfs contains only integer fields and arrays; zero is valid.
        let mut filesystem = unsafe { std::mem::zeroed::<libc::statfs>() };
        // SAFETY: the root descriptor stays open and filesystem is writable statfs storage.
        if unsafe { libc::fstatfs(root.as_raw_fd(), &mut filesystem) } != 0 {
            return Err(Status::failed_precondition(format!(
                "cannot inspect the root volume mount: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut requested = libc::attrlist {
            bitmapcount: libc::ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: 0,
            volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_CAPABILITIES,
            dirattr: 0,
            fileattr: 0,
            forkattr: 0,
        };
        let mut attributes = RootVolumeAttributes {
            length: 0,
            capabilities: libc::vol_capabilities_attr_t {
                capabilities: [0; 4],
                valid: [0; 4],
            },
        };
        // SAFETY: both queries use the same live root descriptor. The repr(C)
        // buffer matches the length plus sole requested volume-capabilities record.
        if unsafe {
            libc::fgetattrlist(
                root.as_raw_fd(),
                std::ptr::from_mut(&mut requested).cast(),
                std::ptr::from_mut(&mut attributes).cast(),
                std::mem::size_of::<RootVolumeAttributes>(),
                0,
            )
        } != 0
        {
            return Err(Status::failed_precondition(format!(
                "cannot inspect the root volume capabilities: {}",
                std::io::Error::last_os_error()
            )));
        }
        validate_sealed_volume(&filesystem, &attributes)
    }
    #[cfg(not(target_os = "macos"))]
    Err(Status::failed_precondition(
        "sealed root volume inspection requires macOS",
    ))
}

/// Require full System Integrity Protection, not a custom configuration.
fn require_sip(status: &[u8]) -> Result<(), Status> {
    if status != b"System Integrity Protection status: enabled.\n" {
        return Err(Status::failed_precondition(
            "System Integrity Protection is not fully enabled",
        ));
    }
    Ok(())
}

/// Require the boot policy that admits only sealed system snapshots.
fn require_authenticated_root(status: &[u8]) -> Result<(), Status> {
    if status != b"Authenticated Root status: enabled\n" {
        return Err(Status::failed_precondition(
            "Authenticated Root is not enabled",
        ));
    }
    Ok(())
}

/// Require Full Disk Access. Directory Services refuses to delete a user
/// record for a process without it, which would strand every sandbox account.
/// Opening the TCC database is the same TCC check, attributed to this helper.
fn require_full_disk_access() -> Result<(), Status> {
    match File::open("/Library/Application Support/com.apple.TCC/TCC.db") {
        Ok(_) => Ok(()),
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
            Err(Status::failed_precondition(
                "the helper lacks Full Disk Access, which deleting sandbox accounts needs; \
                 grant it to /Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper \
                 in System Settings > Privacy & Security > Full Disk Access",
            ))
        }
        Err(error) => Err(Status::failed_precondition(format!(
            "cannot check Full Disk Access: {error}"
        ))),
    }
}

/// Host facts that make the signature-only checks as strong as the hash pins
/// they replaced. There is no override.
fn check_host_preconditions(inputs: &QualificationInputs) -> Result<(), Status> {
    inputs
        .platform()
        .validate()
        .map_err(|error| Status::failed_precondition(error.to_string()))?;
    // SAFETY: getuid and getppid have no arguments or side effects.
    require_launch_daemon(unsafe { libc::getuid() }, unsafe { libc::getppid() })?;
    require_sip(&fixed_command("/usr/bin/csrutil", &["status".into()])?)?;
    require_authenticated_root(&fixed_command(
        "/usr/bin/csrutil",
        &["authenticated-root".into(), "status".into()],
    )?)?;
    require_sealed_volume()?;
    require_full_disk_access()
}

/// A qualification starts a fresh launch history. Gateway replay protection
/// does not apply: this lease never serves the gateway.
fn reset_qualification_history(lease: &mut Lease) -> Result<(), Status> {
    if lease.sandbox_id != QUALIFICATION_ID {
        return Err(Status::internal(
            "only the host-qualification lease resets its launch history",
        ));
    }
    lease.generations.clear();
    Ok(())
}

/// The domain observer must see a bootstrapped domain, then its removal.
fn require_domain_control(
    present: UserDomainState,
    removed: UserDomainState,
) -> Result<(), Status> {
    if present != UserDomainState::Present || removed != UserDomainState::Absent {
        return Err(Status::failed_precondition(format!(
            "domain observer saw {present:?} after bootstrap and {removed:?} after bootout, \
             expected Present then Absent"
        )));
    }
    Ok(())
}

/// Which qualification a launch uses.
#[derive(Clone, Copy)]
enum LaunchQualification<'a> {
    /// A qualification launch measuring these inputs.
    Measure(&'a QualificationInputs),
    /// A sandbox launch under this passed record.
    Passed(&'a Qualified, &'a CleanupReceipt),
}

/// Launch credentials for a qualification supervisor. It never contacts the
/// gateway, so the tokens are placeholders that no server accepts.
fn qualification_bundle(generation: &str) -> Result<SupervisorAuthBundle, Status> {
    let invalid = |_| Status::internal("build qualification launch identity");
    let placeholder = || openshell_core::jwt::SecretJwt::parse(QUALIFICATION_ID).map_err(invalid);
    Ok(SupervisorAuthBundle {
        session_id: openshell_core::SandboxSessionId::new(),
        runtime_generation: openshell_core::sandbox_generation::SandboxGenerationId::parse(
            generation,
        )
        .map_err(|_| Status::internal("build qualification generation"))?,
        session_rotation: openshell_core::jwt::SessionRotation::new(1).map_err(invalid)?,
        auth_epoch: openshell_core::jwt::CredentialEpoch::new(1).map_err(invalid)?,
        gateway_token: placeholder()?,
        gateway_expires_at: 0,
        sandbox_token: placeholder()?,
        sandbox_expires_at: 0,
        ssh_host_private_key: None,
        traces_otlp_headers: None,
        ocsf_otlp_headers: None,
        agent_otlp_headers: None,
        otlp_tls: Vec::new(),
        traces_otlp_tls: None,
        ocsf_otlp_tls: None,
        agent_otlp_tls: None,
    })
}

/// The one policy the native profile supports.
fn qualification_policy() -> Result<String, Status> {
    let policy = SandboxPolicy {
        version: 1,
        filesystem: Some(openshell_core::proto::sandbox::v1::FilesystemPolicy {
            include_workdir: true,
            read_only: crate::descriptor::NATIVE_READ_ONLY_ROOTS
                .map(str::to_owned)
                .to_vec(),
            read_write: crate::descriptor::NATIVE_READ_WRITE_ROOTS
                .map(str::to_owned)
                .to_vec(),
        }),
        ..SandboxPolicy::default()
    };
    openshell_policy::serialize_sandbox_policy(&policy)
        .map_err(|_| Status::internal("serialize qualification policy"))
}

/// The launch descriptor `start_process` validates and hands to the supervisor.
fn launch_descriptor(
    config: &HelperConfig,
    lease: &Lease,
    bundle: &SupervisorAuthBundle,
    policy_path: PathBuf,
    policy: &[u8],
    qualification: LaunchQualification<'_>,
) -> Result<NativeDescriptor, Status> {
    let inputs = match qualification {
        LaunchQualification::Measure(inputs) => inputs,
        LaunchQualification::Passed(qualified, _) => &qualified.record.inputs,
    };
    let container = container_path(&lease.account);
    let mut environment = BTreeMap::from([
        ("HOME".to_owned(), container.to_string_lossy().into_owned()),
        ("PATH".to_owned(), crate::toolchain::SYSTEM_PATH.to_owned()),
        ("USER".to_owned(), lease.account.name.clone()),
        ("LOGNAME".to_owned(), lease.account.name.clone()),
        ("LANG".to_owned(), "en_US.UTF-8".to_owned()),
    ]);
    // The /usr/bin developer shims refuse App Sandbox, so put the Command Line
    // Tools first when only root can change them. Otherwise keep the system
    // PATH: a missing or unprotected toolchain must not block a launch.
    match crate::toolchain::command_line_tools_protected() {
        Ok(true) => crate::toolchain::add_to(&mut environment),
        Ok(false) => {}
        Err(error) => tracing::warn!(
            sandbox_id = %lease.sandbox_id,
            %error,
            "Command Line Tools are not protected; workloads get the system PATH only"
        ),
    }
    let reference = match qualification {
        LaunchQualification::Measure(inputs) => crate::descriptor::HostQualificationRef {
            sha256: inputs.sha256()?,
            os_build: inputs.os_build.clone(),
            boot_session_uuid: inputs.boot_session_uuid.clone(),
            cleanup_receipt_sha256: crate::descriptor::RECEIPT_MEASURED_BY_THIS_LAUNCH.to_owned(),
        },
        LaunchQualification::Passed(qualified, receipt) => {
            crate::descriptor::HostQualificationRef {
                sha256: qualified.sha256.clone(),
                os_build: inputs.os_build.clone(),
                boot_session_uuid: inputs.boot_session_uuid.clone(),
                cleanup_receipt_sha256: receipt.digest()?,
            }
        }
    };
    Ok(NativeDescriptor {
        version: crate::descriptor::DESCRIPTOR_VERSION,
        sandbox_id: lease.sandbox_id.clone(),
        generation: bundle.runtime_generation.clone(),
        session_id: bundle.session_id,
        uid: lease.account.uid,
        gid: lease.account.gid,
        runner: config.runner.path.clone(),
        runner_sha256: config.runner.sha256.clone(),
        container_dir: container,
        policy_path,
        policy_sha256: sha256(policy),
        environment,
        execution: None,
        profile: crate::descriptor::NativeProfileIdentity::strict(
            inputs.platform(),
            inputs.application_profile_sha256.clone(),
        )
        .map_err(|_| Status::failed_precondition("unsupported strict profile"))?,
        qualification: reference,
        inherit_helper_sha256: config.inherit_helper.sha256.clone(),
        helper_sha256: config.helper.sha256.clone(),
        supervisor_sha256: config.supervisor.sha256.clone(),
        preflight_control_sha256: config.preflight_control.sha256.clone(),
        assurance: config.assurance.clone(),
    })
}

fn prepare_execution_bundle(
    config: &HelperConfig,
    generation_directory: &Path,
    descriptor: &mut NativeDescriptor,
    policy: &SandboxPolicy,
    options: crate::profile::NativeRuntimeOptions,
    proxy_addr: Option<std::net::SocketAddr>,
) -> Result<(), Status> {
    let control_root = config
        .socket
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| Status::failed_precondition("control socket root missing"))?;
    let mut options = options;
    for mount in &mut options.mounts {
        mount.source = std::fs::canonicalize(&mount.source).map_err(|_| {
            Status::invalid_argument("native mount source must exist and be accessible")
        })?;
    }
    options.validate().map_err(|_| {
        Status::invalid_argument("native mount source resolves into a protected control path")
    })?;
    let execution = crate::profile::NativeExecutionProfile::from_policy(
        policy,
        PathBuf::from(INSTALL_ROOT),
        control_root.to_owned(),
        proxy_addr,
        options,
    )
    .map_err(|error| Status::invalid_argument(error.to_string()))?;
    let bundle = generation_directory.join("AppSandboxRunner.app");
    let entitlements = execution
        .entitlements(&descriptor.container_dir, &bundle)
        .map_err(|error| Status::invalid_argument(error.to_string()))?;
    let mut xml = Vec::new();
    plist::to_writer_xml(&mut xml, &entitlements)
        .map_err(|_| Status::internal("encode native execution entitlements"))?;
    if xml.len() > 64 * 1024 {
        return Err(Status::resource_exhausted(
            "native execution profile is oversized",
        ));
    }
    let entitlement_file = generation_directory.join("execution-entitlements.plist");
    write_new(&entitlement_file, &xml, descriptor.gid, 0o640)?;
    copy_protected_bundle(&config.runner_bundle, &bundle)?;
    fixed_command(
        "/usr/bin/codesign",
        &[
            "--force".into(),
            "--sign".into(),
            "-".into(),
            "--timestamp=none".into(),
            "--entitlements".into(),
            entitlement_file.into_os_string(),
            bundle.clone().into_os_string(),
        ],
    )?;
    verify_bundle(&bundle)?;
    descriptor.runner = bundle.join("Contents/MacOS/runner");
    descriptor.runner_sha256 = sha256(&bounded_file(&descriptor.runner, 64 * 1024 * 1024)?);
    descriptor.profile = crate::descriptor::NativeProfileIdentity::measure(&entitlements)
        .map_err(|error| Status::failed_precondition(error.to_string()))?;
    descriptor.execution = Some(execution);
    Ok(())
}

fn copy_protected_bundle(source: &Path, destination: &Path) -> Result<(), Status> {
    let mut pending = vec![(source.to_path_buf(), destination.to_path_buf())];
    let mut entries = 0;
    let mut bytes = 0_u64;
    while let Some((source, destination)) = pending.pop() {
        entries += 1;
        let meta = std::fs::symlink_metadata(&source)
            .map_err(io_status("inspect signed template member"))?;
        if meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || meta.file_type().is_symlink()
            || entries > 64
            || (!meta.is_dir() && (!meta.is_file() || meta.nlink() != 1))
        {
            return Err(Status::failed_precondition(
                "native template member is mutable, linked or outside bounds",
            ));
        }
        if meta.is_dir() {
            create_directory(&destination, 0, 0o755)?;
            for item in
                std::fs::read_dir(&source).map_err(io_status("enumerate signed template"))?
            {
                let item = item.map_err(io_status("read signed template member"))?;
                pending.push((item.path(), destination.join(item.file_name())));
            }
        } else {
            bytes = bytes
                .checked_add(meta.len())
                .ok_or_else(|| Status::resource_exhausted("native template size overflow"))?;
            if bytes > 128 * 1024 * 1024 {
                return Err(Status::resource_exhausted(
                    "native template exceeds size limit",
                ));
            }
            let mut input = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&source)
                .map_err(io_status("open signed template member"))?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(if meta.mode() & 0o111 != 0 {
                    0o755
                } else {
                    0o644
                })
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&destination)
                .map_err(io_status("create execution bundle member"))?;
            std::io::copy(&mut input, &mut output)
                .map_err(io_status("copy signed template member"))?;
            output
                .sync_all()
                .map_err(io_status("sync execution bundle member"))?;
            std::fs::set_permissions(
                &destination,
                std::fs::Permissions::from_mode(if meta.mode() & 0o111 != 0 {
                    0o755
                } else {
                    0o644
                }),
            )
            .map_err(io_status("protect execution bundle member"))?;
        }
    }
    Ok(())
}

fn inherit_proxy_listener(
    command: &mut Command,
    socket: &std::net::TcpListener,
) -> Result<(), Status> {
    // Duplicate high first so stdio/config/fence installation cannot alias it.
    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(socket.as_raw_fd()) };
    let file = File::from(
        borrowed
            .try_clone_to_owned()
            .map_err(io_status("clone proxy guard"))?,
    );
    let file = duplicate_high(&file)?;
    // SAFETY: the retained source is owned and dup2 is async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(file.as_raw_fd(), crate::profile::PROXY_LISTENER_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

/// Consume a generation for a new launch. Its supervisor has not attached yet,
/// whatever the previous epoch's did.
fn begin_generation(lease: &mut Lease, generation: &str, epoch: u64, request_digest: String) {
    lease.generation = generation.to_owned();
    lease.generations.insert(generation.to_owned());
    lease.launch_epoch = epoch;
    lease.attached = false;
    lease.request_digest = request_digest;
    lease.phase = Phase::Launching;
}

/// Quarantine a lease the restarted helper recovers, and return its phase.
/// The restart killed any supervisor, so its exit is a stop that `start`
/// recovers, never a startup failure.
fn quarantine_after_restart(lease: &mut Lease) -> Phase {
    let previous = lease.phase;
    if matches!(previous, Phase::Running | Phase::Launching) {
        lease.attached = true;
    }
    lease.phase = Phase::Quarantined;
    previous
}

/// Whether `start_generation` verifies the account again before launching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountCheck {
    /// Start, restart and qualification: verify the account in full.
    Verify,
    /// `provision_lease` just ran `account::create` in this same lease
    /// operation. `create` ends with the same complete `account::verify`, and
    /// only `prepare_container` (mkdirat and fchown below the private home,
    /// which `verify` does not inspect) and in-memory checks run before the
    /// launch. The lease mutex and the generation fence are held throughout,
    /// so no other helper actor can change the account in between.
    JustProvisioned,
}

/// The lease a launch uses and how `start_generation` checks its account.
/// Only a Provision that creates the account here skips the second verify.
fn lease_for_launch(
    found: Option<Lease>,
    provision: bool,
    provision_lease: impl FnOnce() -> Result<Lease, Status>,
) -> Result<(Lease, AccountCheck), Status> {
    match found {
        Some(lease) => Ok((lease, AccountCheck::Verify)),
        None if provision => Ok((provision_lease()?, AccountCheck::JustProvisioned)),
        None => Err(Status::not_found("native account lease not found")),
    }
}

/// Log one timed step of a stop, delete or recovery, like `launch step`.
fn log_cleanup_step(sandbox_id: &str, step: &'static str, started: std::time::Instant) {
    tracing::info!(
        sandbox_id,
        step,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "cleanup step"
    );
}

fn log_step(sandbox_id: &str, step: &'static str, started: std::time::Instant) {
    tracing::info!(
        sandbox_id,
        step,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "launch step"
    );
}

impl Engine {
    fn open(config: HelperConfig) -> Result<Self, Status> {
        let lock = config.state_root.join("owner.lock");
        let ownership = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lock)
            .map_err(io_status("open helper lock"))?;
        let metadata = ownership
            .metadata()
            .map_err(io_status("inspect helper lock"))?;
        if metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
            || !metadata.is_file()
        {
            return Err(Status::failed_precondition("unsafe helper ownership lock"));
        }
        // SAFETY: flock operates on an owned, live regular-file descriptor.
        if unsafe { libc::flock(ownership.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Status::already_exists(
                "another helper owns this installation",
            ));
        }
        let lease_directory = config.state_root.join("leases");
        crate::account::protected_path(&lease_directory, true)?;
        let mut leases = BTreeMap::new();
        let mut claimed_uids = BTreeSet::new();
        for entry in std::fs::read_dir(&lease_directory).map_err(io_status("list leases"))? {
            let path = entry
                .map_err(io_status("read lease directory entry"))?
                .path();
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            if leases.len() >= 1000 {
                return Err(Status::resource_exhausted(
                    "lease store exceeds dedicated UID capacity",
                ));
            }
            let lease = decode_lease(&path, &bounded_file(&path, MAX_FRAME)?)?;
            if !logical_name(&lease.sandbox_id)
                || !logical_name(&lease.runtime_identity)
                || path.file_stem().and_then(|name| name.to_str())
                    != Some(lease.sandbox_id.as_str())
                || !claimed_uids.insert(lease.account.uid)
                || !lease.account.home.starts_with(&config.home_root)
            {
                return Err(Status::data_loss(format!(
                    "lease {} has an invalid identity, a duplicate UID, or a home outside {}",
                    path.display(),
                    config.home_root.display()
                )));
            }
            DedicatedUid::new(lease.account.uid, config.operator_uid).map_err(|error| {
                Status::data_loss(format!(
                    "lease {} has an invalid UID: {error}",
                    path.display()
                ))
            })?;
            leases.insert(lease.sandbox_id.clone(), lease);
        }
        let mut engine = Self {
            config,
            leases,
            live: BTreeMap::new(),
            proxy_reservations: BTreeMap::new(),
            last_recovery_attempt: std::time::Instant::now(),
            _ownership: Arc::new(ownership),
            reserved_uids: Arc::new(std::sync::Mutex::new(claimed_uids)),
            operation_fence: None,
        };
        // A previous PID is evidence only. Recovery authenticates the account,
        // revokes its launch domain, and cleans by credentials in a fresh exec.
        let ids: Vec<String> = engine.leases.keys().cloned().collect();
        for id in ids {
            let Some(mut lease) = engine.leases.get(&id).cloned() else {
                continue;
            };
            if lease.phase == Phase::Retired {
                // Sandboxes retired by older releases kept their key copies.
                let _ = engine.remove_runtime(&lease);
                continue;
            }
            // Nothing else in this process forks before the registry exists,
            // so a held fence here has a real owner and needs no wait.
            let Ok(fence) = LeaseFence::acquire(&engine.config, &id, Duration::ZERO) else {
                // A surviving root worker keeps the old operation unavailable.
                // Do not advance or rewrite its lease while it holds the fence.
                lease.phase = Phase::Quarantined;
                engine.leases.insert(id, lease);
                continue;
            };
            engine.operation_fence = Some(fence);
            let previous = quarantine_after_restart(&mut lease);
            persist(&engine.config, &lease)?;
            let stopped_and_empty = previous == Phase::Stopped
                && crate::account::verify(&lease.account).is_ok()
                && DedicatedUid::new(lease.account.uid, engine.config.operator_uid)
                    .ok()
                    .and_then(|uid| uid::inspect_uid_processes(uid).ok())
                    .is_some_and(|processes| processes.is_empty())
                && engine.remove_runtime(&lease).is_ok();
            if stopped_and_empty
                || (previous != Phase::AccountPending
                    && crate::account::verify(&lease.account).is_ok()
                    && engine.clean_account(&lease).is_ok())
            {
                lease.phase = Phase::Stopped;
                persist(&engine.config, &lease)?;
            }
            engine.leases.insert(id, lease);
            engine.operation_fence = None;
        }
        Ok(engine)
    }

    fn fenced_operation<R>(
        &mut self,
        sandbox_id: &str,
        operation: impl FnOnce(&mut Self) -> Result<R, Status>,
    ) -> Result<R, Status> {
        if self.operation_fence.is_some() {
            return Err(Status::internal("nested lease operation fence"));
        }
        self.operation_fence = Some(LeaseFence::acquire(
            &self.config,
            sandbox_id,
            FENCE_HANDOVER_WAIT,
        )?);
        let result = operation(self);
        self.operation_fence = None;
        result
    }

    fn fence(&self) -> Result<&LeaseFence, Status> {
        self.operation_fence
            .as_ref()
            .ok_or_else(|| Status::internal("lease mutation lacks an operation fence"))
    }

    fn target(&self, target: &HostTarget) -> Result<Option<Lease>, Status> {
        target.validate()?;
        let Some(lease) = self.leases.get(&target.sandbox_id) else {
            return Ok(None);
        };
        if lease.runtime_identity != target.runtime_identity {
            return Err(Status::permission_denied(
                "runtime identity does not own account lease",
            ));
        }
        Ok(Some(lease.clone()))
    }

    fn snapshot(&mut self, lease: &Lease) -> Result<HostInstance, Status> {
        let descriptor = lease.descriptor.as_ref().ok_or_else(|| {
            Status::failed_precondition("account lease has no completed platform launch")
        })?;
        let identity = descriptor
            .identity()
            .map_err(|_| Status::data_loss("invalid leased identity descriptor"))?;
        let pid = self
            .live
            .get(&lease.sandbox_id)
            .map_or(0, |process| process.supervisor.pid);
        Ok(HostInstance {
            runtime_identity: lease.runtime_identity.clone(),
            generation_id: lease.generation.clone(),
            pid,
            running: lease.phase == Phase::Running && pid > 0,
            attached: lease.attached,
            resolved_identity: ResolvedWorkloadIdentity {
                uid: identity.uid,
                gid: identity.gid,
                supplementary_gids: identity.supplementary_gids,
                source: identity.source,
                resource_digest: identity.resource_digest,
            },
            fence_evidence: None,
        })
    }

    fn request(
        &mut self,
        request: Request,
        qualified: Option<&Qualified>,
    ) -> Result<Response, Status> {
        self.reap()?;
        let qualified =
            || qualified.ok_or_else(|| Status::internal("launch lacks a host qualification"));
        match request {
            Request::Provision(request) => {
                self.launch(request, true, qualified()?)
                    .map(|instance| Response::Instance {
                        value: Some(instance.into()),
                    })
            }
            Request::Start(request) => {
                self.launch(request, false, qualified()?)
                    .map(|instance| Response::Instance {
                        value: Some(instance.into()),
                    })
            }
            Request::Qualify | Request::Status => {
                Err(Status::internal("host-wide request is not a lease request"))
            }
            Request::Inspect(target) => {
                // A lease without a descriptor never completed a platform
                // launch, so it has no instance to report. An error here
                // would fail the driver's List and end every Watch stream
                // over one sandbox whose first launch failed.
                let value = match self.target(&target)? {
                    Some(lease) if lease.phase != Phase::Retired && lease.descriptor.is_some() => {
                        Some(self.snapshot(&lease)?.into())
                    }
                    _ => None,
                };
                Ok(Response::Instance { value })
            }
            Request::Stop(target) => {
                self.stop(&target)?;
                Ok(Response::Done)
            }
            Request::Delete(target) => {
                let id = target.sandbox_id.clone();
                let step = std::time::Instant::now();
                let recovered = self.recover_completed_removal(&target);
                log_cleanup_step(&id, "delete: recover completed removal", step);
                let response = complete_delete_request(recovered, || {
                    let step = std::time::Instant::now();
                    self.stop(&target)?;
                    log_cleanup_step(&id, "delete: stop", step);
                    if let Some(mut lease) = self.target(&target)?
                        && lease.phase != Phase::Retired
                    {
                        let step = std::time::Instant::now();
                        lease.phase = Phase::Quarantined;
                        persist(&self.config, &lease)?;
                        self.leases.insert(lease.sandbox_id.clone(), lease.clone());
                        log_cleanup_step(&id, "delete: persist quarantine", step);
                        let step = std::time::Instant::now();
                        crate::account::remove(&lease.account)?;
                        log_cleanup_step(&id, "delete: remove directory account", step);
                        // The home and UID tombstone survive deletion. Neither
                        // stale processes nor stale files may inherit a reused UID.
                        let step = std::time::Instant::now();
                        lease.phase = Phase::Retired;
                        persist(&self.config, &lease)?;
                        self.leases.insert(lease.sandbox_id.clone(), lease);
                        log_cleanup_step(&id, "delete: persist retired", step);
                    }
                    Ok(())
                })?;
                // A retry of Delete repeats this for a lease that is already Retired.
                if let Some(lease) = self.target(&target)?
                    && lease.phase == Phase::Retired
                {
                    let step = std::time::Instant::now();
                    self.remove_runtime(&lease)?;
                    log_cleanup_step(&id, "delete: remove runtime", step);
                }
                Ok(response)
            }
        }
    }

    fn recover_completed_removal(&mut self, target: &HostTarget) -> Result<bool, Status> {
        let Some(mut lease) = self.target(target)? else {
            return Ok(false);
        };
        if !completed_removal_candidate(&lease, self.live.contains_key(&lease.sandbox_id)) {
            return Ok(false);
        }
        // This exception applies only to Delete of an exact quarantined lease
        // with no live launcher. Stop, installed_lease, and cleanup workers
        // still require an existing verified account.
        let fence = self.fence()?;
        fence.validate(&self.config, &lease.sandbox_id)?;
        let uid = DedicatedUid::new(lease.account.uid, self.config.operator_uid)
            .map_err(|_| Status::data_loss("invalid recovery account UID"))?;
        let proven = verify_completed_removal(
            || crate::account::removal_complete(&lease.account),
            || observe_user_domain(uid, self.config.operator_uid, fence),
            || {
                fence.validate(&self.config, &lease.sandbox_id)?;
                let step = std::time::Instant::now();
                revoke_user_domain(uid, fence)?;
                log_cleanup_step(&lease.sandbox_id, "recovery: revoke user domain", step);
                let step = std::time::Instant::now();
                let state = await_user_domain_absent(uid, self.config.operator_uid, fence);
                log_cleanup_step(
                    &lease.sandbox_id,
                    "recovery: await user domain absent",
                    step,
                );
                state.map(|_| ())
            },
        )?;
        persist_completed_removal(proven, || {
            self.fence()?.validate(&self.config, &lease.sandbox_id)?;
            lease.phase = Phase::Retired;
            persist(&self.config, &lease)?;
            // No Stop runs on this path to release a socket kept for a failed
            // cleanup, and no process of the UID is left to use it.
            self.proxy_reservations.remove(&lease.sandbox_id);
            // Keep the home, immutable account identity, and reserved UID tombstone.
            self.leases.insert(lease.sandbox_id.clone(), lease);
            Ok(())
        })
    }

    /// Allocate, persist and create a fresh dedicated account lease.
    fn provision_lease(
        &mut self,
        target: &HostTarget,
        generation: &str,
        request_digest: &str,
    ) -> Result<Lease, Status> {
        let mut reserved = self
            .reserved_uids
            .lock()
            .map_err(|_| Status::internal("reserved UID registry poisoned"))?;
        provision_capacity(&reserved)?;
        let account =
            crate::account::allocate(&self.config.home_root, self.config.operator_uid, &reserved)?;
        // Retired and pending UIDs remain reserved across every lease
        // engine. Never release this reservation after a partial error.
        reserved.insert(account.uid);
        drop(reserved);
        let mut lease = Lease {
            version: LEASE_VERSION,
            sandbox_id: target.sandbox_id.clone(),
            runtime_identity: target.runtime_identity.clone(),
            account,
            phase: Phase::AccountPending,
            generation: generation.to_owned(),
            generations: BTreeSet::new(),
            launch_epoch: 0,
            attached: false,
            request_digest: request_digest.to_owned(),
            descriptor: None,
            test_nonce: None,
            cleanup: None,
        };
        persist(&self.config, &lease)?;
        self.leases.insert(lease.sandbox_id.clone(), lease.clone());
        if let Err(error) =
            crate::account::create(&lease.account).and_then(|()| prepare_container(&lease.account))
        {
            lease.phase = Phase::Quarantined;
            persist(&self.config, &lease)?;
            self.leases.insert(lease.sandbox_id.clone(), lease);
            return Err(error);
        }
        lease.phase = Phase::Stopped;
        persist(&self.config, &lease)?;
        self.leases.insert(lease.sandbox_id.clone(), lease.clone());
        Ok(lease)
    }

    fn launch(
        &mut self,
        request: HostLaunchRequest,
        provision: bool,
        qualified: &Qualified,
    ) -> Result<HostInstance, Status> {
        let receipt = qualified.receipt.as_ref().ok_or_else(|| {
            Status::failed_precondition("host qualification has no cleanup receipt")
        })?;
        if !logical_name(&request.sandbox_id)
            || !logical_name(&request.sandbox_name)
            || !logical_name(&request.runtime_identity)
            || !logical_name(&request.workspace)
            || request.generation_id.len() > 256
            || request.command.len() > 256
            || request.command.first().is_some_and(String::is_empty)
            || request
                .command
                .iter()
                .any(|arg| arg.contains('\0') || arg.len() > 65536)
            || request.command.iter().map(String::len).sum::<usize>() > 256 * 1024
            || request.log_level.len() > 64
            || request.log_level.contains('\0')
        {
            return Err(Status::invalid_argument("invalid native launch request"));
        }
        crate::environment::validate_workload_environment(
            request
                .environment
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )
        .map_err(|error| Status::invalid_argument(error.to_string()))?;
        request
            .runtime_options
            .validate()
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let authentication: SandboxLaunchAuthentication =
            serde_json::from_slice(&request.launch_authentication)
                .map_err(|_| Status::invalid_argument("invalid launch authentication"))?;
        authentication
            .validate()
            .map_err(|_| Status::invalid_argument("invalid launch authentication"))?;
        if authentication.supervisor.runtime_generation.as_str() != request.generation_id {
            return Err(Status::invalid_argument("launch generation mismatch"));
        }
        let policy = SandboxPolicy::decode(request.policy.as_slice())
            .map_err(|_| Status::invalid_argument("invalid launch policy"))?;
        crate::profile::validate_launch_policy(&policy)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let policy_yaml = openshell_policy::serialize_sandbox_policy(&policy)
            .map_err(|_| Status::invalid_argument("cannot serialize native policy"))?;
        let request_digest = request.digest()?;
        let target = HostTarget {
            sandbox_id: request.sandbox_id.clone(),
            runtime_identity: request.runtime_identity.clone(),
        };
        let found = self.target(&target)?;
        let (lease, account_check) = lease_for_launch(found, provision, || {
            let step = std::time::Instant::now();
            let lease = self.provision_lease(&target, &request.generation_id, &request_digest)?;
            log_step(&target.sandbox_id, "provision account", step);
            Ok(lease)
        })?;
        let epoch = authentication.supervisor.auth_epoch.get();
        let retry = generation_is_retry(&lease, &request.generation_id, epoch, &request_digest)?;
        tracing::info!(
            sandbox_id = %lease.sandbox_id,
            generation = %request.generation_id,
            lease_epoch = lease.launch_epoch,
            request_epoch = epoch,
            phase = ?lease.phase,
            retry,
            "native launch request"
        );
        if retry {
            return self.snapshot(&lease);
        }
        self.start_generation(
            lease,
            request,
            authentication.supervisor,
            Some(GatewayVerification {
                gateway_id: authentication.gateway_id,
                verification_keys: authentication.verification_keys,
            }),
            request_digest,
            policy_yaml.as_bytes(),
            LaunchQualification::Passed(qualified, receipt),
            account_check,
        )
    }

    /// Check the stopped account, consume a generation, and launch it.
    #[allow(clippy::too_many_arguments)] // Each launch input stays explicit.
    fn start_generation(
        &mut self,
        mut lease: Lease,
        request: HostLaunchRequest,
        bundle: SupervisorAuthBundle,
        gateway: Option<GatewayVerification>,
        request_digest: String,
        policy: &[u8],
        qualification: LaunchQualification<'_>,
        account_check: AccountCheck,
    ) -> Result<HostInstance, Status> {
        let target = HostTarget {
            sandbox_id: lease.sandbox_id.clone(),
            runtime_identity: lease.runtime_identity.clone(),
        };
        if lease.phase != Phase::Stopped || self.live.contains_key(&lease.sandbox_id) {
            return Err(Status::failed_precondition(
                "native account is already running",
            ));
        }
        if lease.generations.len() >= 4096 {
            return Err(Status::resource_exhausted(
                "native generation history is full",
            ));
        }
        let step = std::time::Instant::now();
        match account_check {
            AccountCheck::Verify => {
                crate::account::verify(&lease.account)?;
                log_step(&target.sandbox_id, "verify account", step);
            }
            AccountCheck::JustProvisioned => {
                log_step(
                    &target.sandbox_id,
                    "verify account (skipped: verified by provision)",
                    step,
                );
            }
        }
        let step = std::time::Instant::now();
        let uid = DedicatedUid::new(lease.account.uid, self.config.operator_uid)
            .map_err(|_| Status::failed_precondition("invalid leased UID"))?;
        if !uid::inspect_uid_processes(uid)
            .map_err(|_| Status::failed_precondition("cannot inspect leased UID"))?
            .is_empty()
        {
            return Err(Status::failed_precondition(
                "leased UID still owns processes",
            ));
        }
        log_step(&target.sandbox_id, "inspect UID processes", step);
        let step = std::time::Instant::now();
        begin_generation(
            &mut lease,
            &request.generation_id,
            bundle.auth_epoch.get(),
            request_digest,
        );
        persist(&self.config, &lease)?;
        self.leases.insert(lease.sandbox_id.clone(), lease.clone());
        log_step(&target.sandbox_id, "persist generation", step);
        match self.start_process(&mut lease, request, bundle, gateway, policy, qualification) {
            Ok(process) => {
                self.live.insert(lease.sandbox_id.clone(), process);
                lease.phase = Phase::Running;
                if let Err(error) = persist(&self.config, &lease) {
                    self.leases.insert(lease.sandbox_id.clone(), lease.clone());
                    let _ = self.stop(&target);
                    return Err(error);
                }
                self.leases.insert(lease.sandbox_id.clone(), lease.clone());
                self.snapshot(&lease)
            }
            Err(error) => {
                lease.phase = Phase::Quarantined;
                persist(&self.config, &lease)?;
                self.leases.insert(lease.sandbox_id.clone(), lease.clone());
                // An uncertain launch never becomes retryable merely because
                // cleanup succeeded. Its generation remains consumed forever.
                let _ = self.clean_account(&lease);
                Err(error)
            }
        }
    }

    /// Launch the qualification supervisor on the reserved lease.
    ///
    /// Returns its report channel. The account persists across runs, so its
    /// LaunchServices database is seeded only once.
    fn qualify(
        &mut self,
        inputs: &QualificationInputs,
    ) -> Staged<tokio::sync::oneshot::Receiver<QualificationReport>> {
        at("taskgated", authenticate_system_taskgated())?;
        let target = HostTarget {
            sandbox_id: QUALIFICATION_ID.to_owned(),
            runtime_identity: QUALIFICATION_ID.to_owned(),
        };
        let generation = format!("q{}", Uuid::new_v4().simple());
        let request_digest = sha256(generation.as_bytes());
        let mut lease = match at("account", self.target(&target))? {
            Some(lease) if lease.phase == Phase::Retired => {
                return Err((
                    "account",
                    Status::failed_precondition(
                        "the host-qualification account was retired; reinstall the helper",
                    ),
                ));
            }
            // A previous run may have left it quarantined; clean it first.
            Some(_) => {
                at("account", self.stop(&target))?;
                at("account", self.target(&target))?
                    .ok_or_else(|| ("account", Status::data_loss("qualification lease vanished")))?
            }
            None => at(
                "account",
                self.provision_lease(&target, &generation, &request_digest),
            )?,
        };
        at("account", reset_qualification_history(&mut lease))?;
        let uid = at(
            "account",
            DedicatedUid::new(lease.account.uid, self.config.operator_uid)
                .map_err(|_| Status::data_loss("invalid qualification UID")),
        )?;
        at("domain observer", self.check_domain_observer(uid))?;
        let bundle = at("launch", qualification_bundle(&generation))?;
        let policy = at("launch", qualification_policy())?;
        let request = HostLaunchRequest {
            sandbox_id: QUALIFICATION_ID.to_owned(),
            sandbox_name: QUALIFICATION_ID.to_owned(),
            runtime_identity: QUALIFICATION_ID.to_owned(),
            generation_id: generation,
            workspace: QUALIFICATION_ID.to_owned(),
            launch_authentication: Vec::new(),
            // The qualification supervisor never starts a workload.
            command: vec!["/usr/bin/true".to_owned()],
            environment: BTreeMap::new(),
            tty: false,
            await_main_process_attachment: false,
            runtime_options: Default::default(),
            policy: Vec::new(),
            log_level: "info".to_owned(),
        };
        at(
            "launch",
            self.start_generation(
                lease,
                request,
                bundle,
                None,
                request_digest,
                policy.as_bytes(),
                LaunchQualification::Measure(inputs),
                AccountCheck::Verify,
            ),
        )?;
        self.live
            .get_mut(QUALIFICATION_ID)
            .and_then(|process| process.report.take())
            .ok_or_else(|| {
                (
                    "launch",
                    Status::internal("qualification has no report channel"),
                )
            })
    }

    /// Bootstrap the qualification account's domain and boot it out; the
    /// observer must report it present, then absent.
    fn check_domain_observer(&self, uid: DedicatedUid) -> Result<(), Status> {
        let fence = self.fence()?;
        wait_for_operator_domain(self.config.operator_uid, fence)?;
        fixed_command_with_fence(
            "/bin/launchctl",
            &["bootstrap".into(), format!("user/{}", uid.get()).into()],
            Some(fence),
        )?;
        let present = observe_user_domain(uid, self.config.operator_uid, fence);
        let revoked = revoke_user_domain(uid, fence);
        let removed = if revoked.is_ok() {
            await_user_domain_absent(uid, self.config.operator_uid, fence)?
        } else {
            observe_user_domain(uid, self.config.operator_uid, fence)?
        };
        revoked?;
        require_domain_control(present?, removed)
    }

    fn start_process(
        &mut self,
        lease: &mut Lease,
        request: HostLaunchRequest,
        bundle: SupervisorAuthBundle,
        gateway: Option<GatewayVerification>,
        policy: &[u8],
        qualification: LaunchQualification<'_>,
    ) -> Result<LiveProcess, Status> {
        let sandbox_id = lease.sandbox_id.clone();
        let mode = match qualification {
            LaunchQualification::Measure(_) => LaunchMode::Qualify,
            LaunchQualification::Passed(..) => LaunchMode::Sandbox,
        };
        let step = std::time::Instant::now();
        self.config.verify_installed_programs()?;
        log_step(&sandbox_id, "verify installed programs", step);
        let step = std::time::Instant::now();
        // Authenticate before entering the dedicated bootstrap namespace. The
        // immutable inherited slot is checked again by the root proof writer.
        authenticate_system_taskgated()?;
        log_step(&sandbox_id, "authenticate taskgated", step);
        let step = std::time::Instant::now();
        let lease_directory = runtime_directory(&self.config, lease.account.uid)?;
        if !lease_directory.exists() {
            create_directory(&lease_directory, lease.account.gid, 0o750)?;
        }
        crate::account::protected_path(&lease_directory, true)?;
        let generation_directory = lease_directory.join(Uuid::new_v4().simple().to_string());
        create_directory(&generation_directory, lease.account.gid, 0o750)?;
        let runtime = generation_directory.join("run");
        create_directory(&runtime, lease.account.gid, 0o700)?;
        chown_owned_directory(&runtime, lease.account.uid, lease.account.gid)?;
        let runtime_paths = supervisor_runtime_paths(&runtime)?;
        let policy_path = generation_directory.join("policy.yaml");
        write_new(&policy_path, policy, lease.account.gid, 0o640)?;
        // Qualification never contacts the gateway, so it gets no credentials.
        let mut tls_paths = Vec::new();
        if mode == LaunchMode::Sandbox {
            for (name, source) in [
                ("ca.crt", &self.config.tls_ca),
                ("client.crt", &self.config.tls_cert),
                ("client.key", &self.config.tls_key),
            ] {
                verify_artifact(source, false)?;
                let path = generation_directory.join(name);
                write_new(
                    &path,
                    &bounded_file(&source.path, MAX_FRAME)?,
                    lease.account.gid,
                    0o640,
                )?;
                tls_paths.push(path);
            }
        }
        let container = container_path(&lease.account);
        let mut descriptor = launch_descriptor(
            &self.config,
            lease,
            &bundle,
            policy_path,
            policy,
            qualification,
        )?;
        let policy_proto = openshell_policy::parse_sandbox_policy(
            std::str::from_utf8(policy)
                .map_err(|_| Status::invalid_argument("policy must be UTF-8"))?,
        )
        .map_err(|_| Status::invalid_argument("invalid native policy"))?;
        let proxy_listener = if mode == LaunchMode::Sandbox
            && (!policy_proto.network_policies.is_empty()
                || !request.runtime_options.service_ports.is_empty())
        {
            let socket = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
                .map_err(io_status("reserve native proxy socket"))?;
            socket
                .set_nonblocking(true)
                .map_err(io_status("configure native proxy socket"))?;
            Some(socket)
        } else {
            None
        };
        let proxy_addr = proxy_listener
            .as_ref()
            .map(|listener| {
                listener.local_addr().map(|address| {
                    std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, address.port()))
                })
            })
            .transpose()
            .map_err(io_status("inspect native proxy socket"))?;
        if mode == LaunchMode::Sandbox {
            prepare_execution_bundle(
                &self.config,
                &generation_directory,
                &mut descriptor,
                &policy_proto,
                request.runtime_options.clone(),
                proxy_addr,
            )?;
        }
        descriptor
            .validate(self.config.operator_uid)
            .map_err(|error| {
                Status::failed_precondition(format!(
                    "native launch descriptor failed validation: {error}"
                ))
            })?;
        lease.descriptor = Some(descriptor.clone());
        lease.cleanup = None;
        log_step(&sandbox_id, "prepare generation", step);
        let receipt = match qualification {
            LaunchQualification::Passed(_, receipt) => receipt.clone(),
            LaunchQualification::Measure(_) => {
                let step = std::time::Instant::now();
                let receipt = self.rehearse_cleanup(lease, &descriptor).map_err(|error| {
                    Status::new(
                        error.code(),
                        format!("cleanup rehearsal failed: {}", error.message()),
                    )
                })?;
                write_new(
                    &generation_directory.join("cleanup-receipt.json"),
                    &serde_json::to_vec(&receipt)
                        .map_err(|_| Status::internal("encode cleanup receipt"))?,
                    lease.account.gid,
                    0o640,
                )?;
                log_step(&sandbox_id, "cleanup rehearsal", step);
                receipt
            }
        };
        let step = std::time::Instant::now();
        let assurance_socket = generation_directory.join("assurance.sock");
        check_socket_path(&assurance_socket)?;
        let listener = bind_assurance_socket(&assurance_socket, lease.account.gid)?;
        let (assurance_cancel, cancel) = tokio::sync::oneshot::channel();
        let cleanup = HelperCleanupConfig {
            socket: assurance_socket,
            receipt_sha256: receipt.digest()?,
            helper: observed_process(std::process::id() as i32)?,
            helper_audit_token: current_audit_token()?,
        };
        cleanup.validate_helper_identity()?;
        cleanup.validate_receipt(&descriptor, mode)?;
        lease.cleanup = Some(cleanup.clone());
        lease.test_nonce = None;
        lease.phase = Phase::Launching;
        persist(&self.config, lease)?;
        self.leases.insert(lease.sandbox_id.clone(), lease.clone());
        let mut tls = tls_paths.into_iter();
        let launch = SupervisorLaunchConfig {
            version: LAUNCH_VERSION,
            mode,
            task_access_proof_sha256: None,
            system_taskgated_authenticated: true,
            operator_uid: self.config.operator_uid,
            expected_uid: lease.account.uid,
            expected_gid: lease.account.gid,
            helper_pid: std::process::id() as i32,
            sandbox_id: lease.sandbox_id.clone(),
            sandbox_name: request.sandbox_name,
            endpoint: self.config.endpoint.clone(),
            command: request.command,
            workload_environment: request.environment,
            interactive: request.tty,
            proxy_addr,
            workdir: container.to_string_lossy().into_owned(),
            timeout_secs: 0,
            await_main_process_attachment: request.await_main_process_attachment,
            policy_rules: None,
            policy_data: None,
            ssh_socket_path: Some(runtime_paths.ssh),
            health_socket_path: runtime_paths.health,
            main_exit_marker: runtime_paths.main_exit,
            descriptor: descriptor.clone(),
            auth_bundle: bundle,
            gateway,
            tls_ca: tls.next(),
            tls_cert: tls.next(),
            tls_key: tls.next(),
            tls_server_name: Some(self.config.tls_server_name.clone()),
            ocsf_enabled: false,
            ocsf_schema: "1.7.0".to_owned(),
            log_level: if request.log_level.is_empty() {
                "info".to_owned()
            } else {
                request.log_level
            },
            cleanup: cleanup.clone(),
        };
        let launch_file = launch_fd(&self.config.state_root, &launch)?;
        let (life_read, life_write) = pipe()?;
        let (ack_read, ack_write) = pipe()?;
        fixed_command_with_fence(
            "/bin/launchctl",
            &[
                "bootstrap".into(),
                format!("user/{}", lease.account.uid).into(),
            ],
            Some(self.fence()?),
        )?;
        log_step(&sandbox_id, "launchctl bootstrap", step);
        let step = std::time::Instant::now();
        let mut command = Command::new("/bin/launchctl");
        command.args([
            "asuser".as_ref(),
            std::ffi::OsStr::new(&lease.account.uid.to_string()),
            self.config.helper.path.as_os_str(),
            "launch-child".as_ref(),
        ]);
        // Launch and supervisor diagnostics go to the helper's own log. They
        // exclude credentials; workloads receive separate pipe-only stdio.
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LANG", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        inherit_fds(&mut command, &launch_file, &life_read, &ack_write)?;
        inherit_lease_fence(&mut command, self.fence()?)?;
        if let Some(socket) = &proxy_listener {
            inherit_proxy_listener(&mut command, socket)?;
        }
        let mut child = spawn_launch_command(command)?;
        drop(launch_file);
        drop(life_read);
        drop(ack_write);
        let supervisor = match read_supervisor_ack(ack_read, &descriptor, &cleanup.receipt_sha256) {
            Ok(supervisor) => supervisor,
            Err(error) => {
                drop(life_write);
                if child
                    .try_wait()
                    .map_err(io_status("inspect failed launch"))?
                    .is_none()
                {
                    let _ = child.kill();
                }
                let _ = child.wait();
                return Err(error);
            }
        };
        if child
            .try_wait()
            .map_err(io_status("inspect launched supervisor"))?
            .is_some()
        {
            return Err(Status::failed_precondition(
                "supervisor exited during platform launch",
            ));
        }
        log_step(&sandbox_id, "launch-child and supervisor exec", step);
        let (report, reported) = match mode {
            LaunchMode::Qualify => {
                let (sender, receiver) = tokio::sync::oneshot::channel();
                (Some(sender), Some(receiver))
            }
            LaunchMode::Sandbox => (None, None),
        };
        // Successful exec is enough to return Create. Waiting for gateway Ready
        // here deadlocks a gateway that is itself waiting for Create to return.
        Ok(LiveProcess {
            child,
            _liveness: life_write,
            _proxy_listener: proxy_listener,
            supervisor,
            cleanup,
            receipt,
            nonces: BTreeSet::new(),
            pending_assurance: Some(PendingAssurance {
                listener,
                cancel,
                sandbox_id: lease.sandbox_id.clone(),
                generation: lease.generation.clone(),
                report,
            }),
            report: reported,
            _assurance_cancel: assurance_cancel,
        })
    }

    /// Run the root cleanup rehearsal against the qualification descriptor.
    /// The protected lease stays in Testing for the whole measurement.
    fn rehearse_cleanup(
        &mut self,
        lease: &mut Lease,
        descriptor: &NativeDescriptor,
    ) -> Result<CleanupReceipt, Status> {
        lease.phase = Phase::Testing;
        let test_nonce = Uuid::new_v4().simple().to_string();
        lease.test_nonce = Some(test_nonce.clone());
        persist(&self.config, lease)?;
        self.leases.insert(lease.sandbox_id.clone(), lease.clone());
        let receipt = crate::cleanup_test::run(
            &self.config,
            &lease.account,
            descriptor,
            &test_nonce,
            self.fence()?,
        )?;
        receipt.validate(descriptor)?;
        if receipt.test_nonce != test_nonce {
            return Err(Status::permission_denied(
                "cleanup receipt names a different test invocation",
            ));
        }
        Ok(receipt)
    }

    fn stop(&mut self, target: &HostTarget) -> Result<(), Status> {
        let Some(mut lease) = self.target(target)? else {
            return Ok(());
        };
        if lease.phase == Phase::Retired {
            return Ok(());
        }
        if lease.phase == Phase::Stopped && !self.live.contains_key(&lease.sandbox_id) {
            let step = std::time::Instant::now();
            crate::account::verify(&lease.account)?;
            let uid = DedicatedUid::new(lease.account.uid, self.config.operator_uid)
                .map_err(|_| Status::data_loss("invalid lease UID"))?;
            let empty = uid::inspect_uid_processes(uid)
                .map_err(|_| Status::failed_precondition("cannot verify stopped account"))?
                .is_empty();
            log_cleanup_step(&lease.sandbox_id, "verify stopped account", step);
            if empty {
                return Ok(());
            }
        }
        let step = std::time::Instant::now();
        lease.phase = Phase::Quarantined;
        persist(&self.config, &lease)?;
        self.leases.insert(lease.sandbox_id.clone(), lease.clone());
        log_cleanup_step(&lease.sandbox_id, "persist quarantine", step);
        let step = std::time::Instant::now();
        if let Some(mut process) = self.live.remove(&lease.sandbox_id) {
            if let Some(socket) = process._proxy_listener.take() {
                self.proxy_reservations
                    .insert(lease.sandbox_id.clone(), socket);
            }
            drop(process._liveness);
            if process
                .child
                .try_wait()
                .map_err(io_status("inspect owned launcher"))?
                .is_none()
            {
                // This is the unreaped child object, never a recovered PID.
                let _ = process.child.kill();
            }
            let _ = process.child.wait();
        }
        log_cleanup_step(&lease.sandbox_id, "end launcher", step);
        let step = std::time::Instant::now();
        self.clean_account(&lease)?;
        self.proxy_reservations.remove(&lease.sandbox_id);
        log_cleanup_step(&lease.sandbox_id, "clean account", step);
        let step = std::time::Instant::now();
        lease.phase = Phase::Stopped;
        persist(&self.config, &lease)?;
        log_cleanup_step(&lease.sandbox_id, "persist stopped", step);
        self.leases.insert(lease.sandbox_id.clone(), lease);
        Ok(())
    }

    fn clean_account(&self, lease: &Lease) -> Result<(), Status> {
        cleanup_lease_processes(
            &self.config,
            &lease.account,
            &CleanupAuthority::for_lease(lease),
            self.fence()?,
        )?;
        // No process of the lease UID remains to read its launch copies.
        self.remove_runtime(lease)
    }

    /// Remove every launch directory of the lease UID. The lease itself keeps
    /// the descriptor and cleanup receipt; these files are only launch inputs.
    fn remove_runtime(&self, lease: &Lease) -> Result<(), Status> {
        remove_runtime_directory(
            &runtime_directory(&self.config, lease.account.uid)?,
            |path| crate::account::protected_path(path, true),
        )
    }

    fn take_assurance_listeners(&mut self) -> Vec<PendingAssurance> {
        self.live
            .values_mut()
            .filter_map(|process| process.pending_assurance.take())
            .collect()
    }

    fn assure(
        &mut self,
        sandbox_id: &str,
        generation: &str,
        peer: &ProcessIdentity,
        request: AssuranceRequest,
    ) -> Result<crate::backend::NativeCleanupEvidence, Status> {
        let lease = self
            .leases
            .get(sandbox_id)
            .ok_or_else(|| Status::permission_denied("assurance lease is absent"))?;
        let descriptor = lease
            .descriptor
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("assurance lease lacks a descriptor"))?;
        let process = self
            .live
            .get_mut(sandbox_id)
            .ok_or_else(|| Status::failed_precondition("supervisor monitor is not registered"))?;
        if lease.phase != Phase::Running
            || lease.generation != generation
            || descriptor.generation.as_str() != generation
        {
            return Err(Status::permission_denied(
                "cleanup assurance generation is not running",
            ));
        }
        validate_assurance_request(
            &request,
            descriptor,
            &process.cleanup.receipt_sha256,
            &process.supervisor,
            peer,
            &process.nonces,
        )?;
        // The owned Child prevents PID reuse for the wrapper. The separately
        // observed supervisor may have a different PID, so check its birth time
        // against the credential-drop acknowledgement before issuing a proof.
        if process
            .child
            .try_wait()
            .map_err(io_status("inspect assurance controller"))?
            .is_some()
            || observed_process(process.supervisor.pid as i32)? != process.supervisor
        {
            return Err(Status::failed_precondition(
                "supervisor monitor no longer has a live controller",
            ));
        }
        let helper = observed_process(std::process::id() as i32)?;
        process.cleanup.validate_helper_identity()?;
        if helper != process.cleanup.helper || helper.uid != 0 || helper.gid != 0 {
            return Err(Status::permission_denied("root helper identity changed"));
        }
        process
            .cleanup
            .helper_audit_token
            .validate_peer(current_audit_token()?)?;
        process.nonces.insert(request.nonce.clone());
        let evidence = crate::backend::NativeCleanupEvidence {
            receipt: process.receipt.clone(),
            watcher: WatcherProof {
                version: 1,
                nonce: request.nonce,
                descriptor_sha256: request.descriptor_sha256,
                receipt_sha256: request.receipt_sha256,
                helper,
                supervisor: process.supervisor.clone(),
                generation: generation.to_owned(),
                session_id: descriptor.session_id,
            },
        };
        Ok(evidence)
    }

    /// Record that this generation's supervisor, after passing its boundary
    /// confirm, started its gateway session.
    fn gateway_attached(
        &mut self,
        sandbox_id: &str,
        generation: &str,
        peer: &ProcessIdentity,
        persist: impl FnOnce(&HelperConfig, &Lease) -> Result<(), Status>,
    ) -> Result<(), Status> {
        let lease = self
            .leases
            .get(sandbox_id)
            .ok_or_else(|| Status::permission_denied("assurance lease is absent"))?;
        let process = self
            .live
            .get(sandbox_id)
            .ok_or_else(|| Status::failed_precondition("supervisor monitor is not registered"))?;
        if lease.phase != Phase::Running
            || lease.generation != generation
            || peer != &process.supervisor
            || process.nonces.is_empty()
        {
            return Err(Status::permission_denied(
                "gateway attachment does not come from this generation's confirmed supervisor",
            ));
        }
        self.record_attachment(sandbox_id, persist)
    }

    /// Persist the current generation's gateway attachment once. This is the
    /// helper's only signal that its supervisor got past startup.
    fn record_attachment(
        &mut self,
        sandbox_id: &str,
        persist: impl FnOnce(&HelperConfig, &Lease) -> Result<(), Status>,
    ) -> Result<(), Status> {
        let mut lease = self
            .leases
            .get(sandbox_id)
            .ok_or_else(|| Status::permission_denied("assurance lease is absent"))?
            .clone();
        if lease.attached {
            return Ok(());
        }
        lease.attached = true;
        persist(&self.config, &lease)?;
        self.leases.insert(lease.sandbox_id.clone(), lease);
        Ok(())
    }

    /// Recheck a qualification report from the registered supervisor.
    ///
    /// Passed evidence must name this lease's qualification descriptor, a
    /// challenge nonce this helper answered, and the rehearsed receipt.
    fn check_qualification_report(
        &self,
        sandbox_id: &str,
        generation: &str,
        peer: &ProcessIdentity,
        report: &QualificationReport,
    ) -> Result<(), Status> {
        let lease = self
            .leases
            .get(sandbox_id)
            .ok_or_else(|| Status::permission_denied("qualification lease is absent"))?;
        let process = self
            .live
            .get(sandbox_id)
            .ok_or_else(|| Status::failed_precondition("supervisor monitor is not registered"))?;
        let descriptor = lease
            .descriptor
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("qualification lacks a descriptor"))?;
        if sandbox_id != QUALIFICATION_ID
            || lease.phase != Phase::Running
            || lease.generation != generation
            || peer != &process.supervisor
        {
            return Err(Status::permission_denied(
                "qualification report does not come from the running qualification",
            ));
        }
        let QualificationReport::Passed(evidence) = report else {
            return Ok(());
        };
        if evidence.descriptor_sha256 != descriptor_digest(descriptor)?
            || !process.nonces.contains(&evidence.nonce)
            || evidence.cleanup.watcher.nonce != evidence.nonce
            || evidence.cleanup.receipt.digest()? != process.cleanup.receipt_sha256
            || evidence.profile != descriptor.profile
        {
            return Err(Status::permission_denied(
                "qualification evidence does not name this launch, its challenge, or its receipt",
            ));
        }
        Ok(())
    }

    fn reap(&mut self) -> Result<(), Status> {
        let mut exited = Vec::new();
        for (id, process) in &mut self.live {
            let launcher_exited = process
                .child
                .try_wait()
                .map_err(io_status("monitor owned supervisor child"))?
                .is_some();
            // launchctl may keep a distinct parent process. Observe the real
            // supervisor as well; a wrapper's survival must not retain a lease.
            let supervisor_live = observed_process(process.supervisor.pid as i32)
                .is_ok_and(|identity| identity == process.supervisor);
            if launcher_exited || !supervisor_live {
                exited.push(id.clone());
            }
        }
        for id in exited {
            let Some(lease) = self.leases.get(&id) else {
                return Err(Status::data_loss("live process has no account lease"));
            };
            self.stop(&HostTarget {
                sandbox_id: id,
                runtime_identity: lease.runtime_identity.clone(),
            })?;
        }
        if self.last_recovery_attempt.elapsed() >= Duration::from_secs(10) {
            self.last_recovery_attempt = std::time::Instant::now();
            let pending: Vec<Lease> = self
                .leases
                .values()
                .filter(|lease| {
                    lease.phase == Phase::Quarantined
                        && lease.descriptor.is_some()
                        && !self.live.contains_key(&lease.sandbox_id)
                })
                .cloned()
                .collect();
            for mut lease in pending {
                // Startup may have observed a surviving root worker and kept
                // quarantine only in memory. The fresh operation fence now
                // permits persisting revocation before any cleanup worker runs.
                persist(&self.config, &lease)?;
                if self.clean_account(&lease).is_ok() {
                    self.proxy_reservations.remove(&lease.sandbox_id);
                    lease.phase = Phase::Stopped;
                    persist(&self.config, &lease)?;
                    self.leases.insert(lease.sandbox_id.clone(), lease);
                }
            }
        }
        Ok(())
    }
}

async fn serve_assurance(pending: PendingAssurance, engine: Arc<LeaseSlot<Engine>>) {
    let PendingAssurance {
        listener,
        mut cancel,
        sandbox_id,
        generation,
        report,
    } = pending;
    // Only a qualification launch has a sender; the first accepted or
    // rejected report consumes it.
    let report = Arc::new(std::sync::Mutex::new(report));
    let listener = match UnixListener::from_std(listener) {
        Ok(listener) => listener,
        Err(_) => {
            tracing::error!("cleanup assurance listener could not start");
            return;
        }
    };
    let connections = Arc::new(tokio::sync::Semaphore::new(4));
    loop {
        let accepted = tokio::select! {
            _ = &mut cancel => return,
            result = listener.accept() => result,
        };
        let Ok((mut stream, _)) = accepted else {
            tracing::error!("cleanup assurance accept failed");
            return;
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let Ok(peer) = socket_peer_identity(&stream) else {
            continue;
        };
        let engine = engine.clone();
        let sandbox_id = sandbox_id.clone();
        let generation = generation.clone();
        let report = report.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result = match read_frame::<AssuranceMessage>(&mut stream).await {
                Ok(AssuranceMessage::Challenge(request)) => {
                    run_lease_operation(engine, move |state| {
                        state.assure(&sandbox_id, &generation, &peer, request)
                    })
                    .await
                    .map(AssuranceResponse::Evidence)
                }
                Ok(AssuranceMessage::Qualification(outcome)) => receive_qualification_report(
                    engine, report, sandbox_id, generation, peer, outcome,
                )
                .await
                .map(|()| AssuranceResponse::Accepted),
                Ok(AssuranceMessage::Attached) => run_lease_operation(engine, move |state| {
                    state.gateway_attached(&sandbox_id, &generation, &peer, persist)
                })
                .await
                .map(|()| AssuranceResponse::Accepted),
                Err(error) => Err(error),
            };
            let response = match result {
                Ok(response) => response,
                Err(error) => {
                    tracing::warn!(code = ?error.code(), message = error.message(), "cleanup assurance challenge failed");
                    AssuranceResponse::Error {
                        code: error.code() as i32,
                        message: error.message().to_owned(),
                    }
                }
            };
            if write_frame(&mut stream, &response).await.is_ok() {
                // The supervisor re-reads this socket's peer audit token after
                // the response. Darwin fails that query once the peer closes,
                // so hold the connection until the client closes it.
                let mut closed = [0_u8; 1];
                let _ = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut closed)).await;
            }
        });
    }
}

// sockaddr_un.sun_path is short on Darwin, so launch runtimes live under the
// short, root-owned control socket directory rather than the state path.
fn runtime_directory(config: &HelperConfig, uid: u32) -> Result<PathBuf, Status> {
    Ok(config
        .socket
        .parent()
        .ok_or_else(|| Status::failed_precondition("socket has no parent"))?
        .join("leases")
        .join(uid.to_string()))
}

/// Remove a launch runtime tree, which holds a copy of the gateway client key.
fn remove_runtime_directory(
    path: &Path,
    protected: impl FnOnce(&Path) -> Result<(), Status>,
) -> Result<(), Status> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_status("inspect lease runtime directory")(error)),
    }
    protected(path)?;
    // remove_dir_all unlinks symlinks inside the tree without following them.
    if std::fs::remove_dir_all(path).is_err() {
        // The account owns `run/` and can set `uchg` there; root clears it.
        clear_file_flags(path).map_err(io_status("clear lease runtime flags"))?;
        std::fs::remove_dir_all(path).map_err(io_status("remove lease runtime directory"))?;
    }
    Ok(())
}

unsafe extern "C" {
    // libSystem's lchflags(2); the libc crate does not bind it for Apple.
    fn lchflags(path: *const libc::c_char, flags: libc::c_uint) -> libc::c_int;
}

/// Clear the file flags of a tree without following links.
fn clear_file_flags(path: &Path) -> std::io::Result<()> {
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: name is NUL-terminated; lchflags never follows a final link.
    if unsafe { lchflags(name.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if std::fs::symlink_metadata(path)?.is_dir() {
        for entry in std::fs::read_dir(path)? {
            clear_file_flags(&entry?.path())?;
        }
    }
    Ok(())
}

fn container_path(account: &crate::account::AccountLease) -> PathBuf {
    account
        .home
        .join("Library/Containers/com.nvidia.openshell.appsandbox.runner/Data")
}

struct SupervisorRuntimePaths {
    ssh: PathBuf,
    health: PathBuf,
    main_exit: PathBuf,
}

fn check_socket_path(path: &Path) -> Result<(), Status> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute() || bytes.contains(&0) || bytes.len() >= DARWIN_SOCKET_PATH_BYTES {
        return Err(Status::failed_precondition(
            "Unix socket path exceeds Darwin capacity or is not absolute",
        ));
    }
    Ok(())
}

fn supervisor_runtime_paths(runtime: &Path) -> Result<SupervisorRuntimePaths, Status> {
    let paths = SupervisorRuntimePaths {
        ssh: runtime.join("ssh.sock"),
        health: runtime.join("health.sock"),
        main_exit: runtime.join("main.exit"),
    };
    check_socket_path(&paths.ssh)?;
    check_socket_path(&paths.health)?;
    // The supervisor derives its backend socket from the health socket's
    // directory. Check it here so a too-long path fails before launch.
    check_socket_path(&runtime.join(BACKEND_SOCKET_NAME))?;
    Ok(paths)
}
fn chown_owned_directory(path: &Path, uid: u32, gid: u32) -> Result<(), Status> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(io_status("open owned directory"))?;
    let metadata = file
        .metadata()
        .map_err(io_status("inspect owned directory"))?;
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(Status::failed_precondition(
            "owned directory is not private",
        ));
    }
    // SAFETY: ownership changes apply to the already-opened directory object.
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
        return Err(io_status("set directory identity")(
            std::io::Error::last_os_error(),
        ));
    }
    Ok(())
}
fn prepare_container(account: &crate::account::AccountLease) -> Result<(), Status> {
    // This runs only immediately after creating a fresh, no-login account and
    // before any process adopts its credentials. openat never follows links.
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&account.home)
        .map_err(io_status("open fresh account home"))?;
    for component in [
        c"Library",
        c"Containers",
        c"com.nvidia.openshell.appsandbox.runner",
        c"Data",
    ] {
        // SAFETY: the parent FD and NUL-terminated fixed component are valid.
        if unsafe { libc::mkdirat(directory.as_raw_fd(), component.as_ptr(), 0o700) } != 0 {
            return Err(io_status("create fresh app container")(
                std::io::Error::last_os_error(),
            ));
        }
        // SAFETY: openat returns a new FD; O_NOFOLLOW excludes a final symlink.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                component.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io_status("open fresh app container")(
                std::io::Error::last_os_error(),
            ));
        }
        // SAFETY: fd was newly returned by openat and ownership transfers here.
        directory = unsafe { File::from_raw_fd(fd) };
        // SAFETY: this FD names the new directory, independent of its pathname.
        if unsafe { libc::fchown(directory.as_raw_fd(), account.uid, account.gid) } != 0 {
            return Err(io_status("assign app container")(
                std::io::Error::last_os_error(),
            ));
        }
    }
    Ok(())
}
fn launch_fd(directory: &Path, launch: &SupervisorLaunchConfig) -> Result<File, Status> {
    let bytes =
        serde_json::to_vec(launch).map_err(|_| Status::internal("encode supervisor launch"))?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(Status::resource_exhausted(
            "supervisor launch exceeds limit",
        ));
    }
    let path = directory.join(format!(".launch-{}", Uuid::new_v4()));
    write_new(&path, &bytes, 0, 0o600)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(io_status("reopen read-only launch document"))?;
    std::fs::remove_file(&path).map_err(io_status("unlink launch document"))?;
    Ok(file)
}
pub(crate) fn pipe() -> Result<(File, File), Status> {
    let mut fds = [-1; 2];
    // SAFETY: pipe receives two valid output slots; successful FDs are unique.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io_status("create lifetime pipe")(
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: both descriptors were created by pipe and each transfers once.
    let read = unsafe { File::from_raw_fd(fds[0]) };
    let write = unsafe { File::from_raw_fd(fds[1]) };
    for file in [&read, &write] {
        // SAFETY: fcntl changes only this owned descriptor's exec inheritance.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io_status("protect pipe inheritance")(
                std::io::Error::last_os_error(),
            ));
        }
    }
    Ok((read, write))
}
fn duplicate_high(file: &File) -> Result<OwnedFd, Status> {
    // SAFETY: fcntl creates a distinct descriptor above the destination slots.
    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
    if fd < 0 {
        return Err(io_status("duplicate launch descriptor")(
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: the descriptor is newly allocated and uniquely owned.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn duplicate_into_vacant_descriptor(source: &OwnedFd, target: RawFd) -> Result<OwnedFd, Status> {
    if source.as_raw_fd() < 20 {
        return Err(Status::permission_denied(
            "launch proof is not held above reserved descriptors",
        ));
    }
    // SAFETY: F_GETFD only inspects the destination. An occupied descriptor may
    // still own a lease fence and must never be silently replaced with dup2.
    if unsafe { libc::fcntl(target, libc::F_GETFD) } >= 0
        || std::io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
    {
        return Err(Status::permission_denied(
            "launch proof destination is still occupied",
        ));
    }
    // SAFETY: this runs only in the single-threaded launch worker. The high
    // source is owned, and the fixed destination was proved closed above.
    if unsafe { libc::dup2(source.as_raw_fd(), target) } < 0 {
        return Err(io_status("retain supervisor launch proof")(
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: successful dup2 created a new live descriptor owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(target) })
}

fn handoff_launch_proof(source: OwnedFd, supervisor: &ProcessIdentity) -> Result<OwnedFd, Status> {
    // Recheck every permanent credential through observed_process before any
    // operation that can populate descriptor6. Root never reaches this handoff.
    if supervisor.uid == 0
        || supervisor.gid == 0
        || observed_process(std::process::id() as i32)? != *supervisor
    {
        return Err(Status::permission_denied(
            "launch proof handoff precedes permanent credential drop",
        ));
    }
    let target =
        duplicate_into_vacant_descriptor(&source, crate::launch_proof::SUPERVISOR_PROOF_FD)?;
    // dup2 clears CLOEXEC for this one exec; the high descriptor is never
    // inherited. The supervisor promptly restores CLOEXEC on its retained copy.
    drop(source);
    Ok(target)
}

pub(crate) fn inherit_fds(
    command: &mut Command,
    config: &File,
    life: &File,
    ack: &File,
) -> Result<(), Status> {
    let config = duplicate_high(config)?;
    let life = duplicate_high(life)?;
    let ack = duplicate_high(ack)?;
    // SAFETY: only async-signal-safe dup2 runs after fork. Sources live in this
    // closure and are above all destinations, so duplication cannot alias them.
    unsafe {
        command.pre_exec(move || {
            for (source, target) in [
                (config.as_raw_fd(), 3),
                (life.as_raw_fd(), 4),
                (ack.as_raw_fd(), 5),
            ] {
                if libc::dup2(source, target) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

pub(crate) fn spawn_launch_command(mut command: Command) -> Result<Child, Status> {
    let child = command
        .spawn()
        .map_err(io_status("launch dedicated supervisor child"))?;
    // spawn borrows Command, leaving the pre_exec closure and its duplicated
    // pipe writers alive in this parent. Close them before waiting for EOF.
    drop(command);
    Ok(child)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SupervisorExecAck {
    version: u32,
    descriptor_sha256: String,
    receipt_sha256: String,
    supervisor: ProcessIdentity,
}

fn read_supervisor_ack(
    mut read: File,
    descriptor: &NativeDescriptor,
    receipt_sha256: &str,
) -> Result<ProcessIdentity, Status> {
    let bytes = read_exec_ack_bytes(&mut read, Duration::from_secs(30), 4096)?;
    let ack: SupervisorExecAck = serde_json::from_slice(&bytes)
        .map_err(|_| Status::failed_precondition("invalid supervisor exec acknowledgement"))?;
    if ack.version != 1
        || ack.descriptor_sha256 != descriptor_digest(descriptor)?
        || ack.receipt_sha256 != receipt_sha256
        || ack.supervisor.uid != descriptor.uid
        || ack.supervisor.gid != descriptor.gid
        || ack.supervisor.pid == 0
        || ack.supervisor.pid > i32::MAX as u32
        || observed_process(ack.supervisor.pid as i32)? != ack.supervisor
    {
        return Err(Status::permission_denied(
            "supervisor exec acknowledgement has stale credentials",
        ));
    }
    Ok(ack.supervisor)
}

#[cfg(test)]
fn read_launch_ack(mut read: File) -> Result<(), Status> {
    read_launch_ack_before(&mut read, Duration::from_secs(30))
}

#[cfg(test)]
fn read_launch_ack_before(read: &mut File, timeout: Duration) -> Result<(), Status> {
    const SUCCESS: &[u8] = b"appsandbox-supervisor-exec\n";
    let bytes = read_exec_ack_bytes(read, timeout, SUCCESS.len())?;
    if bytes != SUCCESS {
        return Err(Status::failed_precondition(
            "launchctl did not preserve the authenticated launch descriptors",
        ));
    }
    Ok(())
}

// Only EOF proves CLOEXEC closed the trusted writer. An exec failure appends
// an invalid suffix, and a retained writer must time out rather than look ready.
fn read_exec_ack_bytes(
    read: &mut File,
    timeout: Duration,
    maximum: usize,
) -> Result<Vec<u8>, Status> {
    let deadline = std::time::Instant::now() + timeout;
    let mut bytes = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(Status::deadline_exceeded(
                "supervisor exec acknowledgement timed out",
            ));
        }
        let mut poll = libc::pollfd {
            fd: read.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP,
            revents: 0,
        };
        // SAFETY: poll receives one initialized descriptor record.
        let ready =
            unsafe { libc::poll(&mut poll, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(io_status("poll exec acknowledgement")(
                std::io::Error::last_os_error(),
            ));
        }
        if ready == 0 {
            continue;
        }
        let mut chunk = [0; 64];
        let count = read
            .read(&mut chunk)
            .map_err(io_status("read exec acknowledgement"))?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
        if bytes.len() > maximum {
            return Err(Status::failed_precondition("supervisor exec failed"));
        }
    }
    Ok(bytes)
}

/// Run the authenticated root daemon until terminated by its service manager.
///
/// # Errors
/// Fails before listening if installed artifacts or retained account records
/// cannot be trusted. A failed client cannot cancel a committed host operation.
pub async fn serve(config: HelperConfig) -> Result<(), Status> {
    require_root()?;
    // A daemon outside the qualified system signing-service contract must not
    // expose a listener that could accept a native launch request.
    authenticate_system_taskgated()?;
    if !loopback_host(&config.tls_server_name) {
        tracing::warn!(endpoint = %config.endpoint, "gateway endpoint is not loopback");
    }
    let socket = config.socket.clone();
    let operator_uid = config.operator_uid;
    let engine = tokio::task::spawn_blocking(move || Engine::open(config))
        .await
        .map_err(|_| Status::internal("helper initialization task failed"))??;
    let registry = Arc::new(EngineRegistry::from_engine(engine));
    // Listen at once; Provision and Start wait for this result.
    start_qualification(&registry);
    match std::fs::symlink_metadata(&socket) {
        Ok(metadata) => {
            use std::os::unix::fs::FileTypeExt;
            // The configuration check proved the parent root-owned and closed
            // to other writers, so a socket here is this helper's own from an
            // earlier run. Its owner is not checked: it is root's when that
            // run stopped before assigning it, and a previous operator's after
            // an upgrade changed the operator, and refusing either would fail
            // every restart.
            if !metadata.file_type().is_socket() {
                return Err(Status::failed_precondition(
                    "unexpected control socket object",
                ));
            }
            std::fs::remove_file(&socket).map_err(io_status("remove stale helper socket"))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_status("inspect helper socket")(error)),
    }
    let listener = UnixListener::bind(&socket).map_err(io_status("bind root helper socket"))?;
    let socket_name = std::ffi::CString::new(socket.as_os_str().as_encoded_bytes())
        .map_err(|_| Status::failed_precondition("invalid socket pathname"))?;
    // SAFETY: the path names our socket in a protected, root-owned directory.
    if unsafe { libc::chown(socket_name.as_ptr(), operator_uid, 0) } != 0 {
        return Err(io_status("assign helper socket")(
            std::io::Error::last_os_error(),
        ));
    }
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(io_status("restrict helper socket"))?;
    let monitor = registry.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        loop {
            interval.tick().await;
            match monitor.scheduler.snapshot() {
                Ok(slots) => {
                    for slot in slots {
                        schedule_lease_monitor(slot, |engine| {
                            let Some(id) = engine.leases.keys().next().cloned() else {
                                return Ok(());
                            };
                            engine.fenced_operation(&id, |engine| engine.reap())
                        });
                    }
                }
                Err(_) => tracing::error!("helper lease registry cannot be monitored"),
            }
        }
    });
    let connections = Arc::new(tokio::sync::Semaphore::new(8));
    loop {
        let mut stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) if transient_accept_error(&error) => {
                // Returning ends the daemon, and every supervisor then exits
                // on its liveness pipe. Descriptor and memory pressure pass.
                tracing::error!(%error, "helper cannot accept a client; retrying");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            Err(error) => return Err(io_status("accept helper client")(error)),
        };
        if authenticate_peer(&stream, operator_uid).is_err() {
            continue;
        }
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let registry = registry.clone();
        tokio::spawn(async move {
            let request = read_request(&mut stream).await;
            // The permits bound idle reads. A create waiting for qualification
            // must not keep Stop, Delete and Inspect from being read.
            drop(permit);
            let result = match request {
                Ok(request) => dispatch_request(registry, request).await,
                Err(error) => Err(error),
            };
            let response = match result {
                Ok(response) => response,
                Err(error) => {
                    tracing::warn!(code = ?error.code(), message = %error.message(), "helper request failed");
                    Response::Error {
                        code: error.code() as i32,
                        message: error.message().to_owned(),
                    }
                }
            };
            let _ = write_frame(&mut stream, &response).await;
        });
    }
}

/// Whether an `accept` failure passes while the listener stays usable: the
/// descriptor tables or socket buffers are full, or the client gave up
/// before it was accepted.
fn transient_accept_error(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::ECONNABORTED)
    )
}

async fn read_request(stream: &mut UnixStream) -> Result<Request, Status> {
    tokio::time::timeout(REQUEST_READ_TIMEOUT, read_frame(stream))
        .await
        .map_err(|_| Status::deadline_exceeded("helper request read timed out"))?
}

type ReportSender =
    Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<QualificationReport>>>>;

/// Check a qualification report and hand it to the waiting run. A rejected
/// report is recorded as an evidence failure, so the run never waits it out.
async fn receive_qualification_report(
    engine: Arc<LeaseSlot<Engine>>,
    sender: ReportSender,
    sandbox_id: String,
    generation: String,
    peer: ProcessIdentity,
    report: QualificationReport,
) -> Result<(), Status> {
    let Some(sender) = sender
        .lock()
        .map_err(|_| Status::internal("qualification report channel poisoned"))?
        .take()
    else {
        return Err(Status::failed_precondition(
            "this launch has no pending host qualification report",
        ));
    };
    let checked = report.clone();
    let result = run_lease_operation(engine, move |state| {
        state.check_qualification_report(&sandbox_id, &generation, &peer, &checked)
    })
    .await;
    let delivered = match &result {
        Ok(()) => report,
        Err(error) => QualificationReport::Failed {
            stage: "evidence".to_owned(),
            message: error.message().to_owned(),
        },
    };
    // The run may have timed out and dropped its receiver; nothing waits then.
    let _ = sender.send(delivered);
    result
}

/// Start a qualification unless one is running. Creates wait for its result.
fn start_qualification(registry: &Arc<EngineRegistry>) {
    let Ok(mut running) = registry.qualifying.lock() else {
        tracing::error!("host qualification state poisoned");
        return;
    };
    if *running {
        return;
    }
    *running = true;
    registry.qualification.send_replace(None);
    let registry = registry.clone();
    tokio::spawn(async move {
        let mut qualified = run_qualification(&registry).await;
        for delay in QUALIFICATION_RETRY_DELAYS {
            if !retry_qualification(&qualified.record.result) {
                break;
            }
            tracing::warn!(result = ?qualified.record.result, retry_in_secs = delay.as_secs(), "host qualification failed; retrying");
            tokio::time::sleep(delay).await;
            qualified = run_qualification(&registry).await;
        }
        let qualified = Arc::new(qualified);
        match &qualified.record.result {
            QualificationResult::Passed => {
                tracing::info!(sha256 = %qualified.sha256, "host qualification passed")
            }
            QualificationResult::Failed { stage, message } => {
                tracing::error!(stage, message, "host qualification failed")
            }
        }
        // Publish and clear the flag together, so a new trigger cannot be
        // overwritten by this older result.
        if let Ok(mut running) = registry.qualifying.lock() {
            registry.qualification.send_replace(Some(qualified));
            *running = false;
        }
    });
}

/// Whether a failed run is worth repeating. Host facts (`inputs`,
/// `preconditions`) change only with a reboot or reinstall; other stages can
/// fail on process churn or launchd timing.
fn retry_qualification(result: &QualificationResult) -> bool {
    matches!(result, QualificationResult::Failed { stage, .. }
        if !matches!(stage.as_str(), "inputs" | "preconditions"))
}

/// One qualification run: measure inputs, check preconditions, launch the
/// qualification supervisor, wait for its report, stop it, write the record.
async fn run_qualification(registry: &Arc<EngineRegistry>) -> Qualified {
    let started_at = unix_millis();
    let config = registry.config.clone();
    let measured = tokio::task::spawn_blocking(move || {
        let inputs = at("inputs", QualificationInputs::measure(&config))?;
        at("preconditions", check_host_preconditions(&inputs))?;
        Ok(inputs)
    })
    .await
    .unwrap_or_else(|_| Err(("inputs", Status::internal("qualification task failed"))));
    let (inputs, outcome) = match measured {
        Ok(inputs) => {
            let outcome = qualify_with_supervisor(registry, &inputs).await;
            (inputs, outcome)
        }
        Err(failure) => (QualificationInputs::default(), Err(failure)),
    };
    let (result, evidence, receipt) = match outcome {
        Ok((evidence, receipt)) => (QualificationResult::Passed, Some(evidence), Some(receipt)),
        Err((stage, error)) => (
            QualificationResult::Failed {
                stage: stage.to_owned(),
                message: error.message().to_owned(),
            },
            None,
            None,
        ),
    };
    let mut record = QualificationRecord {
        version: 1,
        inputs,
        result,
        evidence_sha256: evidence
            .as_ref()
            .and_then(|evidence| serde_json::to_vec(evidence).ok())
            .map(|bytes| sha256(&bytes)),
        cleanup_receipt_sha256: receipt.as_ref().and_then(|receipt| receipt.digest().ok()),
        started_at,
        finished_at: unix_millis(),
        evidence,
    };
    let config = registry.config.clone();
    let written = record.clone();
    let sha256 = match tokio::task::spawn_blocking(move || write_record(&config, &written)).await {
        Ok(Ok(sha256)) => sha256,
        Ok(Err(error)) => {
            record.result = QualificationResult::Failed {
                stage: "record".to_owned(),
                message: error.message().to_owned(),
            };
            String::new()
        }
        Err(_) => {
            record.result = QualificationResult::Failed {
                stage: "record".to_owned(),
                message: "record task failed".to_owned(),
            };
            String::new()
        }
    };
    let receipt = receipt.filter(|_| record.result == QualificationResult::Passed);
    // Creates need only the summary; the file keeps the evidence.
    record.evidence = None;
    Qualified {
        sha256,
        record,
        receipt,
    }
}

async fn qualify_with_supervisor(
    registry: &Arc<EngineRegistry>,
    inputs: &QualificationInputs,
) -> Staged<(crate::backend::NativePreflightEvidence, CleanupReceipt)> {
    let slot = at("account", registry.slot(QUALIFICATION_ID))?;
    let launch_inputs = inputs.clone();
    let (launched, pending) = run_lease_operation(slot.clone(), move |state| {
        let launched = state
            .fenced_operation(QUALIFICATION_ID, |state| Ok(state.qualify(&launch_inputs)))
            .unwrap_or_else(|error| Err(("account", error)));
        let receipt = state
            .live
            .get(QUALIFICATION_ID)
            .map(|process| process.receipt.clone());
        Ok((
            launched.map(|report| (report, receipt)),
            state.take_assurance_listeners(),
        ))
    })
    .await
    .map_err(|error| ("launch", error))?;
    for listener in pending {
        tokio::spawn(serve_assurance(listener, slot.clone()));
    }
    let outcome = match launched {
        Ok((report, Some(receipt))) => {
            match tokio::time::timeout(OPERATION_TIMEOUT, report).await {
                Ok(Ok(QualificationReport::Passed(evidence))) => Ok((*evidence, receipt)),
                Ok(Ok(QualificationReport::Failed { stage, message })) => Err((
                    "supervisor",
                    Status::failed_precondition(format!(
                        "{}: {}",
                        stage.chars().take(64).collect::<String>(),
                        message.chars().take(4096).collect::<String>()
                    )),
                )),
                Ok(Err(_)) => Err((
                    "report",
                    Status::failed_precondition("qualification supervisor exited without a report"),
                )),
                Err(_) => Err((
                    "report",
                    Status::deadline_exceeded("qualification supervisor did not report in time"),
                )),
            }
        }
        Ok((_, None)) => Err((
            "launch",
            Status::internal("qualification receipt is missing"),
        )),
        Err(failure) => Err(failure),
    };
    // Never leave the qualification supervisor running, whatever it reported.
    let stopped = run_lease_operation(slot, |state| {
        state.fenced_operation(QUALIFICATION_ID, |state| {
            state.stop(&HostTarget {
                sandbox_id: QUALIFICATION_ID.to_owned(),
                runtime_identity: QUALIFICATION_ID.to_owned(),
            })
        })
    })
    .await;
    let outcome = outcome?;
    at("cleanup", stopped)?;
    Ok(outcome)
}

/// Wait for a passed qualification that matches the live host inputs.
///
/// A mismatch triggers one requalification. The wait is bounded by
/// `OPERATION_TIMEOUT`, before any lease lock is taken.
async fn qualified(registry: &Arc<EngineRegistry>) -> Result<Arc<Qualified>, Status> {
    let mut current = registry.qualification.subscribe();
    tokio::time::timeout(OPERATION_TIMEOUT, async {
        for attempt in 0..2 {
            let qualified = current
                .wait_for(Option::is_some)
                .await
                .map_err(|_| Status::internal("host qualification state closed"))?
                .clone()
                .ok_or_else(|| Status::internal("host qualification state is empty"))?;
            let config = registry.config.clone();
            let live = tokio::task::spawn_blocking(move || QualificationInputs::measure(&config))
                .await
                .map_err(|_| Status::internal("measure host inputs"))??;
            match admission(&qualified.record, &live) {
                Admission::Admit => return Ok(qualified),
                Admission::Refuse(message) => return Err(Status::failed_precondition(message)),
                Admission::Requalify if attempt == 0 => {
                    tracing::info!("host inputs changed since qualification; requalifying");
                    start_qualification(registry);
                }
                Admission::Requalify => {}
            }
        }
        Err(Status::failed_precondition(
            "host inputs changed again during requalification; run appsandbox-helper qualify",
        ))
    })
    .await
    .map_err(|_| Status::deadline_exceeded("timed out waiting for host qualification"))?
}

/// The sandbox a control request names: a gateway UUID, checked before any
/// account exists. This also keeps every case variant of the reserved
/// qualification ID off the case-insensitive lease store.
fn request_sandbox_id(request: &Request) -> Result<String, Status> {
    let id = match request {
        Request::Provision(value) | Request::Start(value) => &value.sandbox_id,
        Request::Inspect(value) | Request::Stop(value) | Request::Delete(value) => {
            &value.sandbox_id
        }
        Request::Qualify | Request::Status => {
            return Err(Status::internal("host-wide request names no sandbox"));
        }
    };
    if !crate::descriptor::canonical_sandbox_id(id) {
        return Err(Status::invalid_argument(
            "sandbox ID must be a canonical lowercase UUID",
        ));
    }
    Ok(id.clone())
}

async fn dispatch_request(
    registry: Arc<EngineRegistry>,
    request: Request,
) -> Result<Response, Status> {
    if matches!(request, Request::Status) {
        let reserved_accounts = registry
            .reserved_uids
            .lock()
            .map_err(|_| Status::internal("account reservation state poisoned"))?
            .len();
        let qualified = registry.qualification.borrow().clone();
        return Ok(Response::Status {
            value: HelperStatus {
                version: env!("CARGO_PKG_VERSION").to_owned(),
                account_capacity: (uid::MIN_DEDICATED_ID..=uid::MAX_DEDICATED_ID).count(),
                reserved_accounts,
                qualification: qualified.as_ref().map(|value| value.record.result.clone()),
                qualification_finished_at: qualified.as_ref().map(|value| value.record.finished_at),
            },
        });
    }
    if matches!(request, Request::Qualify) {
        start_qualification(&registry);
        let mut current = registry.qualification.subscribe();
        let qualified = current
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Status::internal("host qualification state closed"))?
            .clone()
            .ok_or_else(|| Status::internal("host qualification state is empty"))?;
        if qualified.sha256.is_empty() {
            return Err(Status::internal(format!(
                "host qualification record was not written: {:?}",
                qualified.record.result
            )));
        }
        return Ok(Response::Qualified {
            sha256: qualified.sha256.clone(),
            record: Box::new(qualified.record.clone()),
        });
    }
    let id = request_sandbox_id(&request)?;
    let qualified = match &request {
        Request::Provision(_) | Request::Start(_) => {
            let step = std::time::Instant::now();
            let qualified = qualified(&registry).await?;
            log_step(&id, "wait for host qualification", step);
            Some(qualified)
        }
        _ => None,
    };
    let slot = match &request {
        Request::Inspect(target) | Request::Stop(target) | Request::Delete(target) => {
            // A first Provision publishes its slot under the same registry lock.
            // A miss precedes that insertion. An existing slot goes through the
            // usual lease mutex and fence, even before the first lease is saved.
            let Some(slot) = registry.scheduler.get(&id)? else {
                target.validate()?;
                return Ok(if matches!(request, Request::Inspect(_)) {
                    Response::Instance { value: None }
                } else {
                    Response::Done
                });
            };
            slot
        }
        _ => registry.slot(&id)?,
    };
    let (response, pending) = run_lease_operation(slot.clone(), move |state| {
        let response =
            state.fenced_operation(&id, |state| state.request(request, qualified.as_deref()));
        Ok((response, state.take_assurance_listeners()))
    })
    .await?;
    // Running is already persisted and this lease's mutex has been released.
    // A challenge can now run even while another lease remains in Testing.
    for listener in pending {
        tokio::spawn(serve_assurance(listener, slot.clone()));
    }
    response
}

fn installed_lease(config: &HelperConfig, sandbox_id: &str) -> Result<Lease, Status> {
    if !logical_name(sandbox_id) {
        return Err(Status::invalid_argument("invalid cleanup lease identifier"));
    }
    let path = config
        .state_root
        .join("leases")
        .join(format!("{sandbox_id}.json"));
    let lease = decode_lease(&path, &bounded_file(&path, MAX_FRAME)?)?;
    if lease.sandbox_id != sandbox_id || !lease.account.home.starts_with(&config.home_root) {
        return Err(Status::data_loss("cleanup lease identity mismatch"));
    }
    crate::account::verify(&lease.account)?;
    Ok(lease)
}

/// Recover only the root-persisted test generation in a fresh helper process.
pub(crate) fn cleanup_test_context(
    sandbox_id: &str,
    nonce: &str,
) -> Result<
    (
        HelperConfig,
        crate::account::AccountLease,
        NativeDescriptor,
        LeaseFence,
    ),
    Status,
> {
    let config = HelperConfig::load_for_worker()?;
    let fence = LeaseFence::inherited(&config, sandbox_id)?;
    let (account, descriptor) = validate_cleanup_test_context(&config, sandbox_id, nonce, &fence)?;
    Ok((config, account, descriptor, fence))
}

pub(crate) fn validate_cleanup_test_context(
    config: &HelperConfig,
    sandbox_id: &str,
    nonce: &str,
    fence: &LeaseFence,
) -> Result<(crate::account::AccountLease, NativeDescriptor), Status> {
    fence.validate(config, sandbox_id)?;
    let lease = installed_lease(config, sandbox_id)?;
    if lease.phase != Phase::Testing
        || !valid_nonce(nonce)
        || lease.test_nonce.as_deref() != Some(nonce)
    {
        return Err(Status::permission_denied(
            "cleanup test is not the active leased generation",
        ));
    }
    let descriptor = lease
        .descriptor
        .ok_or_else(|| Status::failed_precondition("cleanup test lacks a descriptor"))?;
    descriptor
        .validate(config.operator_uid)
        .map_err(|_| Status::failed_precondition("cleanup test descriptor is invalid"))?;
    if descriptor.sandbox_id != sandbox_id
        || descriptor.generation.as_str() != lease.generation
        || descriptor.uid != lease.account.uid
        || descriptor.gid != lease.account.gid
        || descriptor.runner != config.runner.path
        || descriptor.runner_sha256 != config.runner.sha256
        || descriptor.inherit_helper_sha256 != config.inherit_helper.sha256
        || descriptor.helper_sha256 != config.helper.sha256
        || descriptor.supervisor_sha256 != config.supervisor.sha256
        || descriptor.preflight_control_sha256 != config.preflight_control.sha256
        || descriptor.assurance != config.assurance
    {
        return Err(Status::permission_denied(
            "cleanup test descriptor differs from its installation",
        ));
    }
    Ok((lease.account, descriptor))
}

/// Revoke launch admission and clean the complete lease UID using one path.
///
/// Production cleanup and disposable supervisor-loss tests call this function.
/// Root revokes the bootstrap domain but never signals a recovered PID. A fresh
/// installed worker permanently adopts the lease credentials before signaling.
pub(crate) fn cleanup_lease_processes(
    config: &HelperConfig,
    account: &crate::account::AccountLease,
    authority: &CleanupAuthority,
    fence: &LeaseFence,
) -> Result<(), Status> {
    require_root()?;
    fence.validate(config, &authority.sandbox_id)?;
    let lease = installed_lease(config, &authority.sandbox_id)?;
    authority.validate(&lease)?;
    if &lease.account != account
        || !matches!(
            lease.phase,
            Phase::Testing | Phase::Quarantined | Phase::Stopped
        )
    {
        return Err(Status::permission_denied(
            "cleanup requires an inactive verified lease",
        ));
    }
    let step = std::time::Instant::now();
    let domain_revocation = fixed_command_with_fence(
        "/bin/launchctl",
        &["bootout".into(), format!("user/{}", account.uid).into()],
        Some(fence),
    );
    log_cleanup_step(&authority.sandbox_id, "launchctl bootout", step);
    let step = std::time::Instant::now();
    verify_artifact(&config.helper, true)?;
    let executable = config
        .helper
        .path
        .to_str()
        .ok_or_else(|| Status::failed_precondition("non-UTF8 helper path"))?;
    let mut arguments = vec![
        "cleanup".into(),
        "--sandbox-id".into(),
        authority.sandbox_id.clone().into(),
        "--generation".into(),
        authority.generation.clone().into(),
    ];
    if let Some(nonce) = &authority.test_nonce {
        arguments.extend(["--test-nonce".into(), nonce.clone().into()]);
    }
    fixed_command_with_fence(executable, &arguments, Some(fence))?;
    log_cleanup_step(&authority.sandbox_id, "kill worker", step);
    let uid = DedicatedUid::new(account.uid, config.operator_uid)
        .map_err(|_| Status::data_loss("invalid cleanup UID"))?;
    let step = std::time::Instant::now();
    await_no_uid_processes(CLEANUP_PROOF_WAIT, || {
        cleanup_inventory_empty(uid::inspect_uid_processes(uid))
    })?;
    log_cleanup_step(&authority.sandbox_id, "UID process proof", step);
    // An empty process set cannot compensate for failure to revoke a launch
    // source. Keep that uncertainty visible to the lease owner.
    domain_revocation.map(|_| ())
}

/// Whether a UID inventory taken after cleanup is complete and empty.
///
/// Processes that die between scans keep the inventory from settling. That is
/// "not empty yet", and the wait repeats the inspection. Every other failure
/// leaves the inventory incomplete and ends the wait.
fn cleanup_inventory_empty(
    inventory: Result<Vec<uid::UidProcess>, uid::UidError>,
) -> Result<bool, Status> {
    match inventory {
        Ok(processes) => Ok(processes.is_empty()),
        Err(uid::UidError::UnstableSnapshot) => Ok(false),
        Err(_) => Err(Status::failed_precondition(
            "cannot prove cleanup completion",
        )),
    }
}

/// Wait until `empty` reports a complete, empty UID process inventory.
///
/// The same complete inventory decides as before; only the first rechecks
/// come sooner. `budget` counts only the sleeps between inspections, as the
/// former 100 polls of 50 ms did (5 s of sleep plus 100 inspections), so a
/// slow inspection on a loaded host doesn't shorten the tolerance. The
/// backoff schedule makes at least as many inspections as before.
fn await_no_uid_processes(
    mut budget: Duration,
    mut empty: impl FnMut() -> Result<bool, Status>,
) -> Result<(), Status> {
    let mut backoff = Backoff::new(Duration::from_millis(5), Duration::from_millis(50));
    loop {
        if empty()? {
            return Ok(());
        }
        if budget.is_zero() {
            return Err(Status::failed_precondition(
                "dedicated UID still has processes after cleanup",
            ));
        }
        backoff.sleep_within(&mut budget);
    }
}

/// Permanently adopt a verified lease in a fresh cleanup process, then signal.
///
/// # Errors
/// An altered account, invalid lease phase, incomplete inspection, or failed
/// credential drop leaves the lease quarantined. Call before creating threads.
pub fn cleanup(sandbox_id: &str, generation: &str, test_nonce: Option<&str>) -> Result<(), Status> {
    let config = HelperConfig::load_for_worker()?;
    let fence = LeaseFence::inherited(&config, sandbox_id)?;
    let lease = installed_lease(&config, sandbox_id)?;
    CleanupAuthority {
        sandbox_id: sandbox_id.to_owned(),
        generation: generation.to_owned(),
        test_nonce: test_nonce.map(str::to_owned),
    }
    .validate(&lease)?;
    if !matches!(
        lease.phase,
        Phase::Testing | Phase::Quarantined | Phase::Stopped
    ) {
        return Err(Status::failed_precondition("cleanup lease is not revoked"));
    }
    let uid = DedicatedUid::new(lease.account.uid, config.operator_uid)
        .map_err(|_| Status::data_loss("invalid cleanup identity"))?;
    uid::drop_and_kill(uid, lease.account.gid).map_err(|error| {
        Status::failed_precondition(format!("dedicated cleanup failed: {error}"))
    })?;
    // One broadcast does not reach a child that is still being forked, and
    // the helper only inspects after this worker exits. Repeat the broadcast
    // until the account is empty. The first broadcast above stays the
    // requirement: the helper's own complete inventory decides the result, so
    // a sweep that fails or runs out of time is not this worker's error.
    let _ = uid::sweep_own_uid_peers(uid, CLEANUP_SWEEP_WAIT);
    drop(fence);
    Ok(())
}

/// Delete the host-qualification lease and its account, as root, while the
/// helper service is stopped. Uninstall runs this before removing state.
///
/// It takes the installation's owner lock and uses the same stop, cleanup
/// and account-removal proof as a sandbox delete. The lease stays as a
/// retired tombstone that reserves its UID.
///
/// # Errors
/// Fails if the helper service still runs or cleanup cannot be proved.
pub fn retire_qualification() -> Result<(), Status> {
    let mut engine = Engine::open(HelperConfig::load_installed()?)?;
    let target = HostTarget {
        sandbox_id: QUALIFICATION_ID.to_owned(),
        runtime_identity: QUALIFICATION_ID.to_owned(),
    };
    engine
        .fenced_operation(QUALIFICATION_ID, |engine| {
            engine.request(Request::Delete(target), None)
        })
        .map(|_| ())
}

fn inherited_file(fd: RawFd, fifo: bool) -> Result<File, Status> {
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat receives valid storage; only initialized output is read.
    if unsafe { libc::fstat(fd, metadata.as_mut_ptr()) } != 0 {
        return Err(io_status("inspect launch descriptor")(
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: fstat initialized the structure after returning success.
    let metadata = unsafe { metadata.assume_init() };
    let expected = if fifo { libc::S_IFIFO } else { libc::S_IFREG };
    // SAFETY: F_GETFL only reads the descriptor's status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // This worker is still root. For an anonymous pipe Darwin reports the
    // caller's UID, so pipe ownership is not evidence of its creator. The
    // authenticated launch file and fixed inherited FD establish provenance.
    if metadata.st_uid != 0
        || metadata.st_mode & libc::S_IFMT != expected
        || flags < 0
        || flags & libc::O_ACCMODE != libc::O_RDONLY
        || (!fifo
            && (metadata.st_mode & 0o077 != 0
                || metadata.st_nlink != 0
                || metadata.st_size <= 0
                || metadata.st_size as u64 > MAX_FRAME as u64))
    {
        return Err(Status::permission_denied(
            "launch descriptor is not root-authenticated",
        ));
    }
    // SAFETY: this hidden child takes ownership of each fixed inherited FD once.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Enter a dedicated bootstrap context, drop credentials, then exec supervisor.
///
/// This hidden mode runs before any thread or async runtime exists. launchctl
/// changes bootstrap context only; this worker clears groups and all UID/GID
/// credentials explicitly and verifies them before executing the fixed binary.
///
/// # Errors
/// Fails closed if launchctl loses any required FD, a lease changes, or the
/// account is not permanently adopted. No workload command runs as root.
pub fn launch_child() -> Result<(), Status> {
    let config = HelperConfig::load_for_worker()?;
    let mut input = inherited_file(3, false)?;
    let life = inherited_file(4, true)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut input)
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_status("read supervisor launch"))?;
    let mut launch: SupervisorLaunchConfig = serde_json::from_slice(&bytes)
        .map_err(|_| Status::invalid_argument("invalid supervisor launch document"))?;
    let fence = LeaseFence::inherited(&config, &launch.sandbox_id)?;
    let lease = installed_lease(&config, &launch.sandbox_id)?;
    launch
        .cleanup
        .validate_receipt(&launch.descriptor, launch.mode)?;
    launch.cleanup.validate_helper_identity()?;
    let retained_cleanup = lease
        .cleanup
        .as_ref()
        .ok_or_else(|| Status::permission_denied("launch lease lacks measured cleanup"))?;
    if launch.version != LAUNCH_VERSION
        || (launch.mode == LaunchMode::Qualify) != (launch.sandbox_id == QUALIFICATION_ID)
        || (launch.mode == LaunchMode::Qualify) != launch.gateway.is_none()
        || launch.task_access_proof_sha256.is_some()
        || !launch.system_taskgated_authenticated
        || lease.phase != Phase::Launching
        || launch.operator_uid != config.operator_uid
        || lease.account.uid != launch.expected_uid
        || lease.account.gid != launch.expected_gid
        || lease.generation != launch.auth_bundle.runtime_generation.as_str()
        || launch.cleanup.socket != retained_cleanup.socket
        || launch.cleanup.helper != retained_cleanup.helper
        || launch.cleanup.helper_audit_token != retained_cleanup.helper_audit_token
        || launch.cleanup.receipt_sha256 != retained_cleanup.receipt_sha256
        || launch.cleanup.helper.uid != 0
        || launch.cleanup.helper.gid != 0
        || launch.cleanup.helper.pid > i32::MAX as u32
        || observed_process(launch.cleanup.helper.pid as i32)? != launch.cleanup.helper
        || lease
            .descriptor
            .as_ref()
            .map(|descriptor| descriptor.encode().map(|d| d.payload))
            .transpose()
            .map_err(|_| Status::data_loss("invalid lease descriptor"))?
            != Some(
                launch
                    .descriptor
                    .encode()
                    .map_err(|_| Status::invalid_argument("invalid launch descriptor"))?
                    .payload,
            )
    {
        return Err(Status::permission_denied(
            "supervisor launch does not match its root lease",
        ));
    }
    // launchctl may preserve its own process as the immediate parent. Derive
    // that PID here and verify root; never assume asuser behaves like exec.
    // SAFETY: getppid has no pointer arguments or side effects.
    let parent = unsafe { libc::getppid() };
    let identity = uid::inspect_process(parent)
        .map_err(|_| Status::permission_denied("cannot inspect privileged launch parent"))?;
    if identity.real_uid != 0 || identity.effective_uid != 0 || identity.saved_uid != 0 {
        return Err(Status::permission_denied(
            "supervisor launch parent is not root",
        ));
    }
    launch.helper_pid = parent;
    // This process keeps its PID and birth time through credential drop and
    // exec. Only the expected credentials change in the sealed proof record.
    let mut supervisor = observed_process(std::process::id() as i32)?;
    supervisor.uid = launch.expected_uid;
    supervisor.gid = launch.expected_gid;
    let proof = crate::launch_proof::RootNativeLaunchProof::create(
        &config.state_root,
        &launch.descriptor,
        launch.cleanup.helper_audit_token,
        &supervisor,
        &config.supervisor.path,
        launch.system_taskgated_authenticated,
    )
    .map_err(|_| Status::permission_denied("cannot seal native launch proof"))?;
    launch.task_access_proof_sha256 = Some(proof.digest().to_owned());
    let replacement = launch_fd(&config.state_root, &launch)?;
    // SAFETY: dup2 duplicates a live FD onto fixed descriptor3. This worker is
    // single-threaded and still owns input3; forget that stale owner afterward.
    if unsafe { libc::dup2(replacement.as_raw_fd(), 3) } < 0 {
        return Err(io_status("replace launch document")(
            std::io::Error::last_os_error(),
        ));
    }
    std::mem::forget(input);
    // Keep 3 and4 across exec, but close acknowledgement5 only on exec success.
    for fd in [3, 4]
        .into_iter()
        .chain(launch.proxy_addr.map(|_| crate::profile::PROXY_LISTENER_FD))
    {
        // SAFETY: these live descriptors are the authenticated launch inputs.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
            return Err(io_status("retain launch descriptor")(
                std::io::Error::last_os_error(),
            ));
        }
    }
    // SAFETY: fd5 was inherited from the root daemon as the launch ack writer.
    if unsafe { libc::fcntl(5, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io_status("protect exec acknowledgement")(
            std::io::Error::last_os_error(),
        ));
    }
    let uid = DedicatedUid::new(lease.account.uid, config.operator_uid)
        .map_err(|_| Status::data_loss("invalid launch identity"))?;
    drop_credentials(uid, lease.account.gid)?;
    // Root restart cannot advance this lease while we could still adopt its
    // UID later. After permanent adoption, the complete UID sweep covers us.
    // No supervisor or untrusted descendant inherits the root operation fence.
    drop(fence);
    // The root proof remained high and CLOEXEC while descriptor6 held the
    // generation fence. Never replace that slot until its owner has closed it.
    let proof = handoff_launch_proof(proof.into_fd(), &supervisor)?;
    // SAFETY: one owned inherited FD is transferred into this local writer.
    let mut ack = unsafe { File::from_raw_fd(5) };
    let acknowledgement = SupervisorExecAck {
        version: 1,
        descriptor_sha256: descriptor_digest(&launch.descriptor)?,
        receipt_sha256: launch.cleanup.receipt_sha256.clone(),
        supervisor: observed_process(std::process::id() as i32)?,
    };
    let acknowledgement = serde_json::to_vec(&acknowledgement)
        .map_err(|_| Status::internal("encode supervisor exec acknowledgement"))?;
    ack.write_all(&acknowledgement)
        .map_err(io_status("acknowledge credential drop"))?;
    let error = Command::new(&config.supervisor.path)
        .args(["--launch-fd", "3", "--parent-liveness-fd", "4"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .env("HOME", &lease.account.home)
        .exec();
    let _ = ack.write_all(b"exec-failed\n");
    drop(proof);
    drop(life);
    Err(io_status("exec installed supervisor")(error))
}

pub(crate) fn drop_credentials(uid: DedicatedUid, gid: u32) -> Result<(), Status> {
    require_root()?;
    if gid != uid.get() {
        return Err(Status::permission_denied(
            "launch requires matched dedicated UID and GID",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let mut task = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
        // SAFETY: proc_pidinfo receives exact storage for PROC_PIDTASKINFO.
        let count = unsafe {
            libc::proc_pidinfo(
                std::process::id() as i32,
                libc::PROC_PIDTASKINFO,
                0,
                task.as_mut_ptr().cast(),
                std::mem::size_of::<libc::proc_taskinfo>() as i32,
            )
        };
        if count != std::mem::size_of::<libc::proc_taskinfo>() as i32 {
            return Err(Status::failed_precondition(
                "cannot verify single-threaded launch worker",
            ));
        }
        // SAFETY: the exact record size was returned and initialized by kernel.
        if unsafe { task.assume_init() }.pti_threadnum != 1 {
            return Err(Status::failed_precondition(
                "launch worker already has multiple threads",
            ));
        }
        // SAFETY: credential mutations happen only in this freshly exec'd,
        // verified single-threaded root process, before any workload execution.
        if unsafe { libc::setgroups(0, std::ptr::null()) } != 0
            || unsafe { libc::setgid(gid) } != 0
            || unsafe { libc::setuid(uid.get()) } != 0
        {
            return Err(io_status("drop dedicated launch credentials")(
                std::io::Error::last_os_error(),
            ));
        }
        uid::verify_current_credentials(uid, gid).map_err(|_| {
            Status::permission_denied("dedicated launch credentials did not become permanent")
        })
    }
    #[cfg(not(target_os = "macos"))]
    Err(Status::unimplemented("dedicated launch requires macOS"))
}

#[cfg(test)]
#[allow(clippy::panic)] // Closures assert that a forbidden recovery path is never reached.
mod tests {
    use super::*;

    #[test]
    fn launch_fingerprint_preserves_legacy_leases_and_binds_new_options() -> Result<(), Status> {
        let request = HostLaunchRequest {
            sandbox_id: "id".into(),
            sandbox_name: "name".into(),
            runtime_identity: "runtime".into(),
            generation_id: "generation".into(),
            workspace: "default".into(),
            launch_authentication: vec![99],
            command: vec!["/bin/sh".into()],
            policy: Vec::new(),
            log_level: "info".into(),
            environment: BTreeMap::new(),
            tty: false,
            await_main_process_attachment: false,
            runtime_options: Default::default(),
        };
        let legacy =
            sha256(br#"["id","name","runtime","default","generation",["/bin/sh"],[],"info"]"#);
        assert_eq!(request.digest()?, legacy);
        let mut credentials = request.clone();
        credentials.launch_authentication = vec![1, 2, 3];
        assert_eq!(credentials.digest()?, legacy);
        let mut hashes = BTreeSet::from([legacy]);
        let mut environment = request.clone();
        environment
            .environment
            .insert("PROJECT".into(), "one".into());
        assert!(hashes.insert(environment.digest()?));
        environment
            .environment
            .insert("PROJECT".into(), "two".into());
        assert!(hashes.insert(environment.digest()?));
        let mut terminal = request.clone();
        terminal.tty = true;
        assert!(hashes.insert(terminal.digest()?));
        let mut foreground = request.clone();
        foreground.await_main_process_attachment = true;
        assert!(hashes.insert(foreground.digest()?));
        let mut policy = SandboxPolicy {
            version: 1,
            ..Default::default()
        };
        policy.network_policies.insert(
            "alpha".into(),
            openshell_core::proto::NetworkPolicyRule {
                name: "alpha".into(),
                ..Default::default()
            },
        );
        policy.network_policies.insert(
            "beta".into(),
            openshell_core::proto::NetworkPolicyRule {
                name: "beta".into(),
                ..Default::default()
            },
        );
        let ordered = |keys: [&str; 2]| {
            let mut bytes = SandboxPolicy {
                version: 1,
                ..Default::default()
            }
            .encode_to_vec();
            for key in keys {
                bytes.extend(
                    SandboxPolicy {
                        network_policies: [(key.into(), policy.network_policies[key].clone())]
                            .into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                );
            }
            bytes
        };
        let mut first = request.clone();
        first.policy = ordered(["alpha", "beta"]);
        let mut second = request;
        second.policy = ordered(["beta", "alpha"]);
        assert_ne!(first.policy, second.policy);
        assert_eq!(
            first.digest()?,
            second.digest()?,
            "map wire order is not a new launch"
        );
        policy.network_policies.remove("beta");
        second.policy = policy.encode_to_vec();
        assert_ne!(first.digest()?, second.digest()?);
        second.policy = vec![1];
        assert!(second.digest().is_err());
        Ok(())
    }

    #[test]
    fn taskgated_match_rejects_unrelated_dead_and_mixed_rights() {
        const SEND: u32 = 1 << 16;
        assert!(taskgated_ports_match(123, SEND, 123, SEND));
        for (endpoint, endpoint_type, inherited, inherited_type) in [
            (123, SEND, 124, SEND),
            (0, SEND, 0, SEND),
            (u32::MAX, SEND, u32::MAX, SEND),
            (123, SEND | (1 << 17), 123, SEND),
            (123, SEND, 123, SEND | (1 << 17)),
            (123, 1 << 18, 123, 1 << 18),
            (123, 1 << 20, 123, 1 << 20),
        ] {
            assert!(!taskgated_ports_match(
                endpoint,
                endpoint_type,
                inherited,
                inherited_type
            ));
        }
    }

    #[test]
    fn gateway_endpoint_accepts_only_https_host_and_port() -> Result<(), Status> {
        for (endpoint, server_name, loopback) in [
            ("https://localhost:18780", "localhost", true),
            ("https://127.0.0.1:8443", "127.0.0.1", true),
            ("https://[::1]:8443", "::1", true),
            ("https://gateway.example.com", "gateway.example.com", false),
            (
                "https://127.0.0.1.example.com",
                "127.0.0.1.example.com",
                false,
            ),
        ] {
            assert_eq!(gateway_server_name(endpoint)?, server_name);
            assert_eq!(loopback_host(server_name), loopback, "{endpoint}");
        }
        for endpoint in [
            "",
            "localhost:18780",
            "http://localhost:18780",
            "https://localhost:18780/",
            "https://localhost:18780/path",
            "https://localhost:18780?query",
            "https://user@localhost:18780",
            "https://localhost:",
            "https://localhost:0",
            "https://localhost:65536",
            "https://:18780",
            "https://bad host:18780",
            "https://[::1:18780",
            " https://localhost:18780",
        ] {
            let error = gateway_server_name(endpoint)
                .err()
                .ok_or_else(|| Status::internal(format!("accepted {endpoint:?}")))?;
            assert!(error.message().contains("https://host[:port]"));
        }
        Ok(())
    }

    fn installed_config() -> HelperConfig {
        let digest = "a".repeat(64);
        let artifact = |path: &str| TrustedArtifact {
            path: PathBuf::from(path),
            sha256: digest.clone(),
        };
        HelperConfig {
            version: HELPER_CONFIG_VERSION,
            operator_uid: 501,
            socket: PathBuf::from(CONTROL_SOCKET),
            state_root: PathBuf::from("/Library/Application Support/OpenShellAppSandbox/state"),
            home_root: PathBuf::from("/private/var/lib/openshell-appsandbox/homes"),
            helper: artifact("/install/appsandbox-helper"),
            supervisor: artifact("/install/appsandbox-supervisor"),
            preflight_control: artifact("/install/appsandbox-preflight-control"),
            runner: artifact("/install/runner"),
            inherit_helper: artifact("/install/helper"),
            assurance: NativeAssuranceHashes {
                native_probe: digest.clone(),
                native_ls: digest.clone(),
                native_capabilities: digest.clone(),
                inherited_probe: digest.clone(),
                inherited_ls: digest.clone(),
                inherited_capabilities: digest.clone(),
                handler_executable: digest.clone(),
                handler_info_plist: digest.clone(),
                handler_code_resources: digest.clone(),
            },
            runner_bundle: PathBuf::from("/install/AppSandboxRunner.app"),
            endpoint: "https://localhost:18780".to_owned(),
            tls_server_name: "localhost".to_owned(),
            tls_ca: artifact("/tls/ca.crt"),
            tls_cert: artifact("/tls/client.crt"),
            tls_key: artifact("/tls/client.key"),
        }
    }

    #[test]
    fn installed_config_errors_name_the_unsupported_field() -> Result<(), Status> {
        installed_config().check_fixed_fields()?;
        type Change = fn(&mut HelperConfig);
        let cases: [(Change, &str); 7] = [
            (
                |config| config.version = 1,
                "unsupported version 1, expected 2",
            ),
            (|config| config.operator_uid = 0, "unsupported operator_uid"),
            (
                |config| config.operator_uid = 62000,
                "unsupported operator_uid",
            ),
            (
                |config| config.socket = "/tmp/control.sock".into(),
                "unsupported socket",
            ),
            (
                |config| config.home_root = "/tmp".into(),
                "unsupported home_root",
            ),
            (
                |config| config.endpoint = "http://localhost:18780".into(),
                "endpoint: gateway endpoint \"http://localhost:18780\"",
            ),
            (
                |config| config.endpoint = "https://127.0.0.1:18780".into(),
                "unsupported tls_server_name \"localhost\", expected the endpoint host \"127.0.0.1\"",
            ),
        ];
        for (change, expected) in cases {
            let mut config = installed_config();
            change(&mut config);
            let error = config
                .check_fixed_fields()
                .err()
                .ok_or_else(|| Status::internal(format!("accepted {expected}")))?;
            assert!(
                error
                    .message()
                    .starts_with(&format!("{CONFIG_PATH}: {expected}")),
                "{}",
                error.message()
            );
        }
        let mut config = installed_config();
        config.state_root = "/tmp".into();
        assert!(config.check_fixed_fields().is_err());
        Ok(())
    }

    #[test]
    fn artifact_digest_mismatch_names_the_file_and_both_digests()
    -> Result<(), Box<dyn std::error::Error>> {
        let measured = sha256(&std::fs::read("/bin/ls")?);
        let expected = "0".repeat(64);
        let error = verify_artifact(
            &TrustedArtifact {
                path: PathBuf::from("/bin/ls"),
                sha256: expected.clone(),
            },
            true,
        )
        .err()
        .ok_or("changed artifact was accepted")?;
        assert_eq!(
            error.message(),
            format!("/bin/ls sha256 is {measured}, expected {expected}")
        );
        Ok(())
    }

    /// Verify `path` against `expected` through `cache`, as `verify_artifact`
    /// does after its ownership checks, and return how many hashes ran.
    fn verify_through(
        cache: &std::sync::Mutex<VerificationCache>,
        path: &Path,
        expected: &str,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        let mut file = File::open(path)?;
        let stamp = FileStamp::of(&file.metadata()?);
        verify_opened_artifact(cache, path, &mut file, &stamp, MAX_FRAME, expected)?;
        Ok(cache.lock().map_err(|_| "cache poisoned")?.hashes)
    }

    #[test]
    fn artifact_cache_skips_only_unchanged_verified_files() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let cache = std::sync::Mutex::new(VerificationCache::default());
        let runner = directory.path().join("runner");
        let control = directory.path().join("control");
        std::fs::write(&runner, b"runner bytes v1")?;
        std::fs::write(&control, b"control bytes")?;
        let runner_digest = sha256(b"runner bytes v1");
        let control_digest = sha256(b"control bytes");
        // First launch after helper start hashes every file.
        assert_eq!(verify_through(&cache, &runner, &runner_digest)?, 1);
        assert_eq!(verify_through(&cache, &control, &control_digest)?, 2);
        // An unchanged file with the same pinned digest is not read again.
        assert_eq!(verify_through(&cache, &runner, &runner_digest)?, 2);
        // A different pinned digest (a new installation) hashes again.
        assert!(verify_through(&cache, &runner, &"0".repeat(64)).is_err());
        assert_eq!(cache.lock().map_err(|_| "cache poisoned")?.hashes, 3);
        assert_eq!(verify_through(&cache, &runner, &runner_digest)?, 4);
        assert_eq!(verify_through(&cache, &runner, &runner_digest)?, 4);

        // Same-size tampering with the old mtime restored still changes ctime,
        // so the next launch re-hashes and rejects the file.
        let original = std::fs::metadata(&runner)?;
        std::fs::write(&runner, b"runner bytes v2")?;
        let times = [
            libc::timespec {
                tv_sec: original.atime(),
                tv_nsec: original.atime_nsec(),
            },
            libc::timespec {
                tv_sec: original.mtime(),
                tv_nsec: original.mtime_nsec(),
            },
        ];
        let name = std::ffi::CString::new(runner.as_os_str().as_encoded_bytes())?;
        // SAFETY: a valid NUL-terminated path and two initialized timespecs.
        assert_eq!(
            unsafe { libc::utimensat(libc::AT_FDCWD, name.as_ptr(), times.as_ptr(), 0) },
            0
        );
        let tampered = std::fs::metadata(&runner)?;
        assert_eq!(tampered.len(), original.len());
        assert_eq!(tampered.mtime(), original.mtime());
        assert_eq!(tampered.mtime_nsec(), original.mtime_nsec());
        let error = verify_through(&cache, &runner, &runner_digest)
            .err()
            .ok_or("changed artifact was accepted from the cache")?;
        assert!(error.to_string().contains("sha256 is"), "{error}");
        assert_eq!(cache.lock().map_err(|_| "cache poisoned")?.hashes, 5);
        // The rejected file left no entry: restoring the bytes re-hashes too.
        std::fs::write(&runner, b"runner bytes v1")?;
        assert_eq!(verify_through(&cache, &runner, &runner_digest)?, 6);

        // A replacement by rename has a new inode and is hashed again.
        let replacement = directory.path().join("replacement");
        std::fs::write(&replacement, b"control bytes")?;
        std::fs::rename(&replacement, &control)?;
        assert_eq!(verify_through(&cache, &control, &control_digest)?, 7);
        Ok(())
    }

    #[test]
    fn bundle_cache_requires_identical_member_stamps() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let bundle = directory.path().join("Runner.app");
        std::fs::create_dir(&bundle)?;
        std::fs::write(bundle.join("Info.plist"), b"plist")?;
        let stamps = |path: &Path| -> Result<Vec<(PathBuf, FileStamp)>, std::io::Error> {
            let mut members = vec![(
                path.to_path_buf(),
                FileStamp::of(&std::fs::symlink_metadata(path)?),
            )];
            for entry in std::fs::read_dir(path)? {
                let entry = entry?.path();
                members.push((
                    entry.clone(),
                    FileStamp::of(&std::fs::symlink_metadata(&entry)?),
                ));
            }
            members.sort();
            Ok(members)
        };
        let mut cache = VerificationCache::default();
        let verified = stamps(&bundle)?;
        assert!(!bundle_already_verified(&cache, &bundle, &verified));
        cache.bundles.insert(bundle.clone(), verified.clone());
        assert!(bundle_already_verified(&cache, &bundle, &stamps(&bundle)?));
        // An added member changes the directory and the member list.
        std::fs::write(bundle.join("extra"), b"new code")?;
        assert!(!bundle_already_verified(&cache, &bundle, &stamps(&bundle)?));
        std::fs::remove_file(bundle.join("extra"))?;
        // Rewritten bytes change the member's stamp.
        std::fs::write(bundle.join("Info.plist"), b"PLIST")?;
        assert!(!bundle_already_verified(&cache, &bundle, &stamps(&bundle)?));
        Ok(())
    }

    #[test]
    fn proof_handoff_preserves_an_occupied_generation_fence()
    -> Result<(), Box<dyn std::error::Error>> {
        let (fence, path) = tempfile::NamedTempFile::new()?.into_parts();
        lock_fence_file(&fence)?;
        let next_operation = OpenOptions::new().read(true).write(true).open(&path)?;
        let original = File::open("/dev/null")?;
        let proof = duplicate_high(&original)?;
        assert!(duplicate_into_vacant_descriptor(&proof, fence.as_raw_fd()).is_err());
        assert!(lock_fence_file(&next_operation).is_err());
        drop(fence);
        assert!(lock_after_concurrent_spawns(&next_operation));
        Ok(())
    }

    /// Another test thread's fork shares every open file description until
    /// its child execs and CLOEXEC closes it, so a released flock can stay
    /// held for that moment. Retry briefly instead of failing on that race.
    fn lock_after_concurrent_spawns(file: &File) -> bool {
        lock_new_fence_file(file, Duration::from_secs(2)).is_ok()
    }

    #[test]
    fn new_fence_lock_outlasts_a_brief_holder_only() -> Result<(), Box<dyn std::error::Error>> {
        let (holder, path) = tempfile::NamedTempFile::new()?.into_parts();
        lock_fence_file(&holder)?;
        let next_operation = OpenOptions::new().read(true).write(true).open(&path)?;
        // A holder that stays is a real owner, with or without a wait.
        assert!(lock_new_fence_file(&next_operation, Duration::ZERO).is_err());
        assert!(lock_new_fence_file(&next_operation, Duration::from_millis(30)).is_err());
        // Closing the holder models the exec of a forked child's copy.
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(holder);
        });
        let locked = lock_new_fence_file(&next_operation, Duration::from_secs(2));
        release.join().map_err(|_| "release thread panicked")?;
        locked?;
        Ok(())
    }

    #[test]
    fn audit_token_wire_roundtrip_preserves_every_word() {
        let words = [0, u32::MAX, 2, 3, 4, 5, 6, 7];
        assert_eq!(HelperAuditToken::from_wire_words(words).wire_words(), words);
    }

    #[test]
    fn cleanup_config_requires_complete_audit_token() -> Result<(), Box<dyn std::error::Error>> {
        let (_, receipt) = cleanup_fixture()?;
        let config = HelperCleanupConfig {
            socket: PathBuf::from("/private/var/lib/test/assurance.sock"),
            receipt_sha256: receipt.digest()?,
            helper: ProcessIdentity {
                pid: 1,
                start_time_micros: 1,
                uid: 0,
                gid: 0,
            },
            helper_audit_token: HelperAuditToken {
                words: [u32::MAX; 8],
            },
        };
        let value = serde_json::to_value(&config)?;
        assert!(serde_json::from_value::<HelperCleanupConfig>(value.clone()).is_ok());
        let mut missing = value.clone();
        missing
            .as_object_mut()
            .ok_or("configuration fixture is not an object")?
            .remove("helper_audit_token");
        assert!(serde_json::from_value::<HelperCleanupConfig>(missing).is_err());
        for malformed in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!({}),
            serde_json::json!({"words": [0, 0, 0, 0, 0, 0, 0]}),
            serde_json::json!({"words": [0, 0, 0, 0, 0, 0, 0, 0, 0]}),
            serde_json::json!({"words": [-1, 0, 0, 0, 0, 0, 0, 0]}),
            serde_json::json!({"words": [4294967296_u64, 0, 0, 0, 0, 0, 0, 0]}),
            serde_json::json!({"words": ["0", 0, 0, 0, 0, 0, 0, 0]}),
            serde_json::json!({"words": [0, 0, 0, 0, 0, 0, 0, 0], "extra": 1}),
        ] {
            let mut invalid = value.clone();
            invalid["helper_audit_token"] = malformed;
            assert!(serde_json::from_value::<HelperCleanupConfig>(invalid).is_err());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cleanup_audit_token_rejects_changed_identity_and_pid_generation()
    -> Result<(), Box<dyn std::error::Error>> {
        let token = current_audit_token()?;
        let process = observed_process(std::process::id() as i32)?;
        token.validate_process(&process)?;
        token.validate_peer(token)?;
        let mut wrong = process.clone();
        wrong.pid = 0;
        assert!(token.validate_process(&wrong).is_err());
        wrong = process.clone();
        wrong.start_time_micros = 0;
        assert!(token.validate_process(&wrong).is_err());
        wrong = process.clone();
        wrong.uid ^= 1;
        assert!(token.validate_process(&wrong).is_err());
        wrong = process.clone();
        wrong.gid ^= 1;
        assert!(token.validate_process(&wrong).is_err());

        // Mutate every opaque word without assigning meanings to its offset.
        // The BSM accessor identifies which mutation changes PID generation.
        // SAFETY: the public accessor consumes a complete token by value.
        let original_version = unsafe { audit_token_to_pidversion(token) };
        let mut changed_version_checked = false;
        for index in 0..token.words.len() {
            let mut changed = token;
            changed.words[index] ^= 1;
            assert!(token.validate_peer(changed).is_err());
            // SAFETY: the public accessor consumes a complete token by value.
            if unsafe { audit_token_to_pidversion(changed) } != original_version {
                changed_version_checked = true;
                // A version-only mutation can preserve PID and credentials;
                // document consistency alone is therefore not peer identity.
                assert!(changed.validate_process(&process).is_ok());
            }
        }
        assert!(changed_version_checked);

        let (_, receipt) = cleanup_fixture()?;
        let mut config = HelperCleanupConfig {
            socket: PathBuf::from("/private/var/lib/test/assurance.sock"),
            receipt_sha256: receipt.digest()?,
            helper: process,
            helper_audit_token: token,
        };
        config.helper.uid = 1;
        assert!(config.validate_helper_identity().is_err());
        config.helper.uid = 0;
        config.helper.gid = 1;
        assert!(config.validate_helper_identity().is_err());
        config.helper.gid = 0;
        config.helper_audit_token = HelperAuditToken {
            words: [u32::MAX; 8],
        };
        assert!(config.validate_helper_identity().is_err());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn cleanup_socket_token_matches_current_task() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::Builder::new()
            .prefix("asb-peer-")
            .tempdir_in("/private/tmp")?;
        let socket = directory.path().join("peer.sock");
        let token = current_audit_token()?;
        let listener = UnixListener::bind(&socket)?;
        let (client, server) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(UnixStream::connect(&socket), async {
                listener.accept().await.map(|(stream, _)| stream)
            })
        })
        .await??;
        // Both ends belong to this ordinary process. The public socket token
        // must match task_info byte-for-byte, without any process-list query.
        token.validate_peer(socket_peer_audit_token(&client)?)?;
        token.validate_peer(socket_peer_audit_token(&server)?)?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scheduler_cleans_lost_supervisor_while_other_launch_is_paused()
    -> Result<(), Box<dyn std::error::Error>> {
        struct ScheduledLease {
            supervisor_alive: Arc<AtomicBool>,
            other_launch_paused: Arc<AtomicBool>,
            cleanup: Option<tokio::sync::oneshot::Sender<bool>>,
        }
        let scheduler = LeaseScheduler {
            slots: std::sync::Mutex::new(BTreeMap::new()),
        };
        let paused = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicBool::new(true));
        let (cleaned, cleanup_result) = tokio::sync::oneshot::channel();
        let testing = scheduler.get_or_insert("a-testing", || ScheduledLease {
            supervisor_alive: Arc::new(AtomicBool::new(true)),
            other_launch_paused: paused.clone(),
            cleanup: None,
        })?;
        let running = scheduler.get_or_insert("z-running", || ScheduledLease {
            supervisor_alive: alive.clone(),
            other_launch_paused: paused.clone(),
            cleanup: Some(cleaned),
        })?;
        let same_running = scheduler.get_or_insert("z-running", || ScheduledLease {
            supervisor_alive: alive.clone(),
            other_launch_paused: paused.clone(),
            cleanup: None,
        })?;
        assert!(Arc::ptr_eq(&running, &same_running));
        let slots = scheduler.snapshot()?;
        let (entered, entry_result) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let launch = tokio::spawn(run_lease_operation(testing, move |state| {
            state.other_launch_paused.store(true, Ordering::Release);
            let _ = entered.send(());
            let result = released.recv_timeout(Duration::from_secs(3));
            state.other_launch_paused.store(false, Ordering::Release);
            result.map_err(|_| Status::deadline_exceeded("test launch pause was not released"))
        }));
        let entered = tokio::time::timeout(Duration::from_secs(1), entry_result).await;
        let challenge = tokio::time::timeout(
            Duration::from_millis(300),
            run_lease_operation(running, |state| {
                Ok(state.supervisor_alive.load(Ordering::Acquire))
            }),
        )
        .await;
        alive.store(false, Ordering::Release);
        // The sorted snapshot schedules the busy Testing lease first. The
        // production monitor dispatcher must still service the running lease.
        for slot in slots {
            schedule_lease_monitor(slot, |state| {
                if !state.supervisor_alive.load(Ordering::Acquire)
                    && let Some(cleaned) = state.cleanup.take()
                {
                    let _ = cleaned.send(state.other_launch_paused.load(Ordering::Acquire));
                }
                Ok(())
            });
        }
        let cleaned_while_paused =
            tokio::time::timeout(Duration::from_millis(300), cleanup_result).await;
        // Always release and join the blocked operation before any result
        // assertion, including when a scheduling regression causes a timeout.
        let _ = release.send(());
        let launch_result = launch.await;
        assert!(matches!(entered, Ok(Ok(()))));
        assert!(matches!(challenge, Ok(Ok(true))));
        assert!(matches!(cleaned_while_paused, Ok(Ok(true))));
        assert!(matches!(launch_result, Ok(Ok(()))));
        Ok(())
    }

    #[tokio::test]
    async fn missing_lease_requests_do_not_consume_scheduler_slots()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = Arc::new(EngineRegistry::from_engine(Engine {
            config: installed_config(),
            leases: BTreeMap::new(),
            live: BTreeMap::new(),
            proxy_reservations: BTreeMap::new(),
            last_recovery_attempt: std::time::Instant::now(),
            _ownership: Arc::new(tempfile::tempfile()?),
            reserved_uids: Arc::new(std::sync::Mutex::new(BTreeSet::new())),
            operation_fence: None,
        }));

        for _ in 0..2 {
            let target = HostTarget {
                sandbox_id: Uuid::new_v4().to_string(),
                runtime_identity: "runtime".to_owned(),
            };
            assert!(matches!(
                dispatch_request(registry.clone(), Request::Inspect(target.clone())).await?,
                Response::Instance { value: None }
            ));
            assert!(matches!(
                dispatch_request(registry.clone(), Request::Stop(target.clone())).await?,
                Response::Done
            ));
            assert!(matches!(
                dispatch_request(registry.clone(), Request::Delete(target)).await?,
                Response::Done
            ));
        }

        let malformed = HostTarget {
            sandbox_id: Uuid::new_v4().to_string(),
            runtime_identity: "invalid/runtime".to_owned(),
        };
        for request in [
            Request::Inspect(malformed.clone()),
            Request::Stop(malformed.clone()),
            Request::Delete(malformed),
        ] {
            assert_eq!(
                dispatch_request(registry.clone(), request)
                    .await
                    .err()
                    .map(|error| error.code()),
                Some(tonic::Code::InvalidArgument)
            );
        }
        assert!(registry.scheduler.snapshot()?.is_empty());
        Ok(())
    }

    #[test]
    fn inherited_fence_blocks_reuse_until_final_root_actor_exits()
    -> Result<(), Box<dyn std::error::Error>> {
        let (file, path) = tempfile::NamedTempFile::new()?.into_parts();
        lock_fence_file(&file)?;
        let fence = LeaseFence {
            file,
            sandbox_id: "sandbox".to_owned(),
        };
        let stale_root = fence.file.try_clone()?;
        let next_operation = OpenOptions::new().read(true).write(true).open(&path)?;
        let launch = File::open("/dev/null")?;
        let (life_read, life_write) = pipe()?;
        let (mut ack_read, ack_write) = pipe()?;
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "printf 'appsandbox-supervisor-exec\\n' >&5; exec 5>&-; read -r done <&4",
            ])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        inherit_fds(&mut command, &launch, &life_read, &ack_write)?;
        inherit_lease_fence(&mut command, &fence)?;
        let mut child = spawn_launch_command(command)?;
        drop(launch);
        drop(life_read);
        drop(ack_write);
        let acknowledgement = read_launch_ack_before(&mut ack_read, Duration::from_secs(2));
        drop(fence);
        let stale_root_blocks = lock_fence_file(&next_operation).is_err();
        drop(stale_root);
        let inherited_worker_blocks = lock_fence_file(&next_operation).is_err();
        // This ordinary-user child models the root worker's descriptor
        // lifetime. It performs no credential or installed-state mutation.
        drop(life_write);
        child.wait()?;
        let final_exit_releases = lock_after_concurrent_spawns(&next_operation);
        assert!(acknowledgement.is_ok());
        assert!(stale_root_blocks);
        assert!(inherited_worker_blocks);
        assert!(final_exit_releases);
        Ok(())
    }

    #[test]
    fn cleanup_authority_rejects_replaced_generation_and_test_nonce() {
        let mut current = lease(Phase::Testing);
        current.test_nonce = Some("old-test".to_owned());
        let authority = CleanupAuthority::for_lease(&current);
        assert!(authority.validate(&current).is_ok());
        let mut next_generation = current.clone();
        next_generation.generation = "next".to_owned();
        assert!(authority.validate(&next_generation).is_err());
        current.test_nonce = Some("new-test".to_owned());
        assert!(authority.validate(&current).is_err());
    }

    fn cleanup_fixture() -> Result<(NativeDescriptor, CleanupReceipt), Box<dyn std::error::Error>> {
        let descriptor = NativeDescriptor {
            version: crate::descriptor::DESCRIPTOR_VERSION,
            sandbox_id: Uuid::new_v4().to_string(),
            generation: openshell_core::sandbox_generation::SandboxGenerationId::parse(
                "g0000000000000001",
            )?,
            session_id: openshell_core::SandboxSessionId::new(),
            uid: 62000,
            gid: 62000,
            runner: PathBuf::from(INSTALL_ROOT).join(RUNNER_RELATIVE_PATH),
            runner_sha256: "a".repeat(64),
            inherit_helper_sha256: "b".repeat(64),
            helper_sha256: "c".repeat(64),
            supervisor_sha256: "d".repeat(64),
            preflight_control_sha256: "e".repeat(64),
            assurance: NativeAssuranceHashes {
                native_probe: "a".repeat(64),
                native_ls: "b".repeat(64),
                native_capabilities: "c".repeat(64),
                inherited_probe: "d".repeat(64),
                inherited_ls: "e".repeat(64),
                inherited_capabilities: "f".repeat(64),
                handler_executable: "1".repeat(64),
                handler_info_plist: "2".repeat(64),
                handler_code_resources: "3".repeat(64),
            },
            profile: crate::descriptor::NativeProfileIdentity::strict(
                crate::descriptor::NativePlatform {
                    product_version: "26.7.1".to_owned(),
                    build_version: "25G241".to_owned(),
                    architecture: "aarch64".to_owned(),
                },
                "9".repeat(64),
            )?,
            qualification: crate::descriptor::HostQualificationRef {
                sha256: "8".repeat(64),
                os_build: "25G241".to_owned(),
                boot_session_uuid: "6B2D7E57-58E0-4A43-8A43-0E3C2F1D7F21".to_owned(),
                cleanup_receipt_sha256: crate::descriptor::RECEIPT_MEASURED_BY_THIS_LAUNCH
                    .to_owned(),
            },
            container_dir: PathBuf::from("/private/var/lib/test-container"),
            policy_path: PathBuf::from("/Library/OpenShell/policy.yaml"),
            policy_sha256: "f".repeat(64),
            environment: BTreeMap::new(),
            execution: None,
        };
        let mut receipt = CleanupReceipt {
            version: 1,
            descriptor_sha256: descriptor_digest(&descriptor)?,
            test_nonce: Uuid::new_v4().simple().to_string(),
            uid: descriptor.uid,
            gid: descriptor.gid,
            generation: descriptor.generation.as_str().to_owned(),
            session_id: descriptor.session_id,
            cases: vec![
                CleanupCase {
                    kind: CleanupCaseKind::SupervisorLoss,
                    controller: ProcessIdentity {
                        pid: 101,
                        start_time_micros: 100,
                        uid: 62000,
                        gid: 62000,
                    },
                    controller_exit_code: None,
                    controller_exit_signal: Some(libc::SIGKILL),
                    descendants: vec![ProcessIdentity {
                        pid: 102,
                        start_time_micros: 101,
                        uid: 62000,
                        gid: 62000,
                    }],
                    elapsed_millis: 20,
                    remaining_uid_processes: Vec::new(),
                },
                CleanupCase {
                    kind: CleanupCaseKind::HelperLoss,
                    controller: ProcessIdentity {
                        pid: 103,
                        start_time_micros: 102,
                        uid: 0,
                        gid: 0,
                    },
                    controller_exit_code: None,
                    controller_exit_signal: Some(libc::SIGKILL),
                    descendants: vec![ProcessIdentity {
                        pid: 104,
                        start_time_micros: 103,
                        uid: 62000,
                        gid: 62000,
                    }],
                    elapsed_millis: 20,
                    remaining_uid_processes: Vec::new(),
                },
            ],
            transcript_sha256: String::new(),
        };
        receipt.transcript_sha256 = receipt.digest()?;
        Ok((descriptor, receipt))
    }

    #[test]
    fn cleanup_receipt_rejects_rehashed_incomplete_measurements()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, receipt) = cleanup_fixture()?;
        receipt.validate(&descriptor)?;
        for mutation in 0..6 {
            let mut invalid = receipt.clone();
            match mutation {
                0 => invalid.cases[1].kind = CleanupCaseKind::SupervisorLoss,
                1 => invalid.cases[0].controller.gid = 0,
                2 => invalid.cases[0].controller_exit_signal = None,
                3 => invalid.cases[1].elapsed_millis = 10_001,
                4 => {
                    invalid.cases[0].remaining_uid_processes = invalid.cases[0].descendants.clone()
                }
                _ => invalid.cases[0].descendants[0].start_time_micros = 0,
            }
            // Rehashing cannot turn missing or contradictory observations into
            // a complete measurement, even inside a root-authenticated frame.
            invalid.transcript_sha256 = invalid.digest()?;
            assert!(invalid.validate(&descriptor).is_err());
        }
        let mut changed_descriptor = descriptor.clone();
        changed_descriptor.supervisor_sha256 = "0".repeat(64);
        assert!(receipt.validate(&changed_descriptor).is_err());
        changed_descriptor = descriptor;
        changed_descriptor.assurance.native_probe = "0".repeat(64);
        assert!(receipt.validate(&changed_descriptor).is_err());
        Ok(())
    }

    #[test]
    fn assurance_challenge_rejects_replay_wrong_peer_and_stale_session()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, receipt) = cleanup_fixture()?;
        let supervisor = ProcessIdentity {
            pid: 100,
            start_time_micros: 98,
            uid: 62000,
            gid: 62000,
        };
        let request = AssuranceRequest {
            version: 1,
            nonce: Uuid::new_v4().simple().to_string(),
            descriptor_sha256: descriptor_digest(&descriptor)?,
            receipt_sha256: receipt.digest()?,
            generation: descriptor.generation.as_str().to_owned(),
            session_id: descriptor.session_id,
        };
        let receipt = receipt.digest()?;
        let empty = BTreeSet::new();
        validate_assurance_request(
            &request,
            &descriptor,
            &receipt,
            &supervisor,
            &supervisor,
            &empty,
        )?;
        assert!(
            validate_assurance_request(
                &request,
                &descriptor,
                &"e".repeat(64),
                &supervisor,
                &supervisor,
                &empty
            )
            .is_err()
        );
        let used = BTreeSet::from([request.nonce.clone()]);
        assert!(
            validate_assurance_request(
                &request,
                &descriptor,
                &receipt,
                &supervisor,
                &supervisor,
                &used
            )
            .is_err()
        );
        let mut reused_pid = supervisor.clone();
        reused_pid.start_time_micros += 1;
        assert!(
            validate_assurance_request(
                &request,
                &descriptor,
                &receipt,
                &supervisor,
                &reused_pid,
                &empty
            )
            .is_err()
        );
        let mut same_uid = supervisor.clone();
        same_uid.pid += 1;
        assert!(
            validate_assurance_request(
                &request,
                &descriptor,
                &receipt,
                &supervisor,
                &same_uid,
                &empty
            )
            .is_err()
        );
        let mut stale = request.clone();
        stale.session_id = openshell_core::SandboxSessionId::new();
        assert!(
            validate_assurance_request(
                &stale,
                &descriptor,
                &receipt,
                &supervisor,
                &supervisor,
                &empty
            )
            .is_err()
        );
        stale = request.clone();
        stale.generation = "g0000000000000002".to_owned();
        assert!(
            validate_assurance_request(
                &stale,
                &descriptor,
                &receipt,
                &supervisor,
                &supervisor,
                &empty
            )
            .is_err()
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn typed_exec_ack_rejects_pid_reuse_and_exec_failure_suffix()
    -> Result<(), Box<dyn std::error::Error>> {
        let (mut descriptor, receipt) = cleanup_fixture()?;
        let current = observed_process(std::process::id() as i32)?;
        descriptor.uid = current.uid;
        descriptor.gid = current.gid;
        let mut ack = SupervisorExecAck {
            version: 1,
            descriptor_sha256: descriptor_digest(&descriptor)?,
            receipt_sha256: receipt.digest()?,
            supervisor: current.clone(),
        };
        let (reader, mut writer) = pipe()?;
        writer.write_all(&serde_json::to_vec(&ack)?)?;
        drop(writer);
        assert_eq!(
            read_supervisor_ack(reader, &descriptor, &ack.receipt_sha256)?,
            current
        );
        ack.supervisor.start_time_micros += 1;
        let (reader, mut writer) = pipe()?;
        writer.write_all(&serde_json::to_vec(&ack)?)?;
        drop(writer);
        assert!(read_supervisor_ack(reader, &descriptor, &ack.receipt_sha256).is_err());
        ack.supervisor = current;
        let (reader, mut writer) = pipe()?;
        writer.write_all(&serde_json::to_vec(&ack)?)?;
        writer.write_all(b"exec-failed\n")?;
        drop(writer);
        assert!(read_supervisor_ack(reader, &descriptor, &ack.receipt_sha256).is_err());
        Ok(())
    }

    fn lease(phase: Phase) -> Lease {
        Lease {
            version: LEASE_VERSION,
            sandbox_id: "sandbox".to_owned(),
            runtime_identity: "runtime".to_owned(),
            account: crate::account::AccountLease {
                uid: 62000,
                gid: 62000,
                name: "_osasb62000".to_owned(),
                generated_uid: Uuid::new_v4().to_string(),
                group_generated_uid: Uuid::new_v4().to_string(),
                home: PathBuf::from("/unused/test-home"),
            },
            phase,
            generation: "current".to_owned(),
            generations: BTreeSet::from(["old".to_owned(), "current".to_owned()]),
            launch_epoch: 1,
            attached: false,
            request_digest: "digest".to_owned(),
            descriptor: None,
            test_nonce: None,
            cleanup: None,
        }
    }

    #[test]
    fn lease_decode_reads_v1_and_v2_and_names_the_file_on_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = Path::new("/state/leases/sandbox.json");
        let current = serde_json::to_value(lease(Phase::Stopped))?;
        let mut v1 = current.clone();
        v1["version"] = 1.into();
        v1.as_object_mut()
            .ok_or("lease is not an object")?
            .remove("launch_epoch");
        v1.as_object_mut()
            .ok_or("lease is not an object")?
            .remove("attached");
        let decoded = decode_lease(path, &serde_json::to_vec(&v1)?)?;
        assert_eq!(
            (decoded.version, decoded.launch_epoch, decoded.attached),
            (LEASE_VERSION, 0, false)
        );
        let decoded = decode_lease(path, &serde_json::to_vec(&current)?)?;
        assert_eq!((decoded.version, decoded.launch_epoch), (LEASE_VERSION, 1));

        let mut newer = current.clone();
        newer["version"] = 3.into();
        newer["future_field"] = true.into();
        let mut unknown = current;
        unknown["future_field"] = true.into();
        for (bytes, expected) in [
            (
                serde_json::to_vec(&newer)?,
                "lease /state/leases/sandbox.json has format v3; this helper reads up to v2",
            ),
            (
                serde_json::to_vec(&unknown)?,
                "lease /state/leases/sandbox.json is invalid: unknown field `future_field`",
            ),
            (
                b"{}".to_vec(),
                "lease /state/leases/sandbox.json has no format version",
            ),
        ] {
            let error = decode_lease(path, &bytes)
                .err()
                .ok_or("invalid lease was accepted")?;
            assert_eq!(error.code(), tonic::Code::DataLoss);
            assert!(error.message().starts_with(expected), "{}", error.message());
        }
        Ok(())
    }

    #[test]
    fn historical_profile_leases_preserve_recovery_evidence_without_launch_authority()
    -> Result<(), Box<dyn std::error::Error>> {
        let (mut descriptor, _) = cleanup_fixture()?;
        descriptor.version = 5;
        descriptor.profile.mode = crate::descriptor::NativeProfileMode::StrictOfflineTaskgatedV1;
        let original = serde_json::to_value(&descriptor)?;
        for phase in [
            Phase::Stopped,
            Phase::Running,
            Phase::Quarantined,
            Phase::Retired,
        ] {
            let mut historical = lease(phase);
            historical.descriptor = Some(descriptor.clone());
            let decoded = decode_lease(
                Path::new("/state/leases/sandbox.json"),
                &serde_json::to_vec(&historical)?,
            )?;
            assert_eq!(decoded.phase, phase);
            assert_eq!(decoded.account.uid, historical.account.uid);
            assert_eq!(
                decoded.account.generated_uid,
                historical.account.generated_uid
            );
            assert_eq!(decoded.generation, historical.generation);
            assert_eq!(decoded.generations, historical.generations);
            let evidence = decoded
                .descriptor
                .as_ref()
                .ok_or("lost historical descriptor")?;
            assert_eq!(serde_json::to_value(evidence)?, original);
            assert!(evidence.validate(502).is_err());
            assert!(evidence.profile.validate().is_err());
        }
        Ok(())
    }

    #[test]
    fn attachment_is_persisted_once_and_reported_on_the_wire()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, _) = cleanup_fixture()?;
        let mut lease = lease(Phase::Running);
        lease.descriptor = Some(descriptor);
        let mut engine = Engine {
            config: installed_config(),
            leases: BTreeMap::from([(lease.sandbox_id.clone(), lease.clone())]),
            live: BTreeMap::new(),
            proxy_reservations: BTreeMap::new(),
            last_recovery_attempt: std::time::Instant::now(),
            _ownership: Arc::new(tempfile::tempfile()?),
            reserved_uids: Arc::new(std::sync::Mutex::new(BTreeSet::new())),
            operation_fence: None,
        };
        assert!(!engine.snapshot(&lease)?.attached);

        assert!(
            engine
                .record_attachment(&lease.sandbox_id, |_, _| Err(Status::internal("disk")))
                .is_err()
        );
        assert!(!engine.leases[&lease.sandbox_id].attached);
        let mut writes = Vec::new();
        for _ in 0..2 {
            engine.record_attachment(&lease.sandbox_id, |_, written| {
                writes.push(written.attached);
                Ok(())
            })?;
        }
        assert_eq!(writes, [true]);
        let attached = engine.leases[&lease.sandbox_id].clone();
        let instance = engine.snapshot(&attached)?;
        assert!(instance.attached);

        let wire = serde_json::to_value(Snapshot::from(instance))?;
        assert_eq!(wire["attached"], true);
        assert!(
            HostInstance::try_from(serde_json::from_value::<Snapshot>(wire.clone())?)?.attached
        );
        // A frame from an older helper has no attached field.
        let mut older = wire;
        older
            .as_object_mut()
            .ok_or("snapshot is not an object")?
            .remove("attached");
        assert!(!HostInstance::try_from(serde_json::from_value::<Snapshot>(older)?)?.attached);
        Ok(())
    }

    #[test]
    fn relaunch_after_an_attached_epoch_starts_unattached() {
        let mut lease = lease(Phase::Stopped);
        lease.attached = true;
        begin_generation(&mut lease, "current", 2, "next".to_owned());
        assert!(!lease.attached);
        assert_eq!(lease.phase, Phase::Launching);
        assert_eq!(lease.launch_epoch, 2);
        assert!(lease.generations.contains("current"));
    }

    #[test]
    fn restart_recovery_reports_a_killed_supervisor_as_attached() {
        for (phase, attached) in [
            (Phase::Running, true),
            (Phase::Launching, true),
            (Phase::Stopped, false),
            (Phase::Quarantined, false),
        ] {
            let mut lease = lease(phase);
            assert_eq!(quarantine_after_restart(&mut lease), phase);
            assert_eq!(lease.phase, Phase::Quarantined);
            assert_eq!(lease.attached, attached, "{phase:?}");
        }
    }

    #[test]
    fn provision_fails_clearly_once_every_dedicated_uid_is_used() {
        let mut reserved: BTreeSet<u32> = (uid::MIN_DEDICATED_ID..uid::MAX_DEDICATED_ID).collect();
        assert!(provision_capacity(&reserved).is_ok());
        reserved.insert(uid::MAX_DEDICATED_ID);
        let error = provision_capacity(&reserved).err();
        assert!(
            error.is_some_and(|error| error.code() == tonic::Code::ResourceExhausted
                && error.message().starts_with(
                    "all 1000 dedicated accounts (UIDs 62000-62999) are leased or retired"
                ))
        );
    }

    #[test]
    fn accept_loop_survives_resource_pressure_only() {
        for code in [
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::ECONNABORTED,
        ] {
            let error = std::io::Error::from_raw_os_error(code);
            assert!(transient_accept_error(&error));
        }
        for code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
            let error = std::io::Error::from_raw_os_error(code);
            assert!(!transient_accept_error(&error));
        }
        assert!(!transient_accept_error(&std::io::Error::other("closed")));
    }

    #[test]
    fn completed_removal_candidate_needs_quarantine_and_no_live_launcher()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut candidate = lease(Phase::Quarantined);
        candidate.generations.clear();
        assert!(completed_removal_candidate(&candidate, false));
        assert!(!completed_removal_candidate(&candidate, true));
        for phase in [
            Phase::AccountPending,
            Phase::Stopped,
            Phase::Testing,
            Phase::Running,
            Phase::Retired,
        ] {
            let mut changed = candidate.clone();
            changed.phase = phase;
            assert!(!completed_removal_candidate(&changed, false));
        }
        // Delete removes the account of a sandbox that has launched, so a
        // helper stopped before the Retired record leaves launch history on
        // the quarantined lease. It must stay recoverable.
        let (descriptor, receipt) = cleanup_fixture()?;
        let mut launched = candidate;
        launched.generations.insert("retained-generation".into());
        launched.test_nonce = Some("retained-nonce".into());
        launched.descriptor = Some(descriptor);
        launched.cleanup = Some(HelperCleanupConfig {
            socket: "/private/unused/cleanup.sock".into(),
            receipt_sha256: receipt.digest()?,
            helper: ProcessIdentity {
                pid: 1,
                start_time_micros: 1,
                uid: 0,
                gid: 0,
            },
            helper_audit_token: HelperAuditToken { words: [0; 8] },
        });
        assert!(completed_removal_candidate(&launched, false));
        assert!(!completed_removal_candidate(&launched, true));
        Ok(())
    }

    #[test]
    fn completed_removal_delete_skips_stop_only_after_every_proof_and_persistence() {
        let events = std::cell::RefCell::new(Vec::new());
        let proven = verify_completed_removal(
            || {
                events.borrow_mut().push("account");
                Ok(true)
            },
            || {
                events.borrow_mut().push("domain");
                Ok(UserDomainState::Absent)
            },
            || panic!("absent domain must not be revoked"),
        )
        .expect("complete proofs");
        let recovered = persist_completed_removal(proven, || {
            events.borrow_mut().push("persist retired");
            Ok(())
        });
        let response = complete_delete_request(recovered, || {
            events.borrow_mut().push("ordinary stop");
            // This reproduces the previous unconditional Stop failure after
            // Directory Services deletion had already completed.
            Err(Status::failed_precondition(
                "existing account verification failed",
            ))
        });
        assert!(matches!(response, Ok(Response::Done)));
        assert_eq!(
            *events.borrow(),
            ["account", "domain", "account", "domain", "persist retired"]
        );
    }

    #[test]
    fn completed_removal_present_pair_uses_ordinary_delete_without_domain_probe() {
        let ordinary = std::cell::Cell::new(false);
        let recovered = verify_completed_removal(
            || Ok(false),
            || panic!("no domain probe for present account"),
            || panic!("no domain revocation for present account"),
        );
        assert!(matches!(
            complete_delete_request(recovered, || {
                ordinary.set(true);
                Ok(())
            }),
            Ok(Response::Done)
        ));
        assert!(ordinary.get());
    }

    #[test]
    fn completed_removal_present_domain_requires_revocation_and_fresh_absence() {
        let events = std::cell::RefCell::new(Vec::new());
        let mut domains = [
            UserDomainState::Present,
            UserDomainState::Absent,
            UserDomainState::Absent,
        ]
        .into_iter();
        let proven = verify_completed_removal(
            || {
                events.borrow_mut().push("account");
                Ok(true)
            },
            || {
                events.borrow_mut().push("domain");
                Ok(domains.next().expect("exact domain observations"))
            },
            || {
                events.borrow_mut().push("bootout");
                Ok(())
            },
        )
        .expect("present domain was removed and absence rechecked");
        assert!(
            persist_completed_removal(proven, || {
                events.borrow_mut().push("persist retired");
                Ok(())
            })
            .expect("retirement persisted")
        );
        assert_eq!(
            *events.borrow(),
            [
                "account",
                "domain",
                "account",
                "bootout",
                "domain",
                "account",
                "domain",
                "persist retired"
            ]
        );
        assert!(domains.next().is_none());
    }

    #[test]
    fn completed_removal_rechecks_account_before_revoking_present_domain() {
        for changed in [
            Ok(false),
            Err(Status::unavailable("UUID or UID inventory incomplete")),
        ] {
            let mut observations = [Ok(true), changed].into_iter();
            let result = verify_completed_removal(
                || observations.next().expect("exact account observations"),
                || Ok(UserDomainState::Present),
                || panic!("changed account proof must prevent bootout"),
            );
            assert!(result.is_err());
        }
    }

    #[test]
    fn completed_removal_revocation_failure_or_remaining_domain_never_retires() {
        for (states, accounts, revocation_failed, expected_domain_calls) in [
            (vec![UserDomainState::Present], vec![true, true], true, 1),
            (
                vec![UserDomainState::Present, UserDomainState::Present],
                vec![true, true],
                false,
                2,
            ),
            (
                vec![
                    UserDomainState::Present,
                    UserDomainState::Absent,
                    UserDomainState::Present,
                ],
                vec![true, true, true],
                false,
                3,
            ),
            (
                vec![UserDomainState::Present, UserDomainState::Absent],
                vec![true, true, false],
                false,
                2,
            ),
        ] {
            let mut states = states.into_iter();
            let mut accounts = accounts.into_iter();
            let domain_calls = std::cell::Cell::new(0);
            let revoked = std::cell::Cell::new(false);
            let proven = verify_completed_removal(
                || Ok(accounts.next().expect("exact account observations")),
                || {
                    domain_calls.set(domain_calls.get() + 1);
                    Ok(states.next().expect("exact domain observations"))
                },
                || {
                    revoked.set(true);
                    if revocation_failed {
                        Err(Status::permission_denied("bootout denied"))
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(revoked.get());
            assert_eq!(domain_calls.get(), expected_domain_calls);
            assert!(
                complete_delete_request(proven, || panic!(
                    "recovery failure must not fall through to Stop"
                ))
                .is_err()
            );
        }
        // A failed query after successful bootout remains unknown. The
        // command's success cannot replace an actual absent-domain response.
        let mut states = [
            Ok(UserDomainState::Present),
            Err(Status::unavailable("post-bootout query incomplete")),
        ]
        .into_iter();
        assert!(
            verify_completed_removal(
                || Ok(true),
                || states.next().expect("exact domain observations"),
                || Ok(()),
            )
            .is_err()
        );
    }

    #[test]
    fn completed_removal_unknown_changed_and_persist_failure_never_return_done() {
        let mut cases = Vec::new();
        cases.push(verify_completed_removal(
            || Err(Status::unavailable("incomplete directory evidence")),
            || Ok(UserDomainState::Absent),
            || panic!("no revocation without account proof"),
        ));
        cases.push(verify_completed_removal(
            || Ok(true),
            || Err(Status::permission_denied("domain unknown")),
            || panic!("no revocation for an unknown domain"),
        ));
        let mut calls = 0;
        cases.push(verify_completed_removal(
            || {
                calls += 1;
                Ok(calls == 1)
            },
            || Ok(UserDomainState::Absent),
            || panic!("absent domain must not be revoked"),
        ));
        let mut domain_calls = 0;
        cases.push(verify_completed_removal(
            || Ok(true),
            || {
                domain_calls += 1;
                if domain_calls == 1 {
                    Ok(UserDomainState::Absent)
                } else {
                    Err(Status::unavailable("domain changed"))
                }
            },
            || panic!("absent domain must not be revoked"),
        ));
        cases.push(persist_completed_removal(true, || {
            Err(Status::internal("persist failed"))
        }));
        for recovered in cases {
            let ordinary = std::cell::Cell::new(false);
            assert!(
                complete_delete_request(recovered, || {
                    ordinary.set(true);
                    Ok(())
                })
                .is_err()
            );
            assert!(!ordinary.get());
        }
        let persisted = std::cell::Cell::new(false);
        assert_eq!(
            persist_completed_removal(false, || {
                persisted.set(true);
                Ok(())
            })
            .ok(),
            Some(false)
        );
        assert!(!persisted.get());
    }

    fn domain_observation(code: i32, stdout: &[u8], stderr: &[u8]) -> LaunchctlObservation {
        LaunchctlObservation {
            code,
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        }
    }

    fn system_domain_fixture(entries: &str) -> Vec<u8> {
        format!(
            "system = {{\n\ttype = system\n\thandle = 0\n\t\tcreator = launchd[1]\n\tcreator euid = 0\n\tsubdomains = {{\n{entries}\t}}\n\tservices = {{\n\t\tPRIVATE_SERVICE\n\t}}\n}}\n"
        )
        .into_bytes()
    }

    #[test]
    fn completed_removal_domain_requires_complete_system_snapshots_and_operator_control() {
        let uid = DedicatedUid::new(62001, 502).expect("dedicated fixture");
        for (entries, expected) in [
            ("\t\tuser/502\n\t\tuser/62001\n", UserDomainState::Present),
            ("\t\tuser/502\n\t\tuser/62000\n", UserDomainState::Absent),
            ("\t\tuser/502\n\t\tuser/620010\n", UserDomainState::Absent),
        ] {
            let bytes = system_domain_fixture(entries);
            let snapshot = domain_observation(0, &bytes, b"");
            assert_eq!(
                classify_user_domain(uid, 502, &snapshot, &snapshot).ok(),
                Some(expected)
            );
            for bad in [
                domain_observation(1, &bytes, b""),
                domain_observation(112, b"", b"Bad request.\n"),
                domain_observation(0, &bytes, b"PRIVATE_WARNING"),
                domain_observation(0, b"", b""),
                domain_observation(0, &system_domain_fixture(""), b""),
                domain_observation(0, &system_domain_fixture("\t\tuser/501\n"), b""),
            ] {
                assert!(classify_user_domain(uid, 502, &bad, &snapshot).is_err());
                assert!(classify_user_domain(uid, 502, &snapshot, &bad).is_err());
            }
        }
        let present = domain_observation(
            0,
            &system_domain_fixture("\t\tuser/502\n\t\tuser/62001\n"),
            b"",
        );
        let absent = domain_observation(0, &system_domain_fixture("\t\tuser/502\n"), b"");
        for (first, last) in [(&present, &absent), (&absent, &present)] {
            let error = classify_user_domain(uid, 502, first, last)
                .expect_err("a changing target is unknown");
            assert!(error.message().contains("presence changed"));
        }
    }

    #[test]
    fn completed_removal_domain_rejects_incomplete_or_ambiguous_system_structure() {
        let valid = system_domain_fixture("\t\tuser/502\n\t\tuser/62001\n");
        for end in 0..valid.len() {
            assert!(
                system_snapshot_users(&valid[..end], 502).is_err(),
                "a truncated snapshot must fail at byte {end}"
            );
        }
        let text = std::str::from_utf8(&valid).expect("ASCII fixture");
        for malformed in [
            text.replace("system = {", "user/62001 = {"),
            format!("{text}extra\n"),
            format!(
                "{}\t}}\n",
                text.strip_suffix("}\n").expect("fixture root close")
            ),
            format!(
                "{}\topaque = payload}}\n",
                text.strip_suffix("}\n").expect("fixture root close")
            ),
            text.replace("\ttype = system\n", ""),
            text.replace("\thandle = 0\n", "\thandle = 1\n"),
            text.replace("creator = launchd[1]", "creator = other[2]"),
            text.replace(
                "\tcreator euid = 0\n",
                "\tcreator euid = 0\n\tcreator euid = 0\n",
            ),
            text.replace("\tsubdomains = {", "\tother = {"),
            text.replace(
                "\tservices = {\n",
                "\tsubdomains = {\n\t\tuser/502\n\t}\n\tservices = {\n",
            ),
            text.replace("\tservices = {", "\tservices = {\n\t\textra = {"),
            text.replace("\tservices = {", "\tservices = {\n}\n"),
            text.replace("\t\tPRIVATE_SERVICE", "\tPRIVATE_SERVICE"),
            text.replace("\t\tPRIVATE_SERVICE", "\t\tPRIVATE{SERVICE"),
            text.replace(
                "\tsubdomains = {\n\t\tuser/502\n\t\tuser/62001\n\t}",
                "\touter = {\n\t\tsubdomains = {\n\t\t\tuser/502\n\t\t\tuser/62001\n\t\t}\n\t}",
            ),
            text.replace("\t\tuser/62001\n", "\t\tuser/62001\r\n"),
            text.replace("\t\tuser/62001\n", "\t\tuser/62001\0\n"),
        ] {
            assert!(system_snapshot_users(malformed.as_bytes(), 502).is_err());
        }
        let mut invalid_utf8 = valid;
        invalid_utf8[0] = 0xff;
        assert!(system_snapshot_users(&invalid_utf8, 502).is_err());
        assert!(system_snapshot_users(&vec![b'x'; MAX_FRAME - 1], 502).is_err());
    }

    #[test]
    fn completed_removal_domain_rejects_ambiguous_or_noncanonical_subdomain_entries() {
        for entry in [
            "\t\tuser/502\n",
            "\t\tuser/062001\n",
            "\t\tuser/+62001\n",
            "\t\tuser/-1\n",
            "\t\tuser/4294967296\n",
            "\t\tuser/62001/service\n",
            "\t\tuser/62001 trailing\n",
            "\t\tUser/62001\n",
            "\t\tunknown/62001\n",
            "\t\tpid/0\n",
            "\t\tuser/62001 = {\n",
            "\t\t\tuser/62001\n",
            "\tuser/62001\n",
            "\n",
        ] {
            let bytes = system_domain_fixture(&format!("\t\tuser/502\n{entry}"));
            assert!(system_snapshot_users(&bytes, 502).is_err(), "{entry:?}");
        }
        let users = system_snapshot_users(
            &system_domain_fixture(
                "\t\tuser/502\n\t\tpid/62001\n\t\tgui/501\n\t\tloginwindow/99\n",
            ),
            502,
        )
        .expect("supported non-user children");
        assert_eq!(users, BTreeSet::from([502]));
    }

    #[test]
    fn completed_removal_domain_diagnostics_identify_structure_without_inventory() {
        let uid = DedicatedUid::new(62001, 502).expect("dedicated fixture");
        let valid = domain_observation(0, &system_domain_fixture("\t\tuser/502\n"), b"");
        let invalid = domain_observation(
            0,
            &system_domain_fixture("\t\tuser/502\n\t\tPRIVATE_MALFORMED\n"),
            b"",
        );
        for (first, last, position) in [
            (&invalid, &valid, "initial system snapshot"),
            (&valid, &invalid, "final system snapshot"),
        ] {
            let error = classify_user_domain(uid, 502, first, last)
                .expect_err("malformed inventory cannot prove absence");
            assert_eq!(error.code(), tonic::Code::FailedPrecondition);
            assert!(error.message().contains(position));
            assert!(error.message().contains("subdomain entry is malformed"));
            assert!(!error.message().contains("PRIVATE"));
            assert!(error.message().len() < 256);
        }
    }

    #[test]
    fn completed_removal_revocation_command_and_diagnostics_are_exact() {
        assert!(verify_domain_revocation_command(&domain_observation(0, b"", b"")).is_ok());
        for (code, stdout, stderr) in [
            (1, b"".as_slice(), b"PRIVATE_DENIAL".as_slice()),
            (112, b"".as_slice(), b"".as_slice()),
            (0, b"PRIVATE_STDOUT".as_slice(), b"".as_slice()),
            (0, b"".as_slice(), b"PRIVATE_WARNING".as_slice()),
        ] {
            let error = verify_domain_revocation_command(&domain_observation(code, stdout, stderr))
                .expect_err("unexpected command response");
            assert_eq!(error.code(), tonic::Code::FailedPrecondition);
            assert!(error.message().contains("user revocation failed"));
            assert!(error.message().contains(&format!("exit={code}")));
            assert!(!error.message().contains("PRIVATE"));
            assert!(error.message().len() < 256);
        }
        let unknown = DomainObservationFailure::BeforeControl.status(&domain_observation(
            1,
            b"",
            b"PRIVATE_DENIAL",
        ));
        assert!(unknown.message().contains("initial system snapshot failed"));
        assert!(!unknown.message().contains("PRIVATE"));
    }

    #[test]
    fn completed_removal_commands_select_only_fixed_typed_targets() {
        assert_eq!(
            LaunchctlOperation::PrintSystem.arguments(),
            ["print", "system"]
        );
        for raw_uid in [62000, 62001, 62999] {
            let uid = DedicatedUid::new(raw_uid, 502).expect("dedicated fixture");
            assert_eq!(
                LaunchctlOperation::BootoutUser(uid).arguments(),
                ["bootout".to_owned(), format!("user/{raw_uid}")]
            );
        }
    }

    #[test]
    fn completed_removal_capture_drains_both_pipes_before_child_exit()
    -> Result<(), Box<dyn std::error::Error>> {
        let child = Command::new("/bin/sh")
            .args(["-c", "/bin/dd if=/dev/zero bs=65536 count=4 2>/dev/null; /bin/dd if=/dev/zero bs=65536 count=4 1>&2 2>/dev/null; exit 112"])
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let captured = capture_launchctl(child, Duration::from_secs(5))?;
        assert_eq!(captured.code, 112);
        assert_eq!(captured.stdout.len(), 4 * 65536);
        assert_eq!(captured.stderr.len(), 4 * 65536);
        Ok(())
    }

    #[test]
    fn completed_removal_capture_refuses_timeout_overflow_and_signal()
    -> Result<(), Box<dyn std::error::Error>> {
        for (program, args, timeout, expected) in [
            (
                "/bin/sleep",
                vec!["10"],
                Duration::from_millis(30),
                tonic::Code::DeadlineExceeded,
            ),
            (
                "/usr/bin/yes",
                vec![],
                Duration::from_secs(5),
                tonic::Code::ResourceExhausted,
            ),
            (
                "/bin/sh",
                vec!["-c", "kill -TERM $$"],
                Duration::from_secs(5),
                tonic::Code::FailedPrecondition,
            ),
        ] {
            let child = Command::new(program)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let result = capture_launchctl(child, timeout);
            assert_eq!(
                result.err().ok_or("capture unexpectedly succeeded")?.code(),
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn only_a_fresh_provision_skips_the_second_account_verify() -> Result<(), Status> {
        // An existing lease is verified again, also on a Provision retry.
        let (_, check) = lease_for_launch(Some(lease(Phase::Stopped)), true, || {
            Err(Status::internal("provisioned an existing lease"))
        })?;
        assert_eq!(check, AccountCheck::Verify);
        let (_, check) = lease_for_launch(Some(lease(Phase::Stopped)), false, || {
            Err(Status::internal("start provisioned an account"))
        })?;
        assert_eq!(check, AccountCheck::Verify);
        let (_, check) = lease_for_launch(None, true, || Ok(lease(Phase::Stopped)))?;
        assert_eq!(check, AccountCheck::JustProvisioned);
        // A failed provision is returned as is, never launched unverified.
        assert_eq!(
            lease_for_launch(None, true, || Err(Status::unavailable("dscl failed")))
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::Unavailable)
        );
        assert_eq!(
            lease_for_launch(None, false, || Ok(lease(Phase::Stopped)))
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::NotFound)
        );
        Ok(())
    }

    #[test]
    fn completed_generation_retry_never_authorizes_another_launch() {
        for phase in [Phase::Running, Phase::Stopped] {
            assert!(matches!(
                generation_is_retry(&lease(phase), "current", 1, "digest"),
                Ok(true)
            ));
            assert!(generation_is_retry(&lease(phase), "current", 1, "changed").is_err());
            assert!(generation_is_retry(&lease(phase), "old", 1, "digest").is_err());
        }
        assert!(matches!(
            generation_is_retry(&lease(Phase::Stopped), "fresh", 2, "digest"),
            Ok(false)
        ));
        for epoch in [0, 1] {
            assert!(generation_is_retry(&lease(Phase::Stopped), "fresh", epoch, "digest").is_err());
        }
        // A start after stop keeps the generation with a strictly newer epoch.
        assert!(matches!(
            generation_is_retry(&lease(Phase::Stopped), "current", 2, "digest"),
            Ok(false)
        ));
        assert!(generation_is_retry(&lease(Phase::Running), "current", 2, "digest").is_err());
        assert!(generation_is_retry(&lease(Phase::Stopped), "current", 0, "digest").is_err());
        assert!(generation_is_retry(&lease(Phase::Stopped), "current", 2, "changed").is_err());
        assert!(generation_is_retry(&lease(Phase::Stopped), "old", 2, "digest").is_err());
        for phase in [
            Phase::AccountPending,
            Phase::Testing,
            Phase::Launching,
            Phase::Quarantined,
            Phase::Retired,
        ] {
            assert!(generation_is_retry(&lease(phase), "current", 1, "digest").is_err());
            assert!(generation_is_retry(&lease(phase), "fresh", 1, "digest").is_err());
        }
    }

    #[test]
    fn operator_protocol_rejects_host_identity_and_paths() {
        for value in ["..", "../other", "/private/var", "sandbox\nname", "", "a.b"] {
            assert!(!logical_name(value));
        }
        assert!(logical_name("sandbox-123_abc"));
        let unknown_uid =
            br#"{"operation":"inspect","input":{"sandbox_id":"x","runtime_identity":"y","uid":0}}"#;
        assert!(serde_json::from_slice::<Request>(unknown_uid).is_err());
        let unknown_outer = br#"{"operation":"inspect","input":{"sandbox_id":"x","runtime_identity":"y"},"host_path":"/"}"#;
        assert!(serde_json::from_slice::<Request>(unknown_outer).is_err());
    }

    #[tokio::test]
    async fn idle_control_client_releases_its_slot_after_the_request_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_idle, mut server) = UnixStream::pair()?;
        let started = std::time::Instant::now();
        let result = read_request(&mut server).await;
        assert!(matches!(result, Err(status) if status.code() == tonic::Code::DeadlineExceeded));
        assert!(started.elapsed() < IO_TIMEOUT / 2);
        Ok(())
    }

    #[tokio::test]
    async fn oversized_wire_frame_is_rejected_before_body_allocation()
    -> Result<(), Box<dyn std::error::Error>> {
        let (mut writer, mut reader) = UnixStream::pair()?;
        writer.write_u32((MAX_FRAME + 1) as u32).await?;
        let result = read_frame::<Request>(&mut reader).await;
        assert!(matches!(result, Err(status) if status.code() == tonic::Code::ResourceExhausted));
        Ok(())
    }

    #[tokio::test]
    async fn helper_connect_error_names_socket_and_cause() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("missing.sock");
        let error = HelperClient::new(socket.clone())
            .inspect(HostTarget {
                sandbox_id: "sandbox".to_owned(),
                runtime_identity: "runtime".to_owned(),
            })
            .await
            .err()
            .ok_or("missing helper socket connected")?;
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert!(
            error.message().starts_with(&format!(
                "connect root helper at {}: No such file or directory",
                socket.display()
            )),
            "{}",
            error.message()
        );
        Ok(())
    }

    #[test]
    fn exec_ack_requires_worker_message_and_successful_close()
    -> Result<(), Box<dyn std::error::Error>> {
        let (reader, mut writer) = pipe()?;
        writer.write_all(b"appsandbox-supervisor-exec\n")?;
        drop(writer);
        assert!(read_launch_ack(reader).is_ok());
        let (reader, writer) = pipe()?;
        drop(writer);
        assert!(read_launch_ack(reader).is_err());
        let (reader, mut writer) = pipe()?;
        writer.write_all(b"appsandbox-supervisor-exec\nexec-failed\n")?;
        drop(writer);
        assert!(read_launch_ack(reader).is_err());
        Ok(())
    }

    #[test]
    fn spawned_command_releases_captured_ack_writer_before_child_exit()
    -> Result<(), Box<dyn std::error::Error>> {
        let launch = File::open("/dev/null")?;
        let (life_read, life_write) = pipe()?;
        let (mut ack_read, ack_write) = pipe()?;
        // A fixed Bourne-shell child models exec-closing fd5, then stays alive
        // reading fd4 until this test revokes the lifetime writer. No UID changes
        // or root-owned paths participate in this descriptor ownership test.
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "printf 'appsandbox-supervisor-exec\\n' >&5; exec 5>&-; read -r done <&4",
            ])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        inherit_fds(&mut command, &launch, &life_read, &ack_write)?;
        let mut child = spawn_launch_command(command)?;
        drop(launch);
        drop(life_read);
        drop(ack_write);
        let acknowledgement = read_launch_ack_before(&mut ack_read, Duration::from_secs(2));
        let child_still_running = child.try_wait()?.is_none();
        // Always release and reap our child before assertions, including when
        // a regression caused the acknowledgment reader to time out.
        drop(life_write);
        child.wait()?;
        assert!(
            acknowledgement.is_ok(),
            "captured parent writer prevented acknowledgment EOF"
        );
        assert!(
            child_still_running,
            "test child must outlive acknowledgment"
        );
        Ok(())
    }

    #[test]
    fn runtime_directory_removal_deletes_key_copies_without_following_links()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let outside = root.path().join("outside");
        std::fs::write(&outside, b"keep")?;
        let runtime = root.path().join("leases").join("62000");
        let generation = runtime.join("0123456789abcdef");
        std::fs::create_dir_all(generation.join("run"))?;
        std::fs::write(generation.join("client.key"), b"private")?;
        std::os::unix::fs::symlink(&outside, generation.join("run").join("link"))?;

        let refused =
            remove_runtime_directory(&runtime, |_| Err(Status::permission_denied("unprotected")));
        assert!(refused.is_err() && generation.join("client.key").exists());

        // The account can make its run/ directory and a link immutable. The
        // link target outside the tree keeps its own flag.
        let immutable = |path: &Path| -> std::io::Result<()> {
            let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
            // SAFETY: name is NUL-terminated and names a fixture path.
            if unsafe { lchflags(name.as_ptr(), libc::UF_IMMUTABLE) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        immutable(&outside)?;
        immutable(&generation.join("run").join("link"))?;
        immutable(&generation.join("run"))?;
        let removed = remove_runtime_directory(&runtime, |_| Ok(()));
        let outside_flags =
            std::os::darwin::fs::MetadataExt::st_flags(&std::fs::metadata(&outside)?);
        clear_file_flags(&outside)?;
        removed?;
        assert!(!runtime.exists());
        assert_eq!(outside_flags, libc::UF_IMMUTABLE);
        assert_eq!(std::fs::read(&outside)?, b"keep");
        // Missing runtimes are already removed and never reach the check.
        remove_runtime_directory(&runtime, |_| Err(Status::internal("checked")))?;
        Ok(())
    }

    #[test]
    fn runtime_paths_enable_ssh_and_fit_darwin_socket_capacity()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = Path::new(CONTROL_SOCKET)
            .parent()
            .ok_or("control socket has no parent")?;
        let directory = root
            .join("leases")
            .join(uid::MAX_DEDICATED_ID.to_string())
            .join("f".repeat(32))
            .join("run");
        let paths = supervisor_runtime_paths(&directory)?;
        assert_eq!(paths.ssh, directory.join("ssh.sock"));
        assert_eq!(paths.health, directory.join("health.sock"));
        assert_eq!(paths.main_exit, directory.join("main.exit"));
        assert_eq!(CONTROL_SOCKET.len(), 40);
        assert_eq!(paths.ssh.as_os_str().as_encoded_bytes().len(), 86);
        assert_eq!(paths.health.as_os_str().as_encoded_bytes().len(), 89);
        let backend = directory.join(BACKEND_SOCKET_NAME);
        assert_eq!(backend.as_os_str().as_encoded_bytes().len(), 90);
        for path in [
            Path::new(CONTROL_SOCKET),
            paths.ssh.as_path(),
            paths.health.as_path(),
            backend.as_path(),
        ] {
            assert!(path.as_os_str().as_encoded_bytes().len() < DARWIN_SOCKET_PATH_BYTES);
            check_socket_path(path)?;
        }
        let longest = PathBuf::from(format!("/{}", "a".repeat(102)));
        assert_eq!(longest.as_os_str().as_encoded_bytes().len() + 1, 104);
        assert!(check_socket_path(&longest).is_ok());
        assert!(check_socket_path(&PathBuf::from(format!("/{}", "a".repeat(103)))).is_err());
        Ok(())
    }

    fn record(result: QualificationResult) -> QualificationRecord {
        QualificationRecord {
            version: 1,
            inputs: QualificationInputs {
                os_product_version: "26.7.1".to_owned(),
                os_build: "25G241".to_owned(),
                architecture: "aarch64".to_owned(),
                boot_session_uuid: "6B2D7E57-58E0-4A43-8A43-0E3C2F1D7F21".to_owned(),
                helper_config_sha256: "a".repeat(64),
                application_profile_sha256: "b".repeat(64),
                sbpl_sha256: "c".repeat(64),
            },
            result,
            evidence_sha256: None,
            cleanup_receipt_sha256: Some("d".repeat(64)),
            started_at: 1,
            finished_at: 2,
            evidence: None,
        }
    }

    #[test]
    fn changed_build_boot_or_config_forces_requalification() {
        let passed = record(QualificationResult::Passed);
        assert_eq!(admission(&passed, &passed.inputs), Admission::Admit);
        type Change = fn(&mut QualificationInputs);
        let changes: [Change; 5] = [
            |inputs| inputs.os_build = "25G300".to_owned(),
            |inputs| inputs.boot_session_uuid = "0F7C3B0E-1E4B-4C55-9C0B-58D2E4A6B1C9".to_owned(),
            |inputs| inputs.helper_config_sha256 = "e".repeat(64),
            |inputs| inputs.os_product_version = "26.8".to_owned(),
            |inputs| inputs.application_profile_sha256 = "f".repeat(64),
        ];
        for change in changes {
            let mut live = passed.inputs.clone();
            change(&mut live);
            assert_eq!(admission(&passed, &live), Admission::Requalify);
        }
        let failed = record(QualificationResult::Failed {
            stage: "preconditions".to_owned(),
            message: "System Integrity Protection is not fully enabled".to_owned(),
        });
        assert_eq!(
            admission(&failed, &failed.inputs),
            Admission::Refuse(
                "host qualification failed at preconditions: System Integrity Protection is not \
                 fully enabled; fix it and run appsandbox-helper qualify"
                    .to_owned()
            )
        );
    }

    #[test]
    fn record_round_trips_and_a_torn_new_file_is_discarded()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join(QUALIFICATION_RECORD);
        let write = |path: &Path, bytes: &[u8]| -> Result<(), Status> {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .and_then(|mut file| file.write_all(bytes))
                .map_err(io_status("write test record"))
        };
        let first = record(QualificationResult::Passed);
        let bytes = serde_json::to_vec_pretty(&first)?;
        replace_record(&path, &bytes, write)?;
        let decoded: QualificationRecord = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert_eq!(
            serde_json::to_value(&decoded)?,
            serde_json::to_value(&first)?
        );

        // A crash between writing `.new` and the rename leaves a torn file.
        let torn = directory.path().join(format!("{QUALIFICATION_RECORD}.new"));
        std::fs::write(&torn, b"{\"version\":1,\"inpu")?;
        let decoded: QualificationRecord = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert_eq!(decoded.result, QualificationResult::Passed);
        let second = record(QualificationResult::Failed {
            stage: "report".to_owned(),
            message: "qualification supervisor did not report in time".to_owned(),
        });
        replace_record(&path, &serde_json::to_vec_pretty(&second)?, write)?;
        assert!(!torn.exists());
        let decoded: QualificationRecord = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert_eq!(decoded.result, second.result);

        let mut unknown = serde_json::to_value(&second)?;
        unknown["override"] = true.into();
        assert!(serde_json::from_value::<QualificationRecord>(unknown).is_err());
        Ok(())
    }

    #[test]
    fn only_a_launch_daemon_may_look_up_taskgated() {
        assert!(require_launch_daemon(0, 1).is_ok());
        for (uid, parent) in [(0, 0), (0, 2), (0, 4242), (501, 1), (501, 4242)] {
            let error = require_launch_daemon(uid, parent).err();
            assert!(
                error
                    .as_ref()
                    .is_some_and(|error| error.message().contains("LaunchDaemon")),
                "{uid} {parent}: {error:?}"
            );
        }
    }

    #[test]
    fn host_preconditions_require_sealed_snapshot_and_full_sip() {
        #[cfg(target_os = "macos")]
        {
            assert_eq!(std::mem::size_of::<RootVolumeAttributes>(), 36);
            // SAFETY: statfs contains only integer fields and arrays; zero is valid.
            let mut filesystem = unsafe { std::mem::zeroed::<libc::statfs>() };
            filesystem.f_fstypename[..5]
                .copy_from_slice(&b"apfs\0".map(|byte| byte as libc::c_char));
            filesystem.f_mntonname[0] = b'/' as libc::c_char;
            filesystem.f_flags = (libc::MNT_ROOTFS | libc::MNT_SNAPSHOT | libc::MNT_RDONLY) as u32;
            let format = libc::VOL_CAPABILITIES_FORMAT;
            let mut attributes = RootVolumeAttributes {
                length: std::mem::size_of::<RootVolumeAttributes>() as u32,
                capabilities: libc::vol_capabilities_attr_t {
                    capabilities: [0; 4],
                    valid: [0; 4],
                },
            };
            attributes.capabilities.capabilities[format] = libc::VOL_CAP_FMT_SEALED;
            attributes.capabilities.valid[format] = libc::VOL_CAP_FMT_SEALED;
            assert!(validate_sealed_volume(&filesystem, &attributes).is_ok());

            for missing in [libc::MNT_ROOTFS, libc::MNT_SNAPSHOT, libc::MNT_RDONLY] {
                let mut invalid = filesystem;
                invalid.f_flags &= !(missing as u32);
                assert!(validate_sealed_volume(&invalid, &attributes).is_err());
            }
            let mut wrong_type = filesystem;
            wrong_type.f_fstypename[0] = b'h' as libc::c_char;
            assert!(validate_sealed_volume(&wrong_type, &attributes).is_err());
            let mut wrong_mount = filesystem;
            wrong_mount.f_mntonname[1] = b'x' as libc::c_char;
            assert!(validate_sealed_volume(&wrong_mount, &attributes).is_err());
            for length in [0, 4, attributes.length - 1, attributes.length + 1] {
                let mut invalid = attributes;
                invalid.length = length;
                assert!(validate_sealed_volume(&filesystem, &invalid).is_err());
            }
            let mut unreported = attributes;
            unreported.capabilities.valid[format] = 0;
            assert!(validate_sealed_volume(&filesystem, &unreported).is_err());
            let mut unsealed = attributes;
            unsealed.capabilities.capabilities[format] = 0;
            assert!(validate_sealed_volume(&filesystem, &unsealed).is_err());
            let mut wrong_group = attributes;
            wrong_group.capabilities.valid.swap(format, 1);
            wrong_group.capabilities.capabilities.swap(format, 1);
            assert!(validate_sealed_volume(&filesystem, &wrong_group).is_err());
        }

        assert!(require_sip(b"System Integrity Protection status: enabled.\n").is_ok());
        for status in [
            "System Integrity Protection status: disabled.\n",
            "System Integrity Protection status: enabled (Custom Configuration).\n",
            "System Integrity Protection status: enabled.\nextra\n",
            "System Integrity Protection status: enabled.",
            "",
        ] {
            assert!(require_sip(status.as_bytes()).is_err(), "{status:?}");
        }
        assert!(require_authenticated_root(b"Authenticated Root status: enabled\n").is_ok());
        for status in [
            "Authenticated Root status: disabled\n",
            "Authenticated Root status: enabled (Custom Configuration)\n",
            "Authenticated Root status: enabled\nextra\n",
            "Authenticated Root status: enabled",
            "",
        ] {
            assert!(
                require_authenticated_root(status.as_bytes()).is_err(),
                "{status:?}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "needs SIP fully enabled, which hosted CI runners don't have"]
    fn this_host_reports_a_sealed_volume_and_sip() -> Result<(), Status> {
        // Read-only host queries run as the operator.
        let sip = Command::new("/usr/bin/csrutil")
            .arg("status")
            .output()
            .map_err(io_status("run csrutil"))?;
        require_sip(&sip.stdout)?;
        let authenticated_root = Command::new("/usr/bin/csrutil")
            .args(["authenticated-root", "status"])
            .output()
            .map_err(io_status("run csrutil authenticated-root"))?;
        require_authenticated_root(&authenticated_root.stdout)?;
        require_sealed_volume()
    }

    #[test]
    fn domain_observer_control_requires_present_then_absent() {
        use UserDomainState::{Absent, Present};
        assert!(require_domain_control(Present, Absent).is_ok());
        for (present, removed) in [(Absent, Absent), (Present, Present), (Absent, Present)] {
            assert!(require_domain_control(present, removed).is_err());
        }
    }

    #[test]
    fn domain_removal_waits_for_absence_through_the_drop() {
        use UserDomainState::{Absent, Present};
        assert_eq!(removal_pair_state(Present, Absent), Some(Present));
        assert_eq!(removal_pair_state(Absent, Absent), Some(Absent));
        assert_eq!(removal_pair_state(Present, Present), Some(Present));
        assert_eq!(removal_pair_state(Absent, Present), None);

        let fast = || Backoff::new(Duration::from_millis(1), Duration::from_millis(2));
        let mut observed = [Present, Present, Absent].into_iter();
        let state = poll_until_absent(
            Duration::from_secs(10),
            fast(),
            || {
                observed
                    .next()
                    .ok_or_else(|| Status::internal("observed after absence"))
            },
            || Ok(Absent),
        );
        assert_eq!(state.ok(), Some(Absent));
        assert_eq!(
            poll_until_absent(Duration::ZERO, fast(), || Ok(Present), || Ok(Present)).ok(),
            Some(Present)
        );
        assert!(
            poll_until_absent(
                Duration::from_secs(10),
                fast(),
                || Err(Status::internal("x")),
                || Ok(Absent)
            )
            .is_err()
        );
        assert!(
            poll_until_absent(
                Duration::from_secs(10),
                fast(),
                || Ok(Absent),
                || { Err(Status::internal("proof failed")) }
            )
            .is_err()
        );
    }

    #[test]
    fn cleanup_proof_tolerance_excludes_inspection_time() {
        // A slow inspection (a loaded host) doesn't use up the budget: it
        // still sleeps the whole budget between inspections, as the former
        // 100 polls of 50 ms did.
        let budget = Duration::from_millis(100);
        let inspections = std::cell::Cell::new(0_u32);
        let started = std::time::Instant::now();
        let result = await_no_uid_processes(budget, || {
            inspections.set(inspections.get() + 1);
            std::thread::sleep(Duration::from_millis(20));
            Ok(false)
        });
        assert_eq!(
            result.err().map(|error| error.message().to_owned()),
            Some("dedicated UID still has processes after cleanup".to_owned())
        );
        // Sleeps of 5, 10, 20, 40 and the last 25 ms, with a check before
        // each and one after the last.
        assert_eq!(inspections.get(), 6);
        assert!(started.elapsed() >= budget + Duration::from_millis(6 * 20));
        // An empty inventory ends the wait at once.
        assert!(await_no_uid_processes(budget, || Ok(true)).is_ok());
        // An incomplete inventory fails at once, as before.
        assert!(
            await_no_uid_processes(budget, || Err(Status::failed_precondition("incomplete")))
                .is_err()
        );
        // An inventory that has not settled is waited for like a nonempty
        // one; any other inspection failure is an incomplete inventory.
        assert!(matches!(cleanup_inventory_empty(Ok(Vec::new())), Ok(true)));
        assert!(matches!(
            cleanup_inventory_empty(Err(uid::UidError::UnstableSnapshot)),
            Ok(false)
        ));
        assert!(cleanup_inventory_empty(Err(uid::UidError::NotRoot)).is_err());
        // The production budget makes at least the former 100 inspections.
        let mut backoff = Backoff::new(Duration::from_millis(5), Duration::from_millis(50));
        let mut remaining = CLEANUP_PROOF_WAIT;
        let mut sleeps = 0;
        while !remaining.is_zero() {
            remaining = remaining.saturating_sub(backoff.delay().min(remaining));
            sleeps += 1;
        }
        assert!(sleeps >= 100, "{sleeps}");
    }

    #[test]
    fn domain_removal_counts_absence_only_when_the_proof_agrees() {
        use UserDomainState::{Absent, Present};
        let fast = || Backoff::new(Duration::from_millis(1), Duration::from_millis(2));
        // The glance sees absence twice before the proof does; only the
        // proof's absence ends the wait, and each glance absence is proven.
        let mut proofs = [Present, Absent].into_iter();
        let mut glances = 0;
        let mut proved = 0;
        let state = poll_until_absent(
            Duration::from_secs(10),
            fast(),
            || {
                glances += 1;
                Ok(Absent)
            },
            || {
                proved += 1;
                proofs
                    .next()
                    .ok_or_else(|| Status::internal("proved after absence"))
            },
        );
        assert_eq!(state.ok(), Some(Absent));
        assert_eq!((glances, proved), (2, 2));
        // A glance that keeps reporting presence never proves early, and the
        // proof alone decides at the deadline.
        let mut proved = 0;
        let state = poll_until_absent(
            Duration::from_millis(30),
            fast(),
            || Ok(Present),
            || {
                proved += 1;
                Ok(Present)
            },
        );
        assert_eq!(state.ok(), Some(Present));
        assert_eq!(proved, 1);
        // A glance of absence that the proof contradicts at the deadline
        // returns the proof's result, never the glance.
        let state = poll_until_absent(Duration::ZERO, fast(), || Ok(Absent), || Ok(Present));
        assert_eq!(state.ok(), Some(Present));
    }

    #[test]
    fn domain_observer_parser_sees_bootstrap_then_bootout() -> Result<(), Status> {
        let uid = DedicatedUid::new(62000, 501).map_err(|_| Status::internal("test UID"))?;
        let present = domain_observation(
            0,
            &system_domain_fixture("\t\tuser/501\n\t\tuser/62000\n"),
            b"",
        );
        let absent = domain_observation(0, &system_domain_fixture("\t\tuser/501\n"), b"");
        let observed_present = classify_user_domain(uid, 501, &present, &present)?;
        let observed_absent = classify_user_domain(uid, 501, &absent, &absent)?;
        require_domain_control(observed_present, observed_absent)?;
        assert!(require_domain_control(observed_absent, observed_absent).is_err());
        // Before the operator logs in, qualification waits for this result.
        assert_eq!(
            system_snapshot_users(&system_domain_fixture("\t\tuser/62000\n"), 501),
            Err(NO_OPERATOR_DOMAIN)
        );
        Ok(())
    }

    #[test]
    fn control_requests_cannot_name_the_qualification_lease() -> Result<(), Status> {
        let target = HostTarget {
            sandbox_id: QUALIFICATION_ID.to_owned(),
            runtime_identity: QUALIFICATION_ID.to_owned(),
        };
        for request in [
            Request::Stop(target.clone()),
            Request::Delete(target.clone()),
            Request::Inspect(target),
        ] {
            assert_eq!(
                request_sandbox_id(&request).err().map(|error| error.code()),
                Some(tonic::Code::InvalidArgument)
            );
        }
        let id = Uuid::new_v4().to_string();
        let ordinary = Request::Stop(HostTarget {
            sandbox_id: id.clone(),
            runtime_identity: "runtime".to_owned(),
        });
        assert_eq!(request_sandbox_id(&ordinary)?, id);
        // The wire shape of the operator's request carries no input.
        assert_eq!(
            serde_json::to_value(Request::Qualify).map_err(|_| Status::internal("encode"))?,
            serde_json::json!({"operation": "qualify"})
        );
        assert_eq!(
            serde_json::to_value(Request::Status).map_err(|_| Status::internal("encode"))?,
            serde_json::json!({"operation": "status"})
        );
        assert!(request_sandbox_id(&Request::Status).is_err());
        Ok(())
    }

    #[test]
    fn only_transient_qualification_failures_are_retried() {
        let failed = |stage: &str| QualificationResult::Failed {
            stage: stage.to_owned(),
            message: String::new(),
        };
        assert!(!retry_qualification(&QualificationResult::Passed));
        for stage in ["inputs", "preconditions"] {
            assert!(!retry_qualification(&failed(stage)), "{stage}");
        }
        for stage in [
            "account",
            "domain observer",
            "launch",
            "supervisor",
            "cleanup",
        ] {
            assert!(retry_qualification(&failed(stage)), "{stage}");
        }
    }

    #[test]
    fn control_requests_accept_only_a_canonical_lowercase_uuid() {
        let uuid = Uuid::new_v4();
        for id in [
            "HOST-QUALIFICATION".to_owned(),
            "Host-Qualification".to_owned(),
            "x1".to_owned(),
            uuid.hyphenated().to_string().to_ascii_uppercase(),
            uuid.simple().to_string(),
            uuid.braced().to_string(),
            Uuid::nil().to_string(),
            String::new(),
        ] {
            let provision = Request::Provision(HostLaunchRequest {
                sandbox_id: id.clone(),
                sandbox_name: "name".to_owned(),
                runtime_identity: "runtime".to_owned(),
                generation_id: "generation".to_owned(),
                workspace: "default".to_owned(),
                launch_authentication: Vec::new(),
                command: Vec::new(),
                environment: BTreeMap::new(),
                tty: false,
                await_main_process_attachment: false,
                runtime_options: Default::default(),
                policy: Vec::new(),
                log_level: String::new(),
            });
            assert_eq!(
                request_sandbox_id(&provision)
                    .err()
                    .map(|error| error.code()),
                Some(tonic::Code::InvalidArgument),
                "{id}"
            );
        }
    }

    #[test]
    fn qualification_descriptor_passes_the_sandbox_id_check()
    -> Result<(), Box<dyn std::error::Error>> {
        // Root-only checks follow, so compare with an ordinary launch: the
        // reserved ID must fail exactly where a gateway UUID fails.
        let config = installed_config();
        let inputs = QualificationInputs {
            os_product_version: "26.7.1".to_owned(),
            os_build: "25G241".to_owned(),
            architecture: "aarch64".to_owned(),
            boot_session_uuid: "6B2D7E57-58E0-4A43-8A43-0E3C2F1D7F21".to_owned(),
            helper_config_sha256: "a".repeat(64),
            application_profile_sha256: "9".repeat(64),
            sbpl_sha256: "b".repeat(64),
        };
        let bundle = qualification_bundle(&format!("q{}", Uuid::new_v4().simple()))?;
        let policy = qualification_policy()?;
        let validate = |sandbox_id: &str| -> Result<String, Status> {
            let mut lease = lease(Phase::Stopped);
            lease.sandbox_id = sandbox_id.to_owned();
            let descriptor = launch_descriptor(
                &config,
                &lease,
                &bundle,
                PathBuf::from("/install/policy.yaml"),
                policy.as_bytes(),
                LaunchQualification::Measure(&inputs),
            )?;
            Ok(descriptor
                .validate(config.operator_uid)
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default())
        };
        let reserved = validate(QUALIFICATION_ID)?;
        assert!(!reserved.contains("sandbox ID"), "{reserved}");
        assert_eq!(reserved, validate(&Uuid::new_v4().to_string())?);
        assert!(validate("HOST-QUALIFICATION")?.contains("sandbox ID"));
        Ok(())
    }

    #[test]
    fn only_the_qualification_lease_resets_its_generation_history() {
        let mut ordinary = lease(Phase::Stopped);
        assert!(reset_qualification_history(&mut ordinary).is_err());
        assert_eq!(ordinary.generations.len(), 2);
        let mut qualification = lease(Phase::Stopped);
        qualification.sandbox_id = QUALIFICATION_ID.to_owned();
        assert!(reset_qualification_history(&mut qualification).is_ok());
        assert!(qualification.generations.is_empty());
    }

    #[test]
    fn launch_names_the_receipt_of_its_qualification() -> Result<(), Box<dyn std::error::Error>> {
        let (mut descriptor, receipt) = cleanup_fixture()?;
        let mut config = HelperCleanupConfig {
            socket: PathBuf::from("/private/var/lib/test/assurance.sock"),
            receipt_sha256: receipt.digest()?,
            helper: ProcessIdentity {
                pid: 1,
                start_time_micros: 1,
                uid: 0,
                gid: 0,
            },
            helper_audit_token: HelperAuditToken { words: [0; 8] },
        };
        // A qualification descriptor cannot name its own receipt.
        config.validate_receipt(&descriptor, LaunchMode::Qualify)?;
        assert!(
            config
                .validate_receipt(&descriptor, LaunchMode::Sandbox)
                .is_err()
        );
        descriptor.qualification.cleanup_receipt_sha256 = receipt.digest()?;
        config.validate_receipt(&descriptor, LaunchMode::Sandbox)?;
        assert!(
            config
                .validate_receipt(&descriptor, LaunchMode::Qualify)
                .is_err()
        );
        config.receipt_sha256 = "e".repeat(64);
        assert!(
            config
                .validate_receipt(&descriptor, LaunchMode::Sandbox)
                .is_err()
        );
        config.receipt_sha256 = "E".repeat(64);
        descriptor.qualification.cleanup_receipt_sha256 = config.receipt_sha256.clone();
        assert!(
            config
                .validate_receipt(&descriptor, LaunchMode::Sandbox)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn only_the_confirmed_supervisor_reports_its_gateway_attachment()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, receipt) = cleanup_fixture()?;
        let mut lease = lease(Phase::Running);
        lease.descriptor = Some(descriptor);
        let supervisor = ProcessIdentity {
            pid: 100,
            start_time_micros: 98,
            uid: 62000,
            gid: 62000,
        };
        let (_assurance_cancel, _) = tokio::sync::oneshot::channel();
        let process = LiveProcess {
            child: Command::new("/bin/sleep").arg("30").spawn()?,
            _liveness: tempfile::tempfile()?,
            _proxy_listener: None,
            supervisor: supervisor.clone(),
            cleanup: HelperCleanupConfig {
                socket: PathBuf::from("/private/var/lib/test/assurance.sock"),
                receipt_sha256: receipt.digest()?,
                helper: supervisor.clone(),
                helper_audit_token: HelperAuditToken { words: [0; 8] },
            },
            receipt,
            nonces: BTreeSet::new(),
            pending_assurance: None,
            report: None,
            _assurance_cancel,
        };
        let mut engine = Engine {
            config: installed_config(),
            leases: BTreeMap::from([(lease.sandbox_id.clone(), lease.clone())]),
            live: BTreeMap::from([(lease.sandbox_id.clone(), process)]),
            proxy_reservations: BTreeMap::new(),
            last_recovery_attempt: std::time::Instant::now(),
            _ownership: Arc::new(tempfile::tempfile()?),
            reserved_uids: Arc::new(std::sync::Mutex::new(BTreeSet::new())),
            operation_fence: None,
        };
        let id = lease.sandbox_id.clone();
        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            let written = |_: &HelperConfig, _: &Lease| Ok(());
            // Not before the boundary confirm answered a challenge.
            assert!(
                engine
                    .gateway_attached(&id, "current", &supervisor, written)
                    .is_err()
            );
            if let Some(process) = engine.live.get_mut(&id) {
                process.nonces.insert("a".repeat(32));
            }
            let mut other = supervisor.clone();
            other.start_time_micros += 1;
            assert!(
                engine
                    .gateway_attached(&id, "current", &other, written)
                    .is_err()
            );
            assert!(
                engine
                    .gateway_attached(&id, "old", &supervisor, written)
                    .is_err()
            );
            assert!(!engine.leases[&id].attached);
            engine.gateway_attached(&id, "current", &supervisor, written)?;
            assert!(engine.leases[&id].attached);
            Ok(())
        })();
        for process in engine.live.values_mut() {
            let _ = process.child.kill();
            let _ = process.child.wait();
        }
        result
    }

    #[test]
    fn qualification_report_must_come_from_the_running_qualification()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, receipt) = cleanup_fixture()?;
        let mut lease = lease(Phase::Running);
        lease.sandbox_id = QUALIFICATION_ID.to_owned();
        lease.descriptor = Some(descriptor);
        let supervisor = ProcessIdentity {
            pid: 100,
            start_time_micros: 98,
            uid: 62000,
            gid: 62000,
        };
        let child = Command::new("/bin/sleep").arg("30").spawn()?;
        let (_assurance_cancel, _) = tokio::sync::oneshot::channel();
        let process = LiveProcess {
            child,
            _liveness: tempfile::tempfile()?,
            _proxy_listener: None,
            supervisor: supervisor.clone(),
            cleanup: HelperCleanupConfig {
                socket: PathBuf::from("/private/var/lib/test/assurance.sock"),
                receipt_sha256: receipt.digest()?,
                helper: supervisor.clone(),
                helper_audit_token: HelperAuditToken { words: [0; 8] },
            },
            receipt,
            nonces: BTreeSet::new(),
            pending_assurance: None,
            report: None,
            _assurance_cancel,
        };
        let mut engine = Engine {
            config: installed_config(),
            leases: BTreeMap::from([(lease.sandbox_id.clone(), lease.clone())]),
            live: BTreeMap::from([(lease.sandbox_id.clone(), process)]),
            proxy_reservations: BTreeMap::new(),
            last_recovery_attempt: std::time::Instant::now(),
            _ownership: Arc::new(tempfile::tempfile()?),
            reserved_uids: Arc::new(std::sync::Mutex::new(BTreeSet::new())),
            operation_fence: None,
        };
        let failed = QualificationReport::Failed {
            stage: "supervisor".to_owned(),
            message: "probe failed".to_owned(),
        };
        let check = |engine: &Engine, generation: &str, peer: &ProcessIdentity| {
            engine.check_qualification_report(QUALIFICATION_ID, generation, peer, &failed)
        };
        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            check(&engine, "current", &supervisor)?;
            let mut other = supervisor.clone();
            other.start_time_micros += 1;
            assert!(check(&engine, "current", &other).is_err());
            assert!(check(&engine, "old", &supervisor).is_err());
            let mut stopped = lease.clone();
            stopped.phase = Phase::Stopped;
            engine.leases.insert(QUALIFICATION_ID.to_owned(), stopped);
            assert!(check(&engine, "current", &supervisor).is_err());
            // A sandbox lease never qualifies the host, even when running.
            let mut sandbox = lease.clone();
            sandbox.sandbox_id = "sandbox".to_owned();
            engine.leases.insert("sandbox".to_owned(), sandbox);
            if let Some(process) = engine.live.remove(QUALIFICATION_ID) {
                engine.live.insert("sandbox".to_owned(), process);
            }
            assert!(
                engine
                    .check_qualification_report("sandbox", "current", &supervisor, &failed)
                    .is_err()
            );
            Ok(())
        })();
        for process in engine.live.values_mut() {
            let _ = process.child.kill();
            let _ = process.child.wait();
        }
        result
    }
}
