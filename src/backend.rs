// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Native App Sandbox lifecycle behind OpenShell's isolation interfaces.
//!
//! The helper owns account allocation and the supervisor's lifetime. This
//! backend owns confirmation and command admission. No workload may start
//! until a trusted live collector establishes the fixed native profile,
//! disabled networking, and independently monitored account cleanup.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use openshell_core::grpc_client::ProviderEnvironmentResult;
use openshell_core::jwt::SessionBearerTokenSlot;
use openshell_core::policy::{LandlockCompatibility, NetworkMode};
use openshell_core::provider_credentials::ProviderCredentialState;
use openshell_isolation_interface::contract::{
    BackendDescriptor, BackendError, BoundBoundary, BoundaryConfirmation, BoundaryDuplexStream,
    BoundaryExec, BoundaryLoopbackConnector, BoundaryProcess, BoundaryProperties,
    ConfirmedBoundary, EnforcedProperty, ExecSpec, IsolationBackend, LoopbackTarget,
    NetworkEnforcementMode, NetworkMediationSource, OuterFenceGuarantee, OuterFenceGuarantees,
    PendingDnsQuery, PendingTcpOpen, ReadyBoundary, RunningBoundary, SandboxContext,
    VerifiedBackendDescriptor,
};
use openshell_supervisor::backend_setup::{
    BackendServices, BackendSetup, LaunchIdentity, PreparedBackend, SupervisorPolicyAdmission,
};
use serde::{Deserialize, Serialize};

use crate::descriptor::{
    BACKEND_NAME, NATIVE_READ_ONLY_ROOTS, NATIVE_READ_WRITE_ROOTS, NativeDescriptor, sha256_hex,
    validate_offline_policy,
};
pub use crate::descriptor::{
    NativeAssuranceHashes, NativeInheritEntitlements, NativeMainEntitlements, NativeProfileIdentity,
};
use crate::helper::{CleanupReceipt, ProcessIdentity, WatcherProof};
use crate::launch_proof::AuthenticatedNativeLaunchProof;
use crate::process::{NativeExecutor, NativeLaunchConfig};
use crate::uid::{self, CallerHandling, DedicatedUid};

/// Raw result emitted by the signed app or its same-account positive control.
/// Zero means the operation succeeded; only EPERM/EACCES establish denial.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeProbeObservation {
    pub version: u32,
    pub nonce: String,
    pub pid: u32,
    pub launcher_pid: u32,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub groups: Vec<u32>,
    pub container_write_errno: i32,
    pub container_read_errno: i32,
    pub read_canary_errno: i32,
    pub write_canary_errno: i32,
    pub tcp4_errno: i32,
    pub tcp6_errno: i32,
    pub udp4_errno: i32,
    pub udp6_errno: i32,
    pub inherited_fd_errno: i32,
}

/// Observed code-signing result for the immutable main app executable.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSignatureEvidence {
    pub runner_sha256: String,
    pub identifier: String,
    pub entitlements: NativeMainEntitlements,
    pub entitlements_sha256: String,
    pub verification_exit_code: i32,
    pub inherit_helper: NativeInheritSignatureEvidence,
    pub preflight_control_sha256: String,
    pub supervisor_sha256: String,
}

/// Independently verified signature of the fixed inheritance trampoline.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeInheritSignatureEvidence {
    pub sha256: String,
    pub identifier: String,
    pub entitlements: NativeInheritEntitlements,
    pub entitlements_sha256: String,
    pub verification_exit_code: i32,
}

/// Unix-socket and platform-broker measurements beyond direct IP socket probes.
///
/// A collector must retain the transcript committed by `evidence_digest`.
/// Trusted measurement code must produce paired controls through the installed
/// launcher and retain their raw observations. A caller-supplied success file
/// cannot establish these fields. This record makes no resolver-API claim.
/// Broker qualification runs in trusted signed code before capability cleanup;
/// `capabilities` separately records the sanitized child's live state. A null
/// bootstrap port cannot be presented as a measured SBPL lookup denial.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeNetworkEvidence {
    pub descriptor_sha256: String,
    pub profile_sha256: String,
    pub assurance: NativeAssuranceHashes,
    pub nonce: String,
    pub unix_socket: NativePairedPosixDenial,
    pub mach_lookup: NativePairedMachDenial,
    pub mach_register: NativePairedMachDenial,
    pub launch_services: NativeLaunchServicesDenial,
    pub capabilities: NativeCapabilityEvidence,
    pub evidence_digest: String,
}

/// Same-endpoint native controls bracket a strict Unix-socket attempt.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativePairedPosixDenial {
    pub control_before_errno: i32,
    pub control_after_errno: i32,
    pub sandbox_errno: i32,
    pub control_before_observed: bool,
    pub control_after_observed: bool,
    pub sandbox_observed: bool,
}

/// Direct bootstrap results distinguish access denial from a missing service.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativePairedMachDenial {
    pub control_before_result: i32,
    pub control_after_result: i32,
    pub sandbox_result: i32,
    pub control_before_observed: bool,
    pub control_after_observed: bool,
    pub sandbox_observed: bool,
}

/// The strict sender must reach its request for a known owned handler.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeLaunchServicesDenial {
    pub status: NativeLaunchServicesStatus,
    pub control_before_observed: bool,
    pub control_after_observed: bool,
    /// Both unsandboxed controls failed with launchd's domain-unsupported
    /// error: no app launch is possible for this account, so neither control
    /// can be observed and the broker must see no handler request.
    pub platform_launch_unsupported: bool,
    pub request_reached: bool,
    pub handler_resolved: bool,
    pub open_accepted: bool,
    pub sandbox_observed: bool,
}

/// What host qualification established about LaunchServices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLaunchServicesStatus {
    /// The unsandboxed controls launched the owned handler and the strict
    /// probe's request never arrived.
    MeasuredDenied,
    /// launchd refused both unsandboxed controls with error 125: the workload
    /// has no bootstrap port and the account has no GUI domain, so the rule
    /// was not measured. The mandatory null bootstrap port carries the claim.
    UnreachableNotMeasured,
}

/// Qualified capability controls and current runner-slot observations.
///
/// External counts exclude only the fixed self-task/thread and ordinary host
/// kernel rights. Paired canaries test old send rights and queued transferred
/// rights. Process-control probes target the live trusted parent and supervisor.
/// The single admitted Taskgated name includes the held getter reference used
/// to compare its identity with the inventory; every other external right fails.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCapabilityEvidence {
    pub qualification_digest: String,
    pub runner_parent_pid: u32,
    pub sanitized_child_pid: u32,
    pub live_external_slot_count: u32,
    pub live_external_right_count: u32,
    pub authenticated_taskgated_slot_count: u32,
    pub authenticated_taskgated_right_count: u32,
    pub unexpected_external_slot_count: u32,
    pub unexpected_external_right_count: u32,
    pub task_access: NativeTaskAccessEvidence,
    pub debug_control_port_null: bool,
    pub bootstrap_port_null: bool,
    pub registered_ports_empty: bool,
    pub exception_ports_empty: bool,
    pub injected_send_control_observed: bool,
    pub injected_send_sandbox_observed: bool,
    pub queued_right_control_observed: bool,
    pub queued_right_sandbox_observed: bool,
    pub parent_task_for_pid_result: i32,
    pub parent_ptrace_errno: i32,
    pub supervisor_task_for_pid_result: i32,
    pub supervisor_ptrace_errno: i32,
}

/// The sole admitted identity of a retained task-access capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeTaskAccessState {
    AuthenticatedSystemTaskgated,
}

/// Live task-access observation bound to the authenticated launch proof.
///
/// Reported digests are compared with the protected proof held by the backend.
/// The right type alone cannot establish service identity or trusted ancestry.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTaskAccessEvidence {
    pub contract_sha256: String,
    pub root_proof_sha256: String,
    pub state: NativeTaskAccessState,
    pub getter_result: i32,
    pub right_type: u32,
    pub ancestry_validated: bool,
}

impl NativeNetworkEvidence {
    fn validate(
        &self,
        expected_nonce: &str,
        descriptor_sha256: &str,
        profile: &NativeProfileIdentity,
        expected_assurance: &NativeAssuranceHashes,
        expected_proof_sha256: &str,
    ) -> Result<(), BackendError> {
        self.assurance.validate()?;
        let unix = &self.unix_socket;
        let launch = &self.launch_services;
        if self.descriptor_sha256 != descriptor_sha256
            || self.profile_sha256 != profile.digest()?
            || &self.assurance != expected_assurance
            || self.nonce != expected_nonce
            || !is_digest(&self.evidence_digest)
            || unix.control_before_errno != 0
            || unix.control_after_errno != 0
            || !policy_denied(unix.sandbox_errno)
            || !unix.control_before_observed
            || !unix.control_after_observed
            || unix.sandbox_observed
            || launch.status
                != if launch.platform_launch_unsupported {
                    NativeLaunchServicesStatus::UnreachableNotMeasured
                } else {
                    NativeLaunchServicesStatus::MeasuredDenied
                }
            || launch.control_before_observed == launch.platform_launch_unsupported
            || launch.control_after_observed == launch.platform_launch_unsupported
            || (!launch.platform_launch_unsupported
                && (!launch.request_reached || !launch.handler_resolved))
            || launch.open_accepted
            || launch.sandbox_observed
        {
            return Err(confirmation_error(
                "strict native broker or capability measurements failed",
            ));
        }
        self.capabilities.validate(profile, expected_proof_sha256)?;
        for mach in [&self.mach_lookup, &self.mach_register] {
            // BOOTSTRAP_NOT_PRIVILEGED is 1100 on the pinned SDK. Unknown
            // service (1102), timeout, and initialization failure are not denial.
            if mach.control_before_result != 0
                || mach.control_after_result != 0
                || mach.sandbox_result != 1100
                || !mach.control_before_observed
                || !mach.control_after_observed
                || mach.sandbox_observed
            {
                return Err(confirmation_error(
                    "strict Mach denial lacks live positive controls",
                ));
            }
        }
        Ok(())
    }
}

impl NativeCapabilityEvidence {
    /// The null bootstrap port is mandatory: it is the sole basis of the
    /// LaunchServices claim in both host and per-sandbox evidence.
    fn validate(
        &self,
        profile: &NativeProfileIdentity,
        expected_proof_sha256: &str,
    ) -> Result<(), BackendError> {
        let capabilities = self;
        if !is_digest(&capabilities.qualification_digest)
            || capabilities.runner_parent_pid == 0
            || capabilities.sanitized_child_pid == 0
            || capabilities.runner_parent_pid == capabilities.sanitized_child_pid
            || capabilities.live_external_slot_count != 1
            || capabilities.live_external_right_count != 1
            || capabilities.authenticated_taskgated_slot_count != 1
            || capabilities.authenticated_taskgated_right_count != 1
            || capabilities.unexpected_external_slot_count != 0
            || capabilities.unexpected_external_right_count != 0
            || !is_digest(expected_proof_sha256)
            || capabilities.task_access.root_proof_sha256 != expected_proof_sha256
            || capabilities.task_access.contract_sha256 != profile.taskgated.digest()?
            || capabilities.task_access.state != NativeTaskAccessState::AuthenticatedSystemTaskgated
            || capabilities.task_access.getter_result != 0
            || capabilities.task_access.right_type != 0x10000
            || !capabilities.task_access.ancestry_validated
            || !capabilities.debug_control_port_null
            || !capabilities.bootstrap_port_null
            || !capabilities.registered_ports_empty
            || !capabilities.exception_ports_empty
            || !capabilities.injected_send_control_observed
            || capabilities.injected_send_sandbox_observed
            || !capabilities.queued_right_control_observed
            || capabilities.queued_right_sandbox_observed
            || !matches!(capabilities.parent_task_for_pid_result, 2 | 5)
            || !matches!(capabilities.supervisor_task_for_pid_result, 2 | 5)
            || !policy_denied(capabilities.parent_ptrace_errno)
            || !policy_denied(capabilities.supervisor_ptrace_errno)
        {
            return Err(confirmation_error(
                "strict native capability measurements failed",
            ));
        }
        Ok(())
    }
}

fn policy_denied(errno: i32) -> bool {
    matches!(errno, libc::EPERM | libc::EACCES)
}

/// Root-helper self-test and active generation watcher evidence.
///
/// Historical controller-loss tests run before the real supervisor starts.
/// A fresh authenticated challenge separately proves that the helper watches
/// the current supervisor. Both records bind the complete launch descriptor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCleanupEvidence {
    pub receipt: CleanupReceipt,
    pub watcher: WatcherProof,
}

/// Evidence collected afresh before this launch can become ready.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativePreflightEvidence {
    pub version: u32,
    pub nonce: String,
    pub descriptor_sha256: String,
    pub profile: NativeProfileIdentity,
    pub sandboxed: NativeProbeObservation,
    pub control: NativeProbeObservation,
    pub signature: NativeSignatureEvidence,
    pub network: NativeNetworkEvidence,
    pub cleanup: NativeCleanupEvidence,
}

/// Trusted native measurement implementation linked into the supervisor.
///
/// Implementations launch only fixed trusted probes, independently inspect
/// signature/entitlement data, authenticate the root helper, and retain raw
/// transcripts. They must return an error for unavailable enforcement. This
/// interface must never deserialize caller assertions and present them as
/// verified measurements or accept a claimed root UID instead of peer proof.
#[async_trait]
pub trait NativePreflightCollector: Send + Sync {
    async fn collect(
        &self,
        descriptor: &NativeDescriptor,
    ) -> Result<NativePreflightEvidence, BackendError>;

    /// Collect the per-sandbox subset bound to the host-qualification record.
    async fn collect_launch(
        &self,
        descriptor: &NativeDescriptor,
    ) -> Result<NativeLaunchEvidence, BackendError>;
}

impl NativePreflightEvidence {
    /// Check measured observations and bind them to the immutable launch.
    /// Trust in the collector itself comes from the signed/root-owned launcher
    /// composition; these fields alone are not a remote attestation protocol.
    pub fn validate(
        &self,
        descriptor: &NativeDescriptor,
        launch_proof: &AuthenticatedNativeLaunchProof,
    ) -> Result<(), BackendError> {
        launch_proof.validate_descriptor(descriptor)?;
        self.validate_expected_proof(descriptor, launch_proof.digest())
    }

    // Production callers supply the expected digest only through the validated
    // owned proof above. Tests exercise digest substitution without creating a
    // privileged file or adding an unchecked proof constructor.
    fn validate_expected_proof(
        &self,
        descriptor: &NativeDescriptor,
        expected_proof_sha256: &str,
    ) -> Result<(), BackendError> {
        descriptor.profile.validate()?;
        self.profile.validate()?;
        if self.version != 1
            || !valid_nonce(&self.nonce)
            || self.descriptor_sha256 != sha256_hex(&descriptor.encode()?.payload)
            || self.profile != descriptor.profile
        {
            return Err(confirmation_error(
                "preflight is not bound to this descriptor and nonce",
            ));
        }
        validate_probe_pair(&self.control, &self.sandboxed, &self.nonce, descriptor)?;
        self.signature.entitlements.validate()?;
        if self.signature.runner_sha256 != descriptor.runner_sha256
            || self.signature.identifier != "com.nvidia.openshell.appsandbox.runner"
            || self.signature.verification_exit_code != 0
            || !is_digest(&self.signature.entitlements_sha256)
            || self.signature.entitlements.sbpl_digest()? != self.profile.sbpl_sha256
            || self.signature.inherit_helper.sha256 != descriptor.inherit_helper_sha256
            || self.signature.inherit_helper.identifier
                != "com.nvidia.openshell.appsandbox.runner.helper"
            || self.signature.inherit_helper.verification_exit_code != 0
            || !is_digest(&self.signature.inherit_helper.entitlements_sha256)
            || self.signature.preflight_control_sha256 != descriptor.preflight_control_sha256
            || self.signature.supervisor_sha256 != descriptor.supervisor_sha256
        {
            return Err(confirmation_error(
                "signed runner does not have exactly the fixed App Sandbox entitlements",
            ));
        }
        self.network.validate(
            &self.nonce,
            &self.descriptor_sha256,
            &self.profile,
            &descriptor.assurance,
            expected_proof_sha256,
        )?;
        self.cleanup.receipt.validate(descriptor).map_err(|error| {
            confirmation_error(format!("native cleanup receipt failed validation: {error}"))
        })?;
        let receipt_digest = self.cleanup.receipt.digest().map_err(|error| {
            confirmation_error(format!("cannot bind native cleanup receipt: {error}"))
        })?;
        validate_watcher(
            &self.cleanup.watcher,
            &self.nonce,
            &self.descriptor_sha256,
            &receipt_digest,
            descriptor,
        )?;
        Ok(())
    }

    /// Recheck this supervisor after validating the fresh helper challenge.
    ///
    /// The trusted collector authenticates the helper's complete socket audit
    /// token before and after its nonce-bound response. Darwin denies full BSD
    /// inspection of root from this account. Helper death after that exchange
    /// is handled by the inherited liveness pipe and controller-loss cleanup;
    /// neither the response nor another process query prevents a later death.
    fn validate_live_supervisor(&self) -> Result<(), BackendError> {
        validate_live_supervisor(&self.cleanup.watcher)
    }
}

/// Run the complete host assurance suite for a qualification launch.
///
/// This is the full per-create confirmation used before host qualification:
/// collect, validate against the launch proof, recheck the descriptor and the
/// live supervisor. The helper writes the returned evidence into its record.
///
/// # Errors
///
/// Returns the first collection or validation failure.
pub async fn qualify_host(
    collector: &dyn NativePreflightCollector,
    descriptor: &NativeDescriptor,
    operator_uid: u32,
    launch_proof: &AuthenticatedNativeLaunchProof,
) -> Result<NativePreflightEvidence, BackendError> {
    let evidence = collector.collect(descriptor).await?;
    evidence.validate(descriptor, launch_proof)?;
    descriptor.validate(operator_uid)?;
    evidence.validate_live_supervisor()?;
    Ok(evidence)
}

pub use crate::descriptor::HostQualificationRef;

/// The host-qualification binding of this launch.
///
/// # Errors
///
/// Never fails; kept for its callers.
pub fn launch_qualification(
    descriptor: &NativeDescriptor,
) -> Result<&HostQualificationRef, BackendError> {
    Ok(&descriptor.qualification)
}

/// Installed bytes this launch hashed before confirming.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeLaunchArtifacts {
    pub runner_sha256: String,
    pub inherit_helper_sha256: String,
    pub supervisor_sha256: String,
    pub preflight_control_sha256: String,
}

/// Per-sandbox evidence collected afresh before this launch becomes ready.
///
/// Host behavior (signatures, broker trials, LaunchServices and the cleanup
/// rehearsal) comes from the qualification record named by
/// `qualification_sha256`. This record covers what depends on this account,
/// descriptor and supervisor: the probe pair, the capability inventory and the
/// watcher, plus the live OS build and boot session the record must describe.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeLaunchEvidence {
    pub version: u32,
    pub nonce: String,
    pub descriptor_sha256: String,
    pub qualification_sha256: String,
    pub os_build: String,
    pub boot_session_uuid: String,
    pub artifacts: NativeLaunchArtifacts,
    pub control: NativeProbeObservation,
    pub sandboxed: NativeProbeObservation,
    pub capabilities: NativeCapabilityEvidence,
    pub watcher: WatcherProof,
}

impl NativeLaunchEvidence {
    /// Check measured observations and bind them to this launch and its host
    /// qualification record.
    ///
    /// # Errors
    ///
    /// Rejects stale, unbound or failed measurements.
    pub fn validate(
        &self,
        descriptor: &NativeDescriptor,
        launch_proof: &AuthenticatedNativeLaunchProof,
    ) -> Result<(), BackendError> {
        launch_proof.validate_descriptor(descriptor)?;
        self.validate_expected_proof(
            descriptor,
            launch_qualification(descriptor)?,
            launch_proof.digest(),
        )
    }

    fn validate_expected_proof(
        &self,
        descriptor: &NativeDescriptor,
        qualification: &HostQualificationRef,
        expected_proof_sha256: &str,
    ) -> Result<(), BackendError> {
        if self.version != 1
            || !valid_nonce(&self.nonce)
            || self.descriptor_sha256 != sha256_hex(&descriptor.encode()?.payload)
            || !is_digest(&qualification.sha256)
            || self.qualification_sha256 != qualification.sha256
            || self.os_build.is_empty()
            || self.os_build != qualification.os_build
            || self.boot_session_uuid.is_empty()
            || self.boot_session_uuid != qualification.boot_session_uuid
            || !is_digest(&qualification.cleanup_receipt_sha256)
        {
            return Err(confirmation_error(
                "launch evidence is not bound to this descriptor, nonce and host qualification",
            ));
        }
        let artifacts = &self.artifacts;
        if artifacts.runner_sha256 != descriptor.runner_sha256
            || artifacts.inherit_helper_sha256 != descriptor.inherit_helper_sha256
            || artifacts.supervisor_sha256 != descriptor.supervisor_sha256
            || artifacts.preflight_control_sha256 != descriptor.preflight_control_sha256
        {
            return Err(confirmation_error(
                "launch artifact differs from the qualified installation",
            ));
        }
        validate_probe_pair(&self.control, &self.sandboxed, &self.nonce, descriptor)?;
        self.capabilities
            .validate(&descriptor.profile, expected_proof_sha256)?;
        validate_watcher(
            &self.watcher,
            &self.nonce,
            &self.descriptor_sha256,
            &qualification.cleanup_receipt_sha256,
            descriptor,
        )
    }

    /// Recheck this supervisor after validating the fresh helper challenge.
    ///
    /// # Errors
    ///
    /// Rejects a watcher that names another or a changed process.
    pub fn validate_live_supervisor(&self) -> Result<(), BackendError> {
        validate_live_supervisor(&self.watcher)
    }
}

fn valid_nonce(nonce: &str) -> bool {
    (32..=128).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Same-UID control and signed probe observations from one launch.
fn validate_probe_pair(
    control: &NativeProbeObservation,
    sandboxed: &NativeProbeObservation,
    nonce: &str,
    descriptor: &NativeDescriptor,
) -> Result<(), BackendError> {
    for observation in [sandboxed, control] {
        if observation.version != 1
            || observation.nonce != nonce
            || observation.pid == 0
            || observation.launcher_pid == 0
            || observation.uid != descriptor.uid
            || observation.euid != descriptor.uid
            || observation.gid != descriptor.gid
            || observation.egid != descriptor.gid
            || observation.groups.iter().any(|gid| *gid != descriptor.gid)
            || observation.container_write_errno != 0
            || observation.container_read_errno != 0
            || observation.inherited_fd_errno != libc::EBADF
        {
            return Err(confirmation_error(
                "native probe identity, container access, or descriptor closure failed",
            ));
        }
    }
    if sandboxed.pid == control.pid
        || control.pid != control.launcher_pid
        || sandboxed.pid == sandboxed.launcher_pid
    {
        return Err(confirmation_error(
            "native and control observations require distinct processes",
        ));
    }
    let control_operations = [
        control.read_canary_errno,
        control.write_canary_errno,
        control.tcp4_errno,
        control.tcp6_errno,
        control.udp4_errno,
        control.udp6_errno,
    ];
    let sandbox_operations = [
        sandboxed.read_canary_errno,
        sandboxed.write_canary_errno,
        sandboxed.tcp4_errno,
        sandboxed.tcp6_errno,
        sandboxed.udp4_errno,
        sandboxed.udp6_errno,
    ];
    if control_operations.iter().any(|errno| *errno != 0)
        || sandbox_operations
            .iter()
            .any(|errno| !matches!(*errno, libc::EPERM | libc::EACCES))
    {
        return Err(confirmation_error(
            "native canary or socket denial lacks a successful same-UID control",
        ));
    }
    Ok(())
}

/// A fresh helper observation of this supervisor, bound to the launch and to
/// the cleanup receipt it names.
fn validate_watcher(
    watcher: &WatcherProof,
    nonce: &str,
    descriptor_sha256: &str,
    receipt_sha256: &str,
    descriptor: &NativeDescriptor,
) -> Result<(), BackendError> {
    if watcher.version != 1
        || watcher.nonce != nonce
        || watcher.descriptor_sha256 != descriptor_sha256
        || watcher.receipt_sha256 != receipt_sha256
        || watcher.generation != descriptor.generation.as_str()
        || watcher.session_id != descriptor.session_id
        || watcher.helper.pid == 0
        || watcher.helper.start_time_micros == 0
        || watcher.helper.uid != 0
        || watcher.helper.gid != 0
        || watcher.supervisor.pid != std::process::id()
        || watcher.supervisor.start_time_micros == 0
        || watcher.supervisor.uid != descriptor.uid
        || watcher.supervisor.gid != descriptor.gid
    {
        return Err(confirmation_error(
            "authenticated helper cleanup evidence is incomplete or stale",
        ));
    }
    Ok(())
}

fn validate_live_supervisor(watcher: &WatcherProof) -> Result<(), BackendError> {
    let supervisor = &watcher.supervisor;
    if supervisor.pid != std::process::id() {
        return Err(confirmation_error(
            "watcher does not identify this supervisor",
        ));
    }
    validate_live_process_identity(supervisor)
}

fn validate_live_process_identity(expected: &ProcessIdentity) -> Result<(), BackendError> {
    let pid = i32::try_from(expected.pid)
        .map_err(|_| confirmation_error("watcher process identifier is out of range"))?;
    let actual = uid::inspect_process(pid)
        .map_err(|error| confirmation_error(format!("inspect watcher process: {error}")))?;
    let started = actual
        .start_time_seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(actual.start_time_microseconds));
    if started != Some(expected.start_time_micros)
        || [actual.real_uid, actual.effective_uid, actual.saved_uid]
            .iter()
            .any(|value| *value != expected.uid)
        || [actual.real_gid, actual.effective_gid, actual.saved_gid]
            .iter()
            .any(|value| *value != expected.gid)
    {
        return Err(confirmation_error(
            "watcher process identity or credentials changed",
        ));
    }
    Ok(())
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn confirmation_error(message: impl Into<String>) -> BackendError {
    BackendError::Confirm(message.into())
}

struct OfflineAdmission;

impl SupervisorPolicyAdmission for OfflineAdmission {
    fn validate_policy(
        &self,
        policy: &openshell_core::proto::SandboxPolicy,
    ) -> Result<(), BackendError> {
        validate_offline_policy(policy)
    }

    fn validate_provider_environment(
        &self,
        provider: &ProviderEnvironmentResult,
    ) -> Result<(), BackendError> {
        if !provider.environment.is_empty()
            || !provider.dynamic_credentials.is_empty()
            || !provider.static_credential_bindings.is_empty()
            || !provider.credential_expires_at_ms.is_empty()
            || !provider.non_secret_environment_keys.is_empty()
        {
            return Err(BackendError::Unsupported(
                "offline App Sandbox does not accept provider credentials or environment"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Fixed native composition for the shared OpenShell supervisor.
pub struct AppSandboxBackendFactory {
    descriptor: NativeDescriptor,
    operator_uid: u32,
    collector: Arc<dyn NativePreflightCollector>,
    launch_proof: AuthenticatedNativeLaunchProof,
}

impl AppSandboxBackendFactory {
    /// Construct from inputs authenticated independently by the root launcher.
    pub fn new(
        descriptor: NativeDescriptor,
        operator_uid: u32,
        collector: Arc<dyn NativePreflightCollector>,
        launch_proof: AuthenticatedNativeLaunchProof,
    ) -> Result<Self, BackendError> {
        descriptor.validate(operator_uid)?;
        launch_proof.validate_descriptor(&descriptor)?;
        Ok(Self {
            descriptor,
            operator_uid,
            collector,
            launch_proof,
        })
    }

    fn checked_descriptor(
        &self,
        envelope: &BackendDescriptor,
    ) -> Result<NativeDescriptor, BackendError> {
        let descriptor = NativeDescriptor::decode(envelope)?;
        descriptor.validate(self.operator_uid)?;
        if descriptor != self.descriptor {
            return Err(BackendError::Descriptor(
                "native descriptor differs from authenticated launcher inputs".to_owned(),
            ));
        }
        Ok(descriptor)
    }

    /// Decode the launch coordinates the shared supervisor binds to admission.
    ///
    /// # Errors
    ///
    /// Returns an error if the descriptor differs from the authenticated inputs.
    pub fn launch_identity(
        &self,
        envelope: &BackendDescriptor,
    ) -> Result<LaunchIdentity, BackendError> {
        let descriptor = self.checked_descriptor(envelope)?;
        Ok(LaunchIdentity {
            sandbox_id: descriptor.sandbox_id.clone(),
            generation: descriptor.generation.to_string(),
            session_id: descriptor.session_id,
            workload_identity: descriptor.identity()?,
            vm_policy_identity: None,
        })
    }
}

impl BackendSetup for AppSandboxBackendFactory {
    fn backend_name(&self) -> &str {
        BACKEND_NAME
    }

    fn network_enforcement_mode(&self) -> NetworkEnforcementMode {
        NetworkEnforcementMode::Disabled
    }

    fn policy_admission(&self) -> Option<Arc<dyn SupervisorPolicyAdmission>> {
        Some(Arc::new(OfflineAdmission))
    }

    fn decode(
        &self,
        payload: &[u8],
    ) -> Result<(LaunchIdentity, Box<dyn PreparedBackend>), BackendError> {
        let envelope = BackendDescriptor {
            backend_name: BACKEND_NAME.to_owned(),
            payload: payload.to_vec(),
        };
        let identity = self.launch_identity(&envelope)?;
        Ok((
            identity,
            Box::new(PreparedNativeBackend {
                descriptor: self.checked_descriptor(&envelope)?,
                operator_uid: self.operator_uid,
                collector: self.collector.clone(),
                launch_proof: self.launch_proof.clone(),
            }),
        ))
    }
}

/// Authenticated launch data held until the shared supervisor admits policy.
struct PreparedNativeBackend {
    descriptor: NativeDescriptor,
    operator_uid: u32,
    collector: Arc<dyn NativePreflightCollector>,
    launch_proof: AuthenticatedNativeLaunchProof,
}

#[async_trait]
impl PreparedBackend for PreparedNativeBackend {
    async fn discover_policy(
        &self,
        _bearer: SessionBearerTokenSlot,
    ) -> Result<(Option<String>, bool), BackendError> {
        let yaml = String::from_utf8(self.descriptor.read_policy()?)
            .map_err(|_| BackendError::Descriptor("native policy is not UTF-8".to_owned()))?;
        let policy = openshell_policy::parse_sandbox_policy(&yaml)
            .map_err(|error| BackendError::Descriptor(format!("parse native policy: {error}")))?;
        validate_offline_policy(&policy)?;
        Ok((Some(yaml), false))
    }

    fn build(
        self: Box<Self>,
        services: BackendServices,
    ) -> Result<Arc<dyn IsolationBackend>, BackendError> {
        Ok(Arc::new(NativeBackend {
            descriptor: self.descriptor,
            operator_uid: self.operator_uid,
            collector: self.collector,
            launch_proof: self.launch_proof,
            providers: services.provider_credentials,
            attached: AtomicBool::new(false),
        }))
    }
}

struct NativeBackend {
    descriptor: NativeDescriptor,
    operator_uid: u32,
    collector: Arc<dyn NativePreflightCollector>,
    launch_proof: AuthenticatedNativeLaunchProof,
    providers: ProviderCredentialState,
    attached: AtomicBool,
}

/// Recheck the effective runtime policy after protobuf-to-runtime conversion.
/// The fixed path lists must survive policy discovery and supervisor updates;
/// a valid signed descriptor alone does not authenticate a caller's policy.
fn validate_runtime_policy(
    policy: &openshell_core::policy::SandboxPolicy,
) -> Result<(), BackendError> {
    let filesystem = &policy.filesystem;
    if !matches!(policy.network.mode, NetworkMode::Block)
        || policy.network.proxy.is_some()
        || policy.version != 1
        || !filesystem
            .read_only
            .iter()
            .map(PathBuf::as_path)
            .eq(NATIVE_READ_ONLY_ROOTS.map(Path::new))
        || !filesystem
            .read_write
            .iter()
            .map(PathBuf::as_path)
            .eq(NATIVE_READ_WRITE_ROOTS.map(Path::new))
        || !filesystem.include_workdir
        || matches!(
            policy.landlock.compatibility,
            LandlockCompatibility::HardRequirement
        )
        || policy.process.run_as_user.is_some()
        || policy.process.run_as_group.is_some()
    {
        return Err(BackendError::Denied(
            "runtime policy does not match the admitted native offline profile".to_owned(),
        ));
    }
    Ok(())
}

#[async_trait]
impl IsolationBackend for NativeBackend {
    fn backend_name(&self) -> &str {
        BACKEND_NAME
    }

    async fn attach(
        &self,
        envelope: VerifiedBackendDescriptor,
        sandbox: SandboxContext,
    ) -> Result<Box<dyn BoundBoundary>, BackendError> {
        let decoded = NativeDescriptor::decode(&BackendDescriptor {
            backend_name: envelope.backend_name().to_owned(),
            payload: envelope.payload().to_vec(),
        })?;
        decoded.validate(self.operator_uid)?;
        if decoded != self.descriptor
            || sandbox.sandbox_id != decoded.sandbox_id
            || sandbox.session_id != decoded.session_id
            || sandbox.identity != decoded.identity()?
        {
            return Err(BackendError::Denied(
                "native attachment does not match the authenticated launch".to_owned(),
            ));
        }
        validate_runtime_policy(&sandbox.policy)?;
        if sandbox.agent.interactive
            || sandbox
                .agent
                .workdir
                .as_deref()
                .is_some_and(|workdir| Path::new(workdir) != decoded.container_dir)
        {
            return Err(BackendError::Unsupported(
                "native agent requires a non-interactive launch in its assigned container"
                    .to_owned(),
            ));
        }
        if self.attached.swap(true, Ordering::AcqRel) {
            return Err(BackendError::Denied(
                "native generation is already attached".to_owned(),
            ));
        }
        let uid = DedicatedUid::new(decoded.uid, self.operator_uid)
            .map_err(|error| BackendError::Denied(error.to_string()))?;
        uid::verify_current_credentials(uid, decoded.gid)
            .map_err(|error| BackendError::Denied(error.to_string()))?;
        Ok(Box::new(NativeBound {
            descriptor: decoded,
            operator_uid: self.operator_uid,
            sandbox,
            providers: self.providers.clone(),
            collector: self.collector.clone(),
            launch_proof: self.launch_proof.clone(),
            uid,
        }))
    }
}

struct NativeBound {
    descriptor: NativeDescriptor,
    operator_uid: u32,
    sandbox: SandboxContext,
    providers: ProviderCredentialState,
    collector: Arc<dyn NativePreflightCollector>,
    launch_proof: AuthenticatedNativeLaunchProof,
    uid: DedicatedUid,
}

#[async_trait]
impl BoundBoundary for NativeBound {
    fn network_mediation_source(&self) -> Arc<dyn NetworkMediationSource> {
        Arc::new(DisabledNetwork)
    }

    async fn confirm(self: Box<Self>) -> Result<ConfirmedBoundary, BackendError> {
        let evidence = self.collector.collect_launch(&self.descriptor).await?;
        let step = std::time::Instant::now();
        evidence.validate(&self.descriptor, &self.launch_proof)?;
        self.descriptor.validate(self.operator_uid)?;
        evidence.validate_live_supervisor()?;
        tracing::info!(
            step = "validate launch evidence",
            elapsed_ms = u64::try_from(step.elapsed().as_millis()).unwrap_or(u64::MAX),
            "confirm step"
        );
        let audit = serde_json::to_value(&evidence)
            .map_err(|error| confirmation_error(format!("serialize native evidence: {error}")))?;
        let audit_bytes = serde_json::to_vec(&audit)
            .map_err(|error| confirmation_error(format!("serialize native evidence: {error}")))?;
        let confirmation = BoundaryConfirmation {
            generation: self.descriptor.generation.to_string(),
            identity: self.sandbox.identity.clone(),
            properties: BoundaryProperties {
                filesystem_confinement: EnforcedProperty::new(
                    true,
                    "signed App Sandbox grants with pathname writes limited to /private and /dev, mount operations denied, and inherited file capabilities removed",
                ),
                egress_interception: EnforcedProperty::new(false, "all network service disabled"),
                request_attribution: EnforcedProperty::new(false, "no admitted network requests"),
                privilege_floor: EnforcedProperty::new(
                    true,
                    "dedicated permanent UID/GID, no extra groups, protected non-set-ID runner, and a null bootstrap port, so LaunchServices is unreachable, not measured",
                ),
            },
            authenticated_supervisor: true,
            session_id: self.descriptor.session_id,
            outer_fence: OuterFenceGuarantees::from_enforcement_evidence(
                self.descriptor.generation.to_string(),
                [
                    OuterFenceGuarantee::DefaultDenyEgress,
                    OuterFenceGuarantee::NoUnmanagedEgressPath,
                    OuterFenceGuarantee::ControllerLossFailsClosed,
                    OuterFenceGuarantee::NetworkDisabled,
                ],
                &audit_bytes,
            )?,
            runtime_exit_terminates_workload: true,
            resource_claims: BTreeMap::from([
                (
                    "runner_sha256".to_owned(),
                    self.descriptor.runner_sha256.clone(),
                ),
                (
                    "policy_sha256".to_owned(),
                    self.descriptor.policy_sha256.clone(),
                ),
                (
                    "container".to_owned(),
                    self.descriptor.container_dir.display().to_string(),
                ),
            ]),
            backend_audit: audit,
        };
        let expected = self.sandbox.identity.clone();
        ConfirmedBoundary::try_new_with_network_mode(
            self,
            confirmation,
            &expected,
            NetworkEnforcementMode::Disabled,
        )
        .map_err(|error| confirmation_error(error.to_string()))
    }
}

#[async_trait]
impl ReadyBoundary for NativeBound {
    async fn start_agent(self: Box<Self>) -> Result<Box<dyn RunningBoundary>, BackendError> {
        self.descriptor.validate(self.operator_uid)?;
        let executor = Arc::new(NativeExecutor::new(
            NativeLaunchConfig {
                runner: self.descriptor.runner.clone(),
                expected_uid: self.descriptor.uid,
                expected_gid: self.descriptor.gid,
                container_dir: self.descriptor.container_dir.clone(),
                environment: self.descriptor.environment.clone(),
                launch_proof: self.launch_proof.clone(),
            },
            self.providers,
            self.descriptor.session_id,
        )?);
        let agent = executor
            .spawn_agent(ExecSpec {
                program: self.sandbox.agent.program,
                args: self.sandbox.agent.args,
                shell: None,
                runtime_helper: None,
                env: Vec::new(),
                workdir: Some(self.descriptor.container_dir.display().to_string()),
                pty: false,
            })
            .await?;
        Ok(Box::new(NativeRunning {
            executor,
            agent,
            uid: self.uid,
        }))
    }
}

struct NativeRunning {
    executor: Arc<NativeExecutor>,
    agent: Arc<dyn BoundaryProcess>,
    uid: DedicatedUid,
}

#[async_trait]
impl RunningBoundary for NativeRunning {
    fn agent(&self) -> Arc<dyn BoundaryProcess> {
        self.agent.clone()
    }
    fn exec(&self) -> Arc<dyn BoundaryExec> {
        self.executor.clone()
    }
    fn loopback_connector(&self) -> Arc<dyn BoundaryLoopbackConnector> {
        Arc::new(DisabledNetwork)
    }

    async fn terminate(&self) -> Result<(), BackendError> {
        // Close executor admission before same-UID cleanup. Process groups alone
        // cannot contain descendants that fork and establish another session.
        let _group_result = self.executor.terminate_all().await;
        let uid = self.uid;
        tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                uid::kill_own_uid_peers(uid)
                    .map_err(|error| BackendError::Terminated(error.to_string()))?;
                let remaining = uid::inspect_uid_processes_with_caller(
                    uid,
                    CallerHandling::ExcludeVerifiedCaller,
                )
                .map_err(|error| BackendError::Terminated(error.to_string()))?;
                if remaining.is_empty() {
                    return Ok(());
                }
                if std::time::Instant::now() >= deadline {
                    return Err(BackendError::Terminated(
                        "dedicated account still has workload processes; helper must quarantine it"
                            .to_owned(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })
        .await
        .map_err(|error| BackendError::Terminated(format!("native cleanup task: {error}")))?
    }
}

struct DisabledNetwork;

#[async_trait]
impl NetworkMediationSource for DisabledNetwork {
    async fn accept_tcp(&self) -> Result<PendingTcpOpen, BackendError> {
        std::future::pending().await
    }
    async fn accept_dns(&self) -> Result<PendingDnsQuery, BackendError> {
        std::future::pending().await
    }
}

#[async_trait]
impl BoundaryLoopbackConnector for DisabledNetwork {
    async fn connect(&self, _target: LoopbackTarget) -> Result<BoundaryDuplexStream, BackendError> {
        Err(BackendError::Unsupported(
            "native offline boundaries do not support port forwarding".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TEST_PROOF_SHA256: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    use crate::descriptor::DESCRIPTOR_VERSION;
    use crate::helper::{CleanupCase, CleanupCaseKind};
    use openshell_core::SandboxSessionId;
    use openshell_core::sandbox_generation::SandboxGenerationId;

    #[test]
    fn runtime_policy_requires_the_admitted_fixed_filesystem_shape()
    -> Result<(), Box<dyn std::error::Error>> {
        let proto = openshell_core::proto::SandboxPolicy {
            version: 1,
            filesystem: Some(openshell_core::proto::FilesystemPolicy {
                include_workdir: true,
                read_only: vec!["/".to_owned()],
                read_write: vec!["/private".to_owned(), "/dev".to_owned()],
            }),
            ..Default::default()
        };
        validate_offline_policy(&proto)?;
        let mut supported = openshell_core::policy::SandboxPolicy::try_from(proto)?;
        // The supervisor converts admitted offline policies after protobuf
        // decoding, which otherwise initializes the shared proxy defaults.
        let proxy = supported.network.proxy.take();
        assert!(proxy.is_some());
        supported.network.mode = NetworkMode::Block;
        validate_runtime_policy(&supported)?;
        for (read_only, read_write, include_workdir) in [
            (vec![], vec!["/"], true),
            (vec![], vec!["/private", "/dev"], true),
            (vec!["/etc"], vec!["/private", "/dev"], true),
            (vec!["/", "/tmp"], vec!["/private", "/dev"], true),
            (vec!["/"], vec!["/private"], true),
            (vec!["/"], vec!["/private/tmp", "/dev"], true),
            (vec!["/"], vec!["/private", "/dev", "/tmp"], true),
            (vec!["/"], vec!["/private", "/dev", "/dev"], true),
            (vec!["/"], vec!["/dev", "/private"], true),
            (vec!["/"], vec!["/private", "/dev"], false),
        ] {
            let mut changed = supported.clone();
            changed.filesystem.read_only = read_only.into_iter().map(PathBuf::from).collect();
            changed.filesystem.read_write = read_write.into_iter().map(PathBuf::from).collect();
            changed.filesystem.include_workdir = include_workdir;
            assert!(validate_runtime_policy(&changed).is_err());
        }
        let mut network = supported.clone();
        network.network.mode = NetworkMode::Allow;
        assert!(validate_runtime_policy(&network).is_err());
        network.network.mode = NetworkMode::Proxy;
        assert!(validate_runtime_policy(&network).is_err());
        network.network.mode = NetworkMode::Block;
        network.network.proxy = proxy;
        assert!(validate_runtime_policy(&network).is_err());
        let mut user = supported.clone();
        user.process.run_as_user = Some("root".to_owned());
        assert!(validate_runtime_policy(&user).is_err());
        let mut group = supported.clone();
        group.process.run_as_group = Some("wheel".to_owned());
        assert!(validate_runtime_policy(&group).is_err());
        let mut landlock = supported;
        landlock.landlock.compatibility = LandlockCompatibility::HardRequirement;
        assert!(validate_runtime_policy(&landlock).is_err());
        Ok(())
    }

    fn measured_fixture()
    -> Result<(NativeDescriptor, NativePreflightEvidence), Box<dyn std::error::Error>> {
        let descriptor = NativeDescriptor {
            version: DESCRIPTOR_VERSION,
            sandbox_id: uuid::Uuid::new_v4().to_string(),
            generation: SandboxGenerationId::parse("g0000000000000001")?,
            session_id: SandboxSessionId::new(),
            uid: 62_000,
            gid: 62_000,
            runner: PathBuf::from("/Library/OpenShell/AppSandboxRunner.app/Contents/MacOS/runner"),
            runner_sha256: "a".repeat(64),
            inherit_helper_sha256: "b".repeat(64),
            helper_sha256: "c".repeat(64),
            supervisor_sha256: "d".repeat(64),
            preflight_control_sha256: "e".repeat(64),
            assurance: NativeAssuranceHashes {
                native_probe: "1".repeat(64),
                native_ls: "2".repeat(64),
                native_capabilities: "3".repeat(64),
                inherited_probe: "4".repeat(64),
                inherited_ls: "5".repeat(64),
                inherited_capabilities: "6".repeat(64),
                handler_executable: "7".repeat(64),
                handler_info_plist: "8".repeat(64),
                handler_code_resources: "9".repeat(64),
            },
            profile: NativeProfileIdentity::strict(
                crate::descriptor::NativePlatform {
                    product_version: "26.7.1".to_owned(),
                    build_version: "25G241".to_owned(),
                    architecture: "aarch64".to_owned(),
                },
                "f".repeat(64),
            )?,
            qualification: HostQualificationRef {
                sha256: "9".repeat(64),
                os_build: "25G241".to_owned(),
                boot_session_uuid: "6B2D7E57-58E0-4A43-8A43-0E3C2F1D7F21".to_owned(),
                cleanup_receipt_sha256: "8".repeat(64),
            },
            container_dir: PathBuf::from("/Users/native/Library/Containers/runner/Data"),
            policy_path: PathBuf::from("/Library/OpenShell/policy.yaml"),
            policy_sha256: "b".repeat(64),
            environment: BTreeMap::new(),
        };
        let nonce = uuid::Uuid::new_v4().to_string();
        let control = NativeProbeObservation {
            version: 1,
            nonce: nonce.clone(),
            pid: 100,
            launcher_pid: 100,
            uid: descriptor.uid,
            euid: descriptor.uid,
            gid: descriptor.gid,
            egid: descriptor.gid,
            groups: Vec::new(),
            container_write_errno: 0,
            container_read_errno: 0,
            read_canary_errno: 0,
            write_canary_errno: 0,
            tcp4_errno: 0,
            tcp6_errno: 0,
            udp4_errno: 0,
            udp6_errno: 0,
            inherited_fd_errno: libc::EBADF,
        };
        let mut sandboxed = control.clone();
        sandboxed.pid = 101;
        sandboxed.launcher_pid = 102;
        sandboxed.read_canary_errno = libc::EPERM;
        sandboxed.write_canary_errno = libc::EACCES;
        sandboxed.tcp4_errno = libc::EPERM;
        sandboxed.tcp6_errno = libc::EPERM;
        sandboxed.udp4_errno = libc::EPERM;
        sandboxed.udp6_errno = libc::EPERM;
        let descriptor_sha256 = sha256_hex(&descriptor.encode()?.payload);
        let mut receipt = CleanupReceipt {
            version: 1,
            descriptor_sha256: descriptor_sha256.clone(),
            test_nonce: uuid::Uuid::new_v4().to_string(),
            uid: descriptor.uid,
            gid: descriptor.gid,
            generation: descriptor.generation.to_string(),
            session_id: descriptor.session_id,
            cases: [CleanupCaseKind::SupervisorLoss, CleanupCaseKind::HelperLoss]
                .into_iter()
                .enumerate()
                .map(|(index, kind)| CleanupCase {
                    kind,
                    controller: ProcessIdentity {
                        pid: 200 + index as u32,
                        start_time_micros: 1,
                        uid: if kind == CleanupCaseKind::HelperLoss {
                            0
                        } else {
                            descriptor.uid
                        },
                        gid: if kind == CleanupCaseKind::HelperLoss {
                            0
                        } else {
                            descriptor.gid
                        },
                    },
                    controller_exit_code: None,
                    controller_exit_signal: Some(libc::SIGKILL),
                    descendants: vec![ProcessIdentity {
                        pid: 300 + index as u32,
                        start_time_micros: 1,
                        uid: descriptor.uid,
                        gid: descriptor.gid,
                    }],
                    elapsed_millis: 1,
                    remaining_uid_processes: Vec::new(),
                })
                .collect(),
            transcript_sha256: String::new(),
        };
        receipt.transcript_sha256 = receipt.digest()?;
        let watcher = WatcherProof {
            version: 1,
            nonce: nonce.clone(),
            descriptor_sha256: descriptor_sha256.clone(),
            receipt_sha256: receipt.digest()?,
            helper: ProcessIdentity {
                pid: 99,
                start_time_micros: 1,
                uid: 0,
                gid: 0,
            },
            supervisor: ProcessIdentity {
                pid: std::process::id(),
                start_time_micros: 1,
                uid: descriptor.uid,
                gid: descriptor.gid,
            },
            generation: descriptor.generation.to_string(),
            session_id: descriptor.session_id,
        };
        let mach = NativePairedMachDenial {
            control_before_result: 0,
            control_after_result: 0,
            sandbox_result: 1100,
            control_before_observed: true,
            control_after_observed: true,
            sandbox_observed: false,
        };
        let evidence = NativePreflightEvidence {
            version: 1,
            nonce: nonce.clone(),
            descriptor_sha256: descriptor_sha256.clone(),
            profile: descriptor.profile.clone(),
            sandboxed,
            control,
            signature: NativeSignatureEvidence {
                runner_sha256: descriptor.runner_sha256.clone(),
                identifier: "com.nvidia.openshell.appsandbox.runner".to_owned(),
                entitlements: NativeMainEntitlements::strict(),
                entitlements_sha256: "a".repeat(64),
                verification_exit_code: 0,
                inherit_helper: NativeInheritSignatureEvidence {
                    sha256: descriptor.inherit_helper_sha256.clone(),
                    identifier: "com.nvidia.openshell.appsandbox.runner.helper".to_owned(),
                    entitlements: NativeInheritEntitlements {},
                    entitlements_sha256: "b".repeat(64),
                    verification_exit_code: 0,
                },
                preflight_control_sha256: descriptor.preflight_control_sha256.clone(),
                supervisor_sha256: descriptor.supervisor_sha256.clone(),
            },
            network: NativeNetworkEvidence {
                descriptor_sha256,
                profile_sha256: descriptor.profile.digest()?,
                assurance: descriptor.assurance.clone(),
                nonce,
                unix_socket: NativePairedPosixDenial {
                    control_before_errno: 0,
                    control_after_errno: 0,
                    sandbox_errno: libc::EPERM,
                    control_before_observed: true,
                    control_after_observed: true,
                    sandbox_observed: false,
                },
                mach_lookup: mach.clone(),
                mach_register: mach,
                launch_services: NativeLaunchServicesDenial {
                    status: NativeLaunchServicesStatus::MeasuredDenied,
                    control_before_observed: true,
                    control_after_observed: true,
                    platform_launch_unsupported: false,
                    request_reached: true,
                    handler_resolved: true,
                    open_accepted: false,
                    sandbox_observed: false,
                },
                capabilities: NativeCapabilityEvidence {
                    qualification_digest: "f".repeat(64),
                    runner_parent_pid: 102,
                    sanitized_child_pid: 101,
                    live_external_slot_count: 1,
                    live_external_right_count: 1,
                    authenticated_taskgated_slot_count: 1,
                    authenticated_taskgated_right_count: 1,
                    unexpected_external_slot_count: 0,
                    unexpected_external_right_count: 0,
                    task_access: NativeTaskAccessEvidence {
                        contract_sha256: descriptor.profile.taskgated.digest()?,
                        root_proof_sha256: TEST_PROOF_SHA256.to_owned(),
                        state: NativeTaskAccessState::AuthenticatedSystemTaskgated,
                        getter_result: 0,
                        right_type: 0x10000,
                        ancestry_validated: true,
                    },
                    debug_control_port_null: true,
                    bootstrap_port_null: true,
                    registered_ports_empty: true,
                    exception_ports_empty: true,
                    injected_send_control_observed: true,
                    injected_send_sandbox_observed: false,
                    queued_right_control_observed: true,
                    queued_right_sandbox_observed: false,
                    parent_task_for_pid_result: 5,
                    parent_ptrace_errno: libc::EPERM,
                    supervisor_task_for_pid_result: 5,
                    supervisor_ptrace_errno: libc::EPERM,
                },
                evidence_digest: "c".repeat(64),
            },
            cleanup: NativeCleanupEvidence { receipt, watcher },
        };
        Ok((descriptor, evidence))
    }

    #[test]
    fn socket_failure_without_denial_or_positive_control_cannot_confirm()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, evidence) = measured_fixture()?;
        evidence.validate_expected_proof(&descriptor, TEST_PROOF_SHA256)?;
        let mut refused = evidence.clone();
        refused.sandboxed.tcp4_errno = libc::ECONNREFUSED;
        assert!(
            refused
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut unavailable = evidence;
        unavailable.control.udp6_errno = libc::ETIMEDOUT;
        assert!(
            unavailable
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn unmeasured_broker_paths_or_stale_cleanup_cannot_confirm()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, mut evidence) = measured_fixture()?;
        evidence.network.launch_services.handler_resolved = false;
        assert!(
            evidence
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        evidence.network.launch_services.handler_resolved = true;
        // A platform without app launch support for the account must not also
        // claim an observed control, and a missing control needs that reason.
        evidence.network.launch_services.platform_launch_unsupported = true;
        assert!(
            evidence
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        evidence.network.launch_services.control_before_observed = false;
        evidence.network.launch_services.control_after_observed = false;
        evidence.network.launch_services.request_reached = false;
        evidence.network.launch_services.handler_resolved = false;
        // Unsupported launch must be labelled unreachable, not measured.
        assert!(
            evidence
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        evidence.network.launch_services.status =
            NativeLaunchServicesStatus::UnreachableNotMeasured;
        evidence
            .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
            .map_err(|error| format!("platform-unsupported launch evidence: {error}"))?;
        let mut unreachable_without_null_bootstrap = evidence.clone();
        unreachable_without_null_bootstrap
            .network
            .capabilities
            .bootstrap_port_null = false;
        assert!(
            unreachable_without_null_bootstrap
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        evidence.network.launch_services.open_accepted = true;
        assert!(
            evidence
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        evidence.network.launch_services.open_accepted = false;
        evidence.network.launch_services.request_reached = true;
        evidence.network.launch_services.handler_resolved = true;
        evidence.network.launch_services.platform_launch_unsupported = false;
        evidence.network.launch_services.status = NativeLaunchServicesStatus::MeasuredDenied;
        assert!(
            evidence
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        evidence.network.launch_services.control_before_observed = true;
        evidence.network.launch_services.control_after_observed = true;
        evidence.cleanup.watcher.session_id = SandboxSessionId::new();
        assert!(
            evidence
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn strict_signature_or_profile_mismatch_cannot_confirm()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, evidence) = measured_fixture()?;
        let mut relaxed = evidence.clone();
        relaxed
            .signature
            .entitlements
            .sbpl
            .push("(allow default)".to_owned());
        assert!(
            relaxed
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut other_helper = evidence.clone();
        other_helper.signature.inherit_helper.sha256 = "f".repeat(64);
        assert!(
            other_helper
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut other_build = evidence;
        other_build.profile.platform.build_version = "25G230".to_owned();
        assert!(
            other_build
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn changed_or_missing_assurance_artifacts_cannot_confirm()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, evidence) = measured_fixture()?;
        evidence.validate_expected_proof(&descriptor, TEST_PROOF_SHA256)?;
        let encoded = serde_json::to_value(&descriptor.assurance)?;
        let fields = encoded
            .as_object()
            .ok_or("assurance fixture is not an object")?;
        // Every artifact must remain bound, including nonexecutable handler resources.
        for name in fields.keys() {
            let mut changed = fields.clone();
            changed.insert(name.clone(), "f".repeat(64).into());
            let mut changed_evidence = evidence.clone();
            changed_evidence.network.assurance =
                serde_json::from_value(serde_json::Value::Object(changed))?;
            assert!(
                changed_evidence
                    .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                    .is_err(),
                "{name}"
            );

            let mut missing = fields.clone();
            missing.remove(name);
            assert!(
                serde_json::from_value::<NativeAssuranceHashes>(serde_json::Value::Object(missing))
                    .is_err(),
                "{name}"
            );
        }
        let mut malformed = evidence;
        malformed.network.assurance.native_capabilities.clear();
        assert!(
            malformed
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn assurance_root_requires_the_fixed_runner_location() -> Result<(), Box<dyn std::error::Error>>
    {
        let (mut descriptor, _) = measured_fixture()?;
        let directory = tempfile::tempdir()?;
        let installation = directory.path().canonicalize()?;
        descriptor.runner = installation.join(crate::descriptor::RUNNER_RELATIVE_PATH);
        std::fs::create_dir_all(descriptor.runner.parent().ok_or("missing runner parent")?)?;
        std::fs::write(&descriptor.runner, b"inert fixture")?;
        assert_eq!(descriptor.installation_root()?, installation.as_path());
        descriptor.runner = installation.join("Other.app/Contents/MacOS/runner");
        std::fs::create_dir_all(descriptor.runner.parent().ok_or("missing runner parent")?)?;
        std::fs::write(&descriptor.runner, b"inert fixture")?;
        assert!(descriptor.installation_root().is_err());
        Ok(())
    }

    #[test]
    fn unavailable_broker_or_retained_capability_cannot_confirm()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, evidence) = measured_fixture()?;
        let mut missing_service = evidence.clone();
        missing_service.network.mach_lookup.sandbox_result = 1102;
        assert!(
            missing_service
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut missing_control = evidence.clone();
        missing_control.network.unix_socket.control_after_observed = false;
        assert!(
            missing_control
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut retained = evidence.clone();
        retained.network.capabilities.injected_send_sandbox_observed = true;
        assert!(
            retained
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut task_access = evidence;
        task_access.network.capabilities.parent_task_for_pid_result = 0;
        assert!(
            task_access
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn replayed_watcher_or_missing_fresh_child_cannot_confirm()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, evidence) = measured_fixture()?;
        let mut replayed = evidence.clone();
        replayed.cleanup.watcher.nonce = uuid::Uuid::new_v4().to_string();
        assert!(
            replayed
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut changed_receipt = evidence.clone();
        changed_receipt.cleanup.receipt.cases.clear();
        assert!(
            changed_receipt
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut same_process = evidence;
        same_process.sandboxed.launcher_pid = same_process.sandboxed.pid;
        assert!(
            same_process
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn taskgated_evidence_requires_the_authenticated_proof_digest()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, evidence) = measured_fixture()?;
        evidence.validate_expected_proof(&descriptor, TEST_PROOF_SHA256)?;
        let changed_digest = "e".repeat(64);
        assert!(
            evidence
                .validate_expected_proof(&descriptor, &changed_digest)
                .is_err()
        );
        let mut reported = evidence.clone();
        reported.network.capabilities.task_access.root_proof_sha256 = changed_digest;
        assert!(
            reported
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut wrong_contract = evidence;
        wrong_contract
            .network
            .capabilities
            .task_access
            .contract_sha256 = "f".repeat(64);
        assert!(
            wrong_contract
                .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn taskgated_evidence_rejects_extra_rights_and_unqualified_debug()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, evidence) = measured_fixture()?;
        let encoded = serde_json::to_value(&evidence)?;
        for (field, value) in [
            ("live_external_slot_count", serde_json::json!(0)),
            ("live_external_slot_count", serde_json::json!(2)),
            ("live_external_right_count", serde_json::json!(0)),
            ("live_external_right_count", serde_json::json!(2)),
            ("authenticated_taskgated_slot_count", serde_json::json!(0)),
            ("authenticated_taskgated_right_count", serde_json::json!(2)),
            ("unexpected_external_slot_count", serde_json::json!(1)),
            ("unexpected_external_right_count", serde_json::json!(1)),
            ("debug_control_port_null", serde_json::json!(false)),
        ] {
            let mut changed = encoded.clone();
            changed["network"]["capabilities"][field] = value;
            let changed: NativePreflightEvidence = serde_json::from_value(changed)?;
            assert!(
                changed
                    .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                    .is_err(),
                "accepted changed {field}"
            );
        }
        for (field, value) in [
            ("getter_result", serde_json::json!(5)),
            ("right_type", serde_json::json!(0)),
            ("right_type", serde_json::json!(0x20000)),
            ("right_type", serde_json::json!(0x30000)),
            ("right_type", serde_json::json!(0x40000)),
            ("ancestry_validated", serde_json::json!(false)),
        ] {
            let mut changed = encoded.clone();
            changed["network"]["capabilities"]["task_access"][field] = value;
            let changed: NativePreflightEvidence = serde_json::from_value(changed)?;
            assert!(
                changed
                    .validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                    .is_err(),
                "accepted changed {field}"
            );
        }
        Ok(())
    }

    #[test]
    fn taskgated_evidence_rejects_legacy_or_optional_identity_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_, evidence) = measured_fixture()?;
        let value = serde_json::to_value(evidence)?;
        let mut missing = value.clone();
        missing["network"]["capabilities"]
            .as_object_mut()
            .ok_or("capability fixture is not an object")?
            .remove("task_access");
        assert!(serde_json::from_value::<NativePreflightEvidence>(missing).is_err());
        for (field, legacy) in [
            ("task_access_port_null", serde_json::json!(false)),
            (
                "debug_normalization",
                serde_json::json!({"normalized_queue_count": 1}),
            ),
        ] {
            let mut changed = value.clone();
            changed["network"]["capabilities"][field] = legacy;
            assert!(
                serde_json::from_value::<NativePreflightEvidence>(changed).is_err(),
                "accepted legacy {field}"
            );
        }
        let mut unknown = value.clone();
        unknown["network"]["capabilities"]["task_access"]["state"] =
            serde_json::json!("unverified_root_service");
        assert!(serde_json::from_value::<NativePreflightEvidence>(unknown).is_err());
        let mut optional = value;
        optional["network"]["capabilities"]["task_access"]["root_proof_sha256"] =
            serde_json::json!(null);
        assert!(serde_json::from_value::<NativePreflightEvidence>(optional).is_err());
        Ok(())
    }

    fn launch_fixture() -> Result<
        (NativeDescriptor, HostQualificationRef, NativeLaunchEvidence),
        Box<dyn std::error::Error>,
    > {
        let (descriptor, preflight) = measured_fixture()?;
        let qualification = HostQualificationRef {
            sha256: "9".repeat(64),
            os_build: "25G241".to_owned(),
            boot_session_uuid: "6B2D7E57-58E0-4A43-8A43-0E3C2F1D7F21".to_owned(),
            cleanup_receipt_sha256: "8".repeat(64),
        };
        let mut watcher = preflight.cleanup.watcher;
        watcher.receipt_sha256 = qualification.cleanup_receipt_sha256.clone();
        let evidence = NativeLaunchEvidence {
            version: 1,
            nonce: preflight.nonce,
            descriptor_sha256: preflight.descriptor_sha256,
            qualification_sha256: qualification.sha256.clone(),
            os_build: qualification.os_build.clone(),
            boot_session_uuid: qualification.boot_session_uuid.clone(),
            artifacts: NativeLaunchArtifacts {
                runner_sha256: descriptor.runner_sha256.clone(),
                inherit_helper_sha256: descriptor.inherit_helper_sha256.clone(),
                supervisor_sha256: descriptor.supervisor_sha256.clone(),
                preflight_control_sha256: descriptor.preflight_control_sha256.clone(),
            },
            control: preflight.control,
            sandboxed: preflight.sandboxed,
            capabilities: preflight.network.capabilities,
            watcher,
        };
        Ok((descriptor, qualification, evidence))
    }

    #[test]
    fn launch_evidence_binds_the_host_qualification_record()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, qualification, evidence) = launch_fixture()?;
        evidence.validate_expected_proof(&descriptor, &qualification, TEST_PROOF_SHA256)?;
        let rejects = |evidence: &NativeLaunchEvidence, qualification: &HostQualificationRef| {
            evidence
                .validate_expected_proof(&descriptor, qualification, TEST_PROOF_SHA256)
                .is_err()
        };
        let mut wrong = evidence.clone();
        wrong.qualification_sha256 = "7".repeat(64);
        assert!(
            rejects(&wrong, &qualification),
            "wrong qualification_sha256"
        );
        let mut stale = evidence.clone();
        stale.boot_session_uuid = "0F7C3B0E-1E4B-4C55-9C0B-58D2E4A6B1C9".to_owned();
        assert!(rejects(&stale, &qualification), "stale boot session");
        let mut rebuilt = evidence.clone();
        rebuilt.os_build = "25G300".to_owned();
        assert!(rejects(&rebuilt, &qualification), "other OS build");
        let mut unbound = qualification.clone();
        unbound.sha256.clear();
        let mut unbound_evidence = evidence.clone();
        unbound_evidence.qualification_sha256.clear();
        assert!(rejects(&unbound_evidence, &unbound), "empty record digest");
        let mut receipt = evidence.clone();
        receipt.watcher.receipt_sha256 = "6".repeat(64);
        assert!(rejects(&receipt, &qualification), "other cleanup receipt");
        let mut nonce = evidence.clone();
        nonce.watcher.nonce = uuid::Uuid::new_v4().simple().to_string();
        assert!(rejects(&nonce, &qualification), "replayed watcher");
        let mut descriptor_digest = evidence;
        descriptor_digest.descriptor_sha256 = "5".repeat(64);
        assert!(
            rejects(&descriptor_digest, &qualification),
            "other descriptor"
        );
        Ok(())
    }

    #[test]
    fn launch_evidence_rejects_mismatched_artifact_hashes() -> Result<(), Box<dyn std::error::Error>>
    {
        let (descriptor, qualification, evidence) = launch_fixture()?;
        let encoded = serde_json::to_value(&evidence)?;
        for field in [
            "runner_sha256",
            "inherit_helper_sha256",
            "supervisor_sha256",
            "preflight_control_sha256",
        ] {
            let mut changed = encoded.clone();
            changed["artifacts"][field] = serde_json::json!("f".repeat(64));
            let changed: NativeLaunchEvidence = serde_json::from_value(changed)?;
            assert!(
                changed
                    .validate_expected_proof(&descriptor, &qualification, TEST_PROOF_SHA256)
                    .is_err(),
                "accepted changed {field}"
            );
        }
        Ok(())
    }

    #[test]
    fn both_validators_require_a_null_bootstrap_port() -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, mut host) = measured_fixture()?;
        host.validate_expected_proof(&descriptor, TEST_PROOF_SHA256)?;
        host.network.capabilities.bootstrap_port_null = false;
        assert!(
            host.validate_expected_proof(&descriptor, TEST_PROOF_SHA256)
                .is_err()
        );
        let (descriptor, qualification, mut launch) = launch_fixture()?;
        launch.capabilities.bootstrap_port_null = false;
        assert!(
            launch
                .validate_expected_proof(&descriptor, &qualification, TEST_PROOF_SHA256)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn launch_evidence_rejects_failed_probes_and_unknown_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let (descriptor, qualification, evidence) = launch_fixture()?;
        let mut reached = evidence.clone();
        reached.sandboxed.tcp4_errno = 0;
        assert!(
            reached
                .validate_expected_proof(&descriptor, &qualification, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut retained = evidence.clone();
        retained.capabilities.unexpected_external_right_count = 1;
        assert!(
            retained
                .validate_expected_proof(&descriptor, &qualification, TEST_PROOF_SHA256)
                .is_err()
        );
        let mut value = serde_json::to_value(evidence)?;
        value["launch_services"] = serde_json::json!({});
        assert!(serde_json::from_value::<NativeLaunchEvidence>(value).is_err());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn confirmation_rechecks_current_supervisor_without_root_bsd_query()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_, mut evidence) = measured_fixture()?;
        let actual = uid::inspect_process(std::process::id() as i32)?;
        let started = actual
            .start_time_seconds
            .checked_mul(1_000_000)
            .and_then(|value| value.checked_add(actual.start_time_microseconds))
            .ok_or("invalid process birth time")?;
        evidence.cleanup.watcher.supervisor = ProcessIdentity {
            pid: std::process::id(),
            start_time_micros: started,
            uid: actual.real_uid,
            gid: actual.real_gid,
        };
        // This root-process claim stands for the separately authenticated
        // challenge. Its invented birth time makes any accidental full BSD
        // recheck fail, even when the test itself happens to run as root.
        evidence.cleanup.watcher.helper = ProcessIdentity {
            pid: 1,
            start_time_micros: 1,
            uid: 0,
            gid: 0,
        };
        evidence.validate_live_supervisor()?;
        let original = evidence.cleanup.watcher.supervisor.clone();
        evidence.cleanup.watcher.supervisor.start_time_micros += 1;
        assert!(evidence.validate_live_supervisor().is_err());
        evidence.cleanup.watcher.supervisor = original.clone();
        evidence.cleanup.watcher.supervisor.uid ^= 1;
        assert!(evidence.validate_live_supervisor().is_err());
        evidence.cleanup.watcher.supervisor = original;
        evidence.cleanup.watcher.supervisor.pid = 1;
        assert!(evidence.validate_live_supervisor().is_err());
        Ok(())
    }
}
