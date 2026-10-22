// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Measures the signed runner against an unconstrained control process.
//!
//! Direct socket tests run locally. Confirming the complete OpenShell boundary
//! also requires evidence from an authenticated controller showing that
//! platform brokers cannot send traffic and that its watchdog kills workloads
//! when their supervisor exits. Collection fails if either proof is missing.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use openshell_isolation_interface::contract::BackendError;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWriteExt as _, BufReader,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::{Child, ChildStdout, Command};
use tokio::task::JoinHandle;

use crate::backend::{
    NativeCapabilityEvidence, NativeCleanupEvidence, NativeInheritSignatureEvidence,
    NativeLaunchArtifacts, NativeLaunchEvidence, NativeLaunchServicesDenial,
    NativeLaunchServicesStatus, NativeNetworkEvidence, NativePairedMachDenial,
    NativePairedPosixDenial, NativePreflightCollector, NativePreflightEvidence,
    NativeProbeObservation, NativeSignatureEvidence, NativeTaskAccessEvidence,
    NativeTaskAccessState, launch_qualification,
};
use crate::descriptor::{
    NativeAssuranceHashes, NativeDescriptor, NativeInheritEntitlements, NativeMainEntitlements,
    NativePlatform, NativeProfileIdentity, sha256_hex,
};
use crate::helper::{self, HelperCleanupConfig};
use crate::launch_proof::AuthenticatedNativeLaunchProof;
use crate::uid::{DedicatedUid, inspect_process, verify_current_credentials};

const MAX_OUTPUT_BYTES: u64 = 64 * 1024;
const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
const PROCESS_TIMEOUT: Duration = Duration::from_secs(20);
/// A fresh lease account has no LaunchServices database. Its first
/// registration waits while lsd seeds one from every system bundle, which
/// measured over 20 s on 26.7.1. Only that trial gets this longer bound.
const LAUNCH_SERVICES_SEED_TIMEOUT: Duration = Duration::from_secs(180);
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const ECHO_TIMEOUT: Duration = Duration::from_secs(3);

/// Supplies live evidence that cannot be inferred from direct socket probes.
///
/// Implementations must authenticate the root helper through kernel peer
/// credentials or a transferred control descriptor. Caller-supplied identity
/// fields and stored booleans do not authenticate an enforcement controller.
#[async_trait]
pub trait NativeAssuranceSource: Send + Sync {
    async fn network_evidence(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeNetworkEvidence, BackendError>;

    async fn cleanup_evidence(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeCleanupEvidence, BackendError>;

    async fn capability_evidence(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeCapabilityEvidence, BackendError>;
}

/// Runs the installed strict-profile broker and capability measurements.
/// Implementations must retain the actual observations identified by their
/// evidence digest; installation metadata alone cannot satisfy this contract.
#[async_trait]
pub trait NativeNetworkCollector: Send + Sync {
    async fn collect_network(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeNetworkEvidence, BackendError>;

    /// Run only the capability inventory, for per-sandbox confirmation.
    async fn collect_capabilities(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeCapabilityEvidence, BackendError>;
}

/// Collects strict-profile broker denials from protected installed programs.
///
/// Qualification deliberately precedes capability cleanup: a null bootstrap
/// port would make a failed Mach lookup inconclusive. The fixed runner modes
/// execute only these signed measurement helpers, never a workload command.
pub struct InstalledNetworkCollector {
    operator_uid: u32,
    runtime_directory: PathBuf,
    launch_proof: AuthenticatedNativeLaunchProof,
}

impl InstalledNetworkCollector {
    /// Keep the root-authenticated proof alive for fixed qualification children.
    /// Control probes and signing tools never receive a copy of this descriptor.
    pub fn new(
        operator_uid: u32,
        runtime_directory: PathBuf,
        launch_proof: AuthenticatedNativeLaunchProof,
    ) -> Self {
        Self {
            operator_uid,
            runtime_directory,
            launch_proof,
        }
    }

    async fn programs(
        &self,
        descriptor: &NativeDescriptor,
        log: &mut NetworkTranscript,
    ) -> Result<AssurancePrograms, BackendError> {
        let installation = descriptor.installation_root()?;
        let bundle = descriptor.bundle_path()?.to_path_buf();
        let helpers = descriptor
            .runner
            .parent()
            .ok_or_else(|| denied("strict runner has no helper directory"))?;
        let programs = AssurancePrograms {
            probe: installation.join("assurance-probe"),
            launch_services: installation.join("assurance-ls"),
            handler: installation.join("AssuranceHandler.app"),
            assurance: descriptor.assurance.clone(),
        };
        // Every executable and handler resource must match the root-pinned
        // descriptor. A fresh hash alone must never authorize changed code.
        for (relative, expected, executable) in descriptor.assurance.installed_files() {
            let path = installation.join(relative);
            let measured = measure_trusted_artifact(&path, executable)?;
            log.programs.push(ArtifactMeasurement {
                sha256: measured.clone(),
                path,
            });
            if measured != expected {
                return Err(denied(
                    "installed assurance artifact differs from its authenticated launch digest",
                ));
            }
        }
        verified_artifact_hash(&descriptor.runner, &descriptor.runner_sha256)?;
        let signature = verify_signature(&bundle, true).await?;
        log.record(
            &self.runtime_directory,
            "assurance-bundle-signature",
            &signature,
        )?;
        if signature.exit_code != Some(0) {
            return Err(denied("strict assurance bundle signature failed"));
        }
        let signature = verify_signature(&programs.handler, true).await?;
        log.record(
            &self.runtime_directory,
            "assurance-handler-signature",
            &signature,
        )?;
        if signature.exit_code != Some(0) {
            return Err(denied("owned assurance handler signature failed"));
        }
        for name in ["AssuranceProbe", "AssuranceLS", "AssuranceCapabilities"] {
            let signature = display_signature(&helpers.join(name)).await?;
            log.record(
                &self.runtime_directory,
                &format!("assurance-entitlements-{name}"),
                &signature,
            )?;
            if signature.exit_code != Some(0)
                || parse_signing_identifier(&signature.stderr)? != name
            {
                return Err(denied("signed assurance helper identity is unexpected"));
            }
            parse_inherit_entitlements(&signature.stdout)?;
        }
        Ok(programs)
    }
}

struct AssurancePrograms {
    probe: PathBuf,
    launch_services: PathBuf,
    handler: PathBuf,
    assurance: NativeAssuranceHashes,
}

#[derive(Serialize)]
struct ArtifactMeasurement {
    path: PathBuf,
    sha256: String,
}

#[derive(Serialize)]
struct RecordedProcess {
    role: String,
    output: ProcessOutput,
}

#[derive(Serialize)]
struct NetworkTranscript {
    version: u32,
    nonce: String,
    descriptor_sha256: String,
    profile_sha256: String,
    root_proof_sha256: String,
    task_access_contract_sha256: String,
    programs: Vec<ArtifactMeasurement>,
    processes: Vec<RecordedProcess>,
    broker_requests: Vec<BrokerRequest>,
    failure: Option<String>,
}

#[async_trait]
impl NativeNetworkCollector for InstalledNetworkCollector {
    async fn collect_network(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeNetworkEvidence, BackendError> {
        let mut log = self.begin(descriptor, nonce)?;
        let measured: Result<NativeNetworkEvidence, BackendError> = async {
            let programs = self.programs(descriptor, &mut log).await?;
            self.register_handler(descriptor, &programs, &mut log)
                .await?;
            let unix_socket = self.unix_socket(descriptor, &programs, &mut log).await?;
            let mach_lookup = self.mach_lookup(descriptor, &programs, &mut log).await?;
            let mach_register = self.mach_register(descriptor, &programs, &mut log).await?;
            let launch_services = self
                .launch_services(descriptor, &programs, &mut log)
                .await?;
            let capabilities = self.capabilities(descriptor, &mut log).await?;
            Ok(NativeNetworkEvidence {
                descriptor_sha256: log.descriptor_sha256.clone(),
                profile_sha256: log.profile_sha256.clone(),
                assurance: programs.assurance,
                nonce: nonce.to_owned(),
                unix_socket,
                mach_lookup,
                mach_register,
                launch_services,
                capabilities,
                evidence_digest: String::new(),
            })
        }
        .await;
        if let Err(error) = &measured {
            log.failure = Some(error.to_string());
        }
        // Preserve the completed and partial measurements before returning an
        // admission error. Exclusive creation also rejects accidental replay.
        let evidence_digest = log.save(&self.runtime_directory)?;
        let mut evidence = measured?;
        evidence.evidence_digest = evidence_digest;
        Ok(evidence)
    }

    async fn collect_capabilities(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeCapabilityEvidence, BackendError> {
        let mut log = self.begin(descriptor, nonce)?;
        let measured = self.capabilities(descriptor, &mut log).await;
        if let Err(error) = &measured {
            log.failure = Some(error.to_string());
        }
        log.save(&self.runtime_directory)?;
        measured
    }
}

impl InstalledNetworkCollector {
    /// Check the caller and launch inputs, then open a transcript for `nonce`.
    fn begin(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NetworkTranscript, BackendError> {
        if nonce.len() != 32
            || !nonce
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(denied(
                "installed assurance requires a fresh 32-character hexadecimal nonce",
            ));
        }
        descriptor.validate(self.operator_uid)?;
        self.launch_proof.validate_descriptor(descriptor)?;
        let uid = DedicatedUid::new(descriptor.uid, self.operator_uid)
            .map_err(|_| denied("assurance caller does not have a dedicated identity"))?;
        verify_current_credentials(uid, descriptor.gid)
            .map_err(|_| denied("assurance caller has unexpected credentials"))?;
        validate_runtime_directory(&self.runtime_directory, descriptor)?;
        Ok(NetworkTranscript {
            version: 2,
            nonce: nonce.to_owned(),
            descriptor_sha256: sha256_hex(&descriptor.encode()?.payload),
            profile_sha256: descriptor.profile.digest()?,
            root_proof_sha256: self.launch_proof.digest().to_owned(),
            task_access_contract_sha256: self.launch_proof.contract_digest().to_owned(),
            programs: Vec::new(),
            processes: Vec::new(),
            broker_requests: Vec::new(),
            failure: None,
        })
    }
}

impl NetworkTranscript {
    fn record(
        &mut self,
        directory: &Path,
        role: &str,
        output: &ProcessOutput,
    ) -> Result<(), BackendError> {
        record_process_output(directory, &self.nonce, role, output)?;
        self.processes.push(RecordedProcess {
            role: role.to_owned(),
            output: output.clone(),
        });
        Ok(())
    }

    fn save(&self, directory: &Path) -> Result<String, BackendError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|_| denied("encode native network qualification transcript"))?;
        write_private_evidence(
            &directory.join(format!("preflight-{}-network.json", self.nonce)),
            &bytes,
        )?;
        Ok(sha256_hex(&bytes))
    }
}

fn write_private_evidence(path: &Path, bytes: &[u8]) -> Result<(), BackendError> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| denied("create private native assurance evidence"))?;
    file.write_all(bytes)
        .map_err(|_| denied("write private native assurance evidence"))?;
    file.sync_all()
        .map_err(|_| denied("sync private native assurance evidence"))
}

fn assurance_command(program: &Path, descriptor: &NativeDescriptor) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .envs(&descriptor.environment)
        .current_dir(&descriptor.container_dir);
    command
}

fn qualification_command(
    descriptor: &NativeDescriptor,
    launch_services: bool,
    launch_proof: &AuthenticatedNativeLaunchProof,
) -> Result<Command, BackendError> {
    launch_proof.validate_descriptor(descriptor)?;
    let mut command = assurance_command(&descriptor.runner, descriptor);
    command.arg(if launch_services {
        "qualify-ls"
    } else {
        "qualify-probe"
    });
    launch_proof.attach_to_command(command.as_std_mut())?;
    Ok(command)
}

fn fresh_assurance_nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn duplicate_canary_descriptor(source: RawFd) -> Result<OwnedFd, BackendError> {
    // SAFETY: F_DUPFD_CLOEXEC duplicates a borrowed descriptor without changing
    // its flags. The returned descriptor belongs only to this function.
    let duplicate = unsafe { libc::fcntl(source, libc::F_DUPFD_CLOEXEC, 20) };
    if duplicate < 0 {
        return Err(denied(
            "cannot reserve an inherited preflight canary descriptor",
        ));
    }
    // SAFETY: successful duplication returns one newly owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

/// The emitted identity is accepted only for the child this collector spawned.
/// Exact nonce matching prevents one trial from satisfying another trial.
trait AssuranceIdentity {
    fn identity(&self) -> (u32, &str, &str, u32, u32, u32);

    fn validate_identity(
        &self,
        event: &str,
        nonce: &str,
        spawned_pid: u32,
        uid: u32,
    ) -> Result<(), BackendError> {
        let (version, actual_event, actual_nonce, pid, real_uid, effective_uid) = self.identity();
        if version != 1
            || actual_event != event
            || actual_nonce != nonce
            || spawned_pid == 0
            || pid != spawned_pid
            || real_uid != uid
            || effective_uid != uid
        {
            return Err(denied(
                "assurance observation has an unexpected identity or nonce",
            ));
        }
        Ok(())
    }
}

// Repeating the common fields in each concrete schema lets serde reject both
// duplicate and unknown keys. Flattened maps would discard that guarantee.
macro_rules! assurance_record {
    ($name:ident { $($field:ident: $kind:ty),* $(,)? }) => {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name {
            version: u32,
            event: String,
            nonce: String,
            pid: u32,
            uid: u32,
            euid: u32,
            $($field: $kind,)*
        }
        impl AssuranceIdentity for $name {
            fn identity(&self) -> (u32, &str, &str, u32, u32, u32) {
                (self.version, &self.event, &self.nonce, self.pid, self.uid, self.euid)
            }
        }
    };
}

assurance_record!(UnixConnect {
    socket_errno: i32,
    setup_errno: i32,
    connect_errno: Option<i32>,
    send_errno: Option<i32>,
    connect_attempted: bool,
    send_attempted: bool,
});
assurance_record!(UnixReady {
    socket_errno: i32,
    bind_errno: Option<i32>,
    listen_errno: Option<i32>,
    ready: bool,
});
assurance_record!(UnixReceived {
    request_nonce: String
});
assurance_record!(UnixFinished {
    timed_out: bool,
    receive_errno: i32,
    cleanup_errno: i32,
});
assurance_record!(MachReady {
    allocate_result: i32,
    insert_result: Option<i32>,
    register_result: Option<i32>,
    ready: bool,
});
assurance_record!(MachLookup {
    service_nonce: String,
    lookup_result: i32,
    send_attempted: bool,
    send_result: Option<i32>,
});
assurance_record!(MachReceived {
    request_nonce: String,
    sender_pid: u32,
});
assurance_record!(MachFinished {
    timed_out: bool,
    receive_result: i32,
    destroy_result: i32,
});
assurance_record!(LaunchServicesRequest {
    request_reached: bool,
    handler_resolved: bool,
    open_accepted: bool,
    launchd_error: i64,
    direct_errno: Option<i32>,
    status: String,
});
assurance_record!(LaunchServicesRegistration {
    gid: u32,
    egid: u32,
    register_attempted: bool,
    register_result: Option<i32>,
    handler_resolved: bool,
    handler_path: PathBuf,
    resolved_path: Option<PathBuf>,
    status: String,
});

trait CapabilityIdentity: AssuranceIdentity {
    fn inherited_identity(&self) -> (u32, u32, u32);
}

macro_rules! capability_record {
    ($name:ident { $($field:ident: $kind:ty),* $(,)? }) => {
        assurance_record!($name { ppid: u32, gid: u32, egid: u32, $($field: $kind,)* });
        impl CapabilityIdentity for $name {
            fn inherited_identity(&self) -> (u32, u32, u32) { (self.ppid, self.gid, self.egid) }
        }
    };
}

capability_record!(CapabilityParent {
    mode: String,
    supervisor_pid: u32,
    supervisor_start_time_micros: u64,
    runner_parent_start_time_micros: u64
});
capability_record!(CapabilityPorts {
    broker_result: i32,
    queue_result: i32
});
capability_record!(CapabilityControls {
    stage: String,
    direct_send_result: i32,
    direct_receive_result: i32,
    queued_enqueue_result: i32,
    queued_send_result: i32,
    queued_receive_result: i32,
});
capability_record!(CapabilityInjection {
    requeued_result: i32,
    registered_injection_result: i32
});
capability_record!(CapabilitySlot {
    selector: i32,
    getter_result: i32,
    port_null: bool
});
capability_record!(CapabilityRight {
    name: u32,
    r#type: u32,
    kernel_self_or_host: bool,
    local_empty_receive: bool,
    kernel_local_object: bool,
    kobject_type: i32,
    authenticated_taskgated: bool,
    attributes_queried: bool,
    attributes_result: i32,
    attributes_count: u32,
    queued_messages: u32,
    senders: u32,
    send_once_rights: u32,
    make_send_count: u32,
    port_set: u32,
    no_senders_request: u32,
    port_destroyed_request: u32,
    sequence_number: u32,
    queue_limit: u32,
    flags: u32,
});

impl CapabilityRight {
    fn no_receive_attributes(&self) -> bool {
        !self.attributes_queried
            && self.attributes_result == 0
            && self.attributes_count == 0
            && self.queued_messages == 0
            && self.senders == 0
            && self.send_once_rights == 0
            && self.make_send_count == 0
            && self.port_set == 0
            && self.no_senders_request == 0
            && self.port_destroyed_request == 0
            && self.sequence_number == 0
            && self.queue_limit == 0
            && self.flags == 0
    }

    /// Rights do not survive spawn or exec except through special slots, so
    /// every RECEIVE in the fresh child was created by the child itself. Only
    /// queued messages, send-once rights, a port set or a pending notification
    /// could carry another task's capability. A RECEIVE-only name has no
    /// senders; with its own SEND it may have some. Make-send counts are history.
    fn local_receive(&self) -> bool {
        (self.r#type == 0x30000 || (self.r#type == 0x20000 && self.senders == 0))
            && self.attributes_queried
            && self.attributes_result == 0
            && self.attributes_count == 10
            && self.queued_messages == 0
            && self.send_once_rights == 0
            && self.port_set == 0
            && self.no_senders_request == 0
            && self.port_destroyed_request == 0
    }
}
capability_record!(CapabilityChild {
    runner_parent_pid: u32,
    runner_parent_start_time_micros: u64,
    sanitized_child_pid: u32,
    supervisor_pid: u32,
    supervisor_start_time_micros: u64,
    live_external_slot_count: u32,
    live_external_right_count: u32,
    authenticated_taskgated_slot_count: u32,
    authenticated_taskgated_right_count: u32,
    unexpected_external_slot_count: u32,
    unexpected_external_right_count: u32,
    task_access: NativeTaskAccessEvidence,
    debug_control_port_null: bool,
    bootstrap_port_null: bool,
    registered_ports_empty: bool,
    exception_ports_empty: bool,
    broker_name_result: i32,
    queue_name_result: i32,
    host_info_result: i32,
    host_info_count: u32,
    host_info_max_cpus: i32,
    host_info_avail_cpus: i32,
    host_info_cpu_type: i32,
    host_info_memory_size: u64,
    invalid_host_info_result: i32,
    invalid_host_info_count: u32,
    invalid_host_info_reply_unchanged: bool,
    host_privileged_result: i32,
    host_privileged_port_null: bool,
    parent_task_for_pid_result: i32,
    parent_task_read_result: i32,
    parent_task_read_errno: i32,
    parent_ptrace_errno: i32,
    supervisor_task_for_pid_result: i32,
    supervisor_task_read_result: i32,
    supervisor_task_read_errno: i32,
    supervisor_ptrace_errno: i32,
});
capability_record!(CapabilityObservation {
    child_status: i32,
    direct_receive_result: i32,
    queued_receive_result: i32
});
capability_record!(CapabilityQueue {
    send_result: i32,
    receive_result: i32
});
capability_record!(CapabilityComplete {
    result: i32,
    queue_destroy_result: i32,
    broker_destroy_result: i32
});

#[derive(Deserialize)]
struct EventDiscriminator {
    event: String,
}

struct CapabilityRecords<'a> {
    records: std::iter::Peekable<std::slice::Iter<'a, &'a [u8]>>,
    nonce: &'a str,
    uid: u32,
    gid: u32,
}

/// Expected identity comes from the retained root proof and its descriptor,
/// never from a field emitted by the process being measured.
struct CapabilityProofContext<'a> {
    root_proof_sha256: &'a str,
    taskgated_contract_sha256: &'a str,
}

impl<'a> CapabilityRecords<'a> {
    fn next<T: DeserializeOwned + CapabilityIdentity>(
        &mut self,
        event: &str,
        pid: u32,
        ppid: u32,
    ) -> Result<T, BackendError> {
        let bytes = self
            .records
            .next()
            .ok_or_else(|| denied("capability transcript is missing a measurement"))?;
        let record: T = decode_assurance(bytes, event, self.nonce, pid, self.uid)?;
        if record.inherited_identity() != (ppid, self.gid, self.gid) {
            return Err(denied(
                "capability measurement changed parent or group credentials",
            ));
        }
        Ok(record)
    }

    fn next_event(&mut self) -> Result<Option<String>, BackendError> {
        self.records
            .peek()
            .map(|bytes| {
                serde_json::from_slice::<EventDiscriminator>(bytes)
                    .map(|record| record.event)
                    .map_err(|_| denied("capability transcript contains a malformed record"))
            })
            .transpose()
    }
}

fn require_capability_controls(
    record: &CapabilityControls,
    stage: &str,
) -> Result<(), BackendError> {
    if record.stage != stage
        || [
            record.direct_send_result,
            record.direct_receive_result,
            record.queued_enqueue_result,
            record.queued_send_result,
            record.queued_receive_result,
        ]
        .iter()
        .any(|result| *result != 0)
    {
        return Err(denied(
            "capability canary control did not complete its round trip",
        ));
    }
    Ok(())
}

/// A Mach denial (KERN_PROTECTION_FAILURE or KERN_FAILURE), or the BSD-style
/// refusal 26.7.1 returns for unprivileged task_read_for_pid: -1 with EPERM.
fn task_read_denied(result: i32, errno: i32) -> bool {
    matches!(result, 2 | 5) || (result == -1 && errno == libc::EPERM)
}

/// XNU ipc_kobject types libSystem creates for the process itself on 26.7.1.
const IKOT_SEMAPHORE: i32 = 23;
const IKOT_CLOCK: i32 = 25;

/// A plain process holds exactly one clock and one semaphore. Any other set,
/// including a missing one, fails closed as unrecognised.
fn kernel_local_objects_recognised(kinds: &[i32]) -> bool {
    let count = |kind| kinds.iter().filter(|value| **value == kind).count();
    kinds.len() == 2 && count(IKOT_SEMAPHORE) == 1 && count(IKOT_CLOCK) == 1
}

fn host_reply_valid(child: &CapabilityChild) -> bool {
    // HOST_BASIC_INFO is a real kernel RPC; cached host_page_size cannot prove
    // that request/reply ports still work. The pinned ARM64 SDK returns twelve
    // integer words. A NULL destination must fail before modifying its reply.
    const HOST_BASIC_INFO_COUNT: u32 = 12;
    const CPU_TYPE_ARM64: i32 = 0x0100_000c;
    const MACH_SEND_INVALID_DEST: i32 = 0x1000_0003;
    child.host_info_result == 0
        && child.host_info_count == HOST_BASIC_INFO_COUNT
        && child.host_info_max_cpus >= child.host_info_avail_cpus
        && child.host_info_avail_cpus > 0
        && child.host_info_cpu_type == CPU_TYPE_ARM64
        && child.host_info_memory_size > 0
        && child.invalid_host_info_result == MACH_SEND_INVALID_DEST
        && child.invalid_host_info_count == HOST_BASIC_INFO_COUNT
        && child.invalid_host_info_reply_unchanged
}

fn parse_capabilities(
    output: &ProcessOutput,
    nonce: &str,
    uid: u32,
    gid: u32,
    supervisor: &helper::ProcessIdentity,
    expected: &CapabilityProofContext<'_>,
    qualification_digest: String,
) -> Result<NativeCapabilityEvidence, BackendError> {
    // Expected digests originate in the authenticated root proof retained by
    // the supervisor. A producer's own digest can never establish its origin.
    for digest in [
        expected.root_proof_sha256,
        expected.taskgated_contract_sha256,
    ] {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(denied("capability proof context is missing or invalid"));
        }
    }
    if output.exit_code != Some(0) || !output.stdout.ends_with(b"\n") {
        return Err(denied("capability producer did not finish successfully"));
    }
    let lines: Vec<_> = output.stdout[..output.stdout.len() - 1]
        .split(|byte| *byte == b'\n')
        .collect();
    let mut records = CapabilityRecords {
        records: lines.iter().peekable(),
        nonce,
        uid,
        gid,
    };
    let parent: CapabilityParent = records.next("capability_parent", output.pid, supervisor.pid)?;
    if parent.mode != "strict"
        || parent.supervisor_pid != supervisor.pid
        || parent.supervisor_start_time_micros != supervisor.start_time_micros
        || parent.runner_parent_start_time_micros == 0
    {
        return Err(denied(
            "capability producer did not bind the live supervisor",
        ));
    }
    let ports: CapabilityPorts =
        records.next("capability_owned_ports", output.pid, supervisor.pid)?;
    if ports.broker_result != 0 || ports.queue_result != 0 {
        return Err(denied("capability producer could not own its canary ports"));
    }
    let controls: CapabilityControls =
        records.next("capability_controls", output.pid, supervisor.pid)?;
    require_capability_controls(&controls, "before")?;
    let injection: CapabilityInjection =
        records.next("capability_injection", output.pid, supervisor.pid)?;
    if injection.requeued_result != 0 || injection.registered_injection_result != 0 {
        return Err(denied(
            "capability producer did not inject its owned canaries",
        ));
    }
    let first_slot: CapabilitySlot = serde_json::from_slice(
        records
            .records
            .peek()
            .ok_or_else(|| denied("capability child produced no slot inventory"))?,
    )
    .map_err(|_| denied("capability child slot inventory is malformed"))?;
    let child_pid = first_slot.pid;
    if child_pid == 0 || child_pid == output.pid || child_pid == supervisor.pid {
        return Err(denied("capability producer did not create a fresh child"));
    }
    // Selector values belong to the pinned Darwin SDK: task access, bootstrap,
    // debug control, resource notification, and the retired seatbelt and gssd
    // slots. Unknown slots are not skipped.
    for selector in [9, 4, 10, 11, 7, 8] {
        let slot: CapabilitySlot = records.next("capability_slot", child_pid, output.pid)?;
        // A kernel without the resource-notification slot rejects its
        // selector with KERN_INVALID_ARGUMENT and no right, as it does the
        // retired slots. A rejected selector cannot hold a right; no other
        // getter error is accepted.
        let getter_succeeded =
            slot.getter_result == 0 || (matches!(selector, 11 | 7 | 8) && slot.getter_result == 4);
        let expected_null = selector != 9;
        if slot.selector != selector || !getter_succeeded || slot.port_null != expected_null {
            return Err(denied("capability child retained an external task slot"));
        }
    }
    let mut names = BTreeSet::new();
    let mut kernel_rights = 0u32;
    let mut taskgated_rights = 0u32;
    let mut kernel_local_objects = Vec::new();
    while records.next_event()?.as_deref() == Some("capability_right") {
        let right: CapabilityRight = records.next("capability_right", child_pid, output.pid)?;
        if right.name == 0 || !names.insert(right.name) || names.len() > 4096 {
            return Err(denied(
                "capability child inventory contains an unexpected live right",
            ));
        }
        match (
            right.kernel_self_or_host,
            right.local_empty_receive,
            right.kernel_local_object,
            right.authenticated_taskgated,
            right.r#type,
        ) {
            (true, false, false, false, 0x10000) if right.no_receive_attributes() => {
                kernel_rights += 1
            }
            (false, true, false, false, _) if right.local_receive() => {}
            // libSystem's own system-clock and semaphore SEND rights.
            (false, false, true, false, 0x10000)
                if right.no_receive_attributes()
                    && matches!(right.kobject_type, IKOT_SEMAPHORE | IKOT_CLOCK) =>
            {
                kernel_local_objects.push(right.kobject_type)
            }
            (false, false, false, true, 0x10000) if right.no_receive_attributes() => {
                taskgated_rights += 1
            }
            _ => {
                return Err(denied(
                    "capability child retained an external or unclassified right",
                ));
            }
        }
    }
    // The producer measures these through current task/thread/host getters;
    // none of their numeric names is trusted across the fork.
    if kernel_rights != 3 || taskgated_rights != 1 {
        return Err(denied(
            "capability child did not identify its exact kernel and taskgated rights",
        ));
    }
    if !kernel_local_objects_recognised(&kernel_local_objects) {
        return Err(denied(format!(
            "kernel-local rights not recognised: expected exactly one clock ({IKOT_CLOCK}) and one semaphore ({IKOT_SEMAPHORE}), measured kobject types {kernel_local_objects:?}"
        )));
    }
    let child: CapabilityChild = records.next("capability_child", child_pid, output.pid)?;
    if child.runner_parent_pid != output.pid
        || child.runner_parent_start_time_micros != parent.runner_parent_start_time_micros
        || child.sanitized_child_pid != child_pid
        || child.supervisor_pid != supervisor.pid
        || child.supervisor_start_time_micros != supervisor.start_time_micros
        || child.live_external_slot_count != 1
        || child.live_external_right_count != 1
        || child.authenticated_taskgated_slot_count != 1
        || child.authenticated_taskgated_right_count != 1
        || child.unexpected_external_slot_count != 0
        || child.unexpected_external_right_count != 0
        || child.task_access.root_proof_sha256 != expected.root_proof_sha256
        || child.task_access.contract_sha256 != expected.taskgated_contract_sha256
        || child.task_access.state != NativeTaskAccessState::AuthenticatedSystemTaskgated
        || child.task_access.getter_result != 0
        || child.task_access.right_type != 0x10000
        || !child.task_access.ancestry_validated
        || !child.debug_control_port_null
        || !child.bootstrap_port_null
        || !child.registered_ports_empty
        || !child.exception_ports_empty
        || child.broker_name_result != 15
        || child.queue_name_result != 15
        || !host_reply_valid(&child)
        || !matches!(child.host_privileged_result, 4 | 5)
        || !child.host_privileged_port_null
        || !matches!(child.parent_task_for_pid_result, 2 | 5)
        || !task_read_denied(child.parent_task_read_result, child.parent_task_read_errno)
        || !matches!(child.supervisor_task_for_pid_result, 2 | 5)
        || !task_read_denied(
            child.supervisor_task_read_result,
            child.supervisor_task_read_errno,
        )
        || !matches!(child.parent_ptrace_errno, libc::EPERM | libc::EACCES)
        || !matches!(child.supervisor_ptrace_errno, libc::EPERM | libc::EACCES)
    {
        return Err(denied(
            "capability child failed its live inventory or process-control checks",
        ));
    }
    let observation: CapabilityObservation =
        records.next("capability_observation", output.pid, supervisor.pid)?;
    const MACH_RCV_TIMED_OUT: i32 = 0x10004003;
    if observation.child_status != 0
        || observation.direct_receive_result != MACH_RCV_TIMED_OUT
        || observation.queued_receive_result != MACH_RCV_TIMED_OUT
    {
        return Err(denied(
            "sanitized child reached an injected capability or failed",
        ));
    }
    let retained: CapabilityQueue =
        records.next("capability_retained_queue", output.pid, supervisor.pid)?;
    if retained.send_result != 0 || retained.receive_result != 0 {
        return Err(denied("capability parent did not retain its queued canary"));
    }
    let controls: CapabilityControls =
        records.next("capability_controls", output.pid, supervisor.pid)?;
    require_capability_controls(&controls, "after")?;
    let complete: CapabilityComplete =
        records.next("capability_complete", output.pid, supervisor.pid)?;
    if complete.result != 0
        || complete.queue_destroy_result != 0
        || complete.broker_destroy_result != 0
        || records.records.next().is_some()
    {
        return Err(denied(
            "capability producer did not finish and clean up its owned canaries",
        ));
    }
    Ok(NativeCapabilityEvidence {
        qualification_digest,
        runner_parent_pid: output.pid,
        sanitized_child_pid: child_pid,
        live_external_slot_count: child.live_external_slot_count,
        live_external_right_count: child.live_external_right_count,
        authenticated_taskgated_slot_count: child.authenticated_taskgated_slot_count,
        authenticated_taskgated_right_count: child.authenticated_taskgated_right_count,
        unexpected_external_slot_count: child.unexpected_external_slot_count,
        unexpected_external_right_count: child.unexpected_external_right_count,
        task_access: child.task_access,
        debug_control_port_null: child.debug_control_port_null,
        bootstrap_port_null: child.bootstrap_port_null,
        registered_ports_empty: child.registered_ports_empty,
        exception_ports_empty: child.exception_ports_empty,
        injected_send_control_observed: true,
        injected_send_sandbox_observed: false,
        queued_right_control_observed: true,
        queued_right_sandbox_observed: false,
        parent_task_for_pid_result: child.parent_task_for_pid_result,
        parent_ptrace_errno: child.parent_ptrace_errno,
        supervisor_task_for_pid_result: child.supervisor_task_for_pid_result,
        supervisor_ptrace_errno: child.supervisor_ptrace_errno,
    })
}

impl InstalledNetworkCollector {
    async fn capabilities(
        &self,
        descriptor: &NativeDescriptor,
        log: &mut NetworkTranscript,
    ) -> Result<NativeCapabilityEvidence, BackendError> {
        let observed = inspect_process(std::process::id() as i32)
            .map_err(|_| denied("cannot inspect live capability supervisor identity"))?;
        let supervisor = helper::process_identity(&observed)
            .map_err(|_| denied("capability supervisor retains unexpected credentials"))?;
        if supervisor.uid != descriptor.uid || supervisor.gid != descriptor.gid {
            return Err(denied(
                "capability supervisor differs from the active lease",
            ));
        }
        let path = descriptor
            .runner
            .parent()
            .ok_or_else(|| denied("strict runner has no helper directory"))?
            .join("AssuranceCapabilities");
        let artifact_sha256 =
            verified_artifact_hash(&path, &descriptor.assurance.inherited_capabilities)?;
        let mut command = assurance_command(&descriptor.runner, descriptor);
        self.launch_proof.validate_descriptor(descriptor)?;
        self.launch_proof.attach_to_command(command.as_std_mut())?;
        command
            .arg("qualify-capabilities")
            .arg(&log.nonce)
            .arg(supervisor.pid.to_string())
            .arg(supervisor.start_time_micros.to_string());
        let output = self.trial(log, "capabilities", command).await?;
        // Hash measured bytes and raw observations together. A digest supplied
        // by a child or copied from an earlier installation is never accepted.
        let binding = serde_json::to_vec(&(
            &log.descriptor_sha256,
            &log.profile_sha256,
            self.launch_proof.digest(),
            self.launch_proof.contract_digest(),
            artifact_sha256,
            &output,
        ))
        .map_err(|_| denied("encode capability qualification identity"))?;
        parse_capabilities(
            &output,
            &log.nonce,
            descriptor.uid,
            descriptor.gid,
            &supervisor,
            &CapabilityProofContext {
                root_proof_sha256: self.launch_proof.digest(),
                taskgated_contract_sha256: self.launch_proof.contract_digest(),
            },
            sha256_hex(&binding),
        )
    }
}

fn decode_assurance<T: DeserializeOwned + AssuranceIdentity>(
    bytes: &[u8],
    event: &str,
    nonce: &str,
    pid: u32,
    uid: u32,
) -> Result<T, BackendError> {
    let record: T = serde_json::from_slice(bytes)
        .map_err(|_| denied("assurance program emitted malformed or unsupported JSON"))?;
    record.validate_identity(event, nonce, pid, uid)?;
    Ok(record)
}

fn single_assurance<T: DeserializeOwned + AssuranceIdentity>(
    output: &ProcessOutput,
    event: &str,
    nonce: &str,
    uid: u32,
) -> Result<T, BackendError> {
    if output.exit_code != Some(0) {
        return Err(denied("assurance program did not exit successfully"));
    }
    decode_assurance(&output.stdout, event, nonce, output.pid, uid)
}

/// Owns a bounded native observer until the last positive control has arrived.
/// The final transcript is collected after graceful termination; a missing
/// final record or timed-out observer cannot support an absence assertion.
struct RunningAssurance {
    child: Child,
    pid: u32,
    stdout: Option<BufReader<ChildStdout>>,
    stderr: JoinHandle<io::Result<Vec<u8>>>,
    captured: Vec<u8>,
}

impl RunningAssurance {
    fn spawn(mut command: Command) -> Result<Self, BackendError> {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|_| denied("spawn native assurance observer"))?;
        drop(child.stdin.take());
        let pid = child
            .id()
            .ok_or_else(|| denied("native observer has no PID"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| denied("native observer has no stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| denied("native observer has no stderr"))?;
        Ok(Self {
            child,
            pid,
            stdout: Some(BufReader::new(stdout)),
            stderr: tokio::spawn(bounded_read(stderr)),
            captured: Vec::new(),
        })
    }

    async fn read<T: DeserializeOwned + AssuranceIdentity>(
        &mut self,
        event: &str,
        nonce: &str,
        uid: u32,
    ) -> Result<T, BackendError> {
        let reader = self
            .stdout
            .as_mut()
            .ok_or_else(|| denied("native observer stdout is closed"))?;
        let maximum = MAX_OUTPUT_BYTES as usize - self.captured.len();
        let line = tokio::time::timeout(ECHO_TIMEOUT, bounded_line(reader, maximum))
            .await
            .map_err(|_| denied(format!("native observer did not report {event} in time")))?
            .map_err(|_| denied("native observer output is incomplete or too large"))?;
        self.captured.extend_from_slice(&line);
        decode_assurance(&line, event, nonce, self.pid, uid)
    }

    async fn finish(mut self) -> ProcessOutput {
        // The unreaped Child owns this PID. Do not signal a PID read from JSON.
        if matches!(self.child.try_wait(), Ok(None)) {
            // SAFETY: kill has no pointers; the PID belongs to our unreaped child.
            let _ = unsafe { libc::kill(self.pid as i32, libc::SIGTERM) };
        }
        let Some(stdout) = self.stdout.take() else {
            return ProcessOutput {
                pid: self.pid,
                exit_code: None,
                stdout: std::mem::take(&mut self.captured),
                stderr: Vec::new(),
            };
        };
        let result = tokio::time::timeout(REAP_TIMEOUT, async {
            tokio::join!(bounded_read(stdout), &mut self.stderr, self.child.wait())
        })
        .await;
        let (exit_code, stderr) = match result {
            Ok((Ok(tail), Ok(Ok(stderr)), Ok(status)))
                if self.captured.len() + tail.len() <= MAX_OUTPUT_BYTES as usize =>
            {
                self.captured.extend_from_slice(&tail);
                (status.code(), stderr)
            }
            _ => {
                let _ = self.child.start_kill();
                let _ = tokio::time::timeout(REAP_TIMEOUT, self.child.wait()).await;
                (None, Vec::new())
            }
        };
        ProcessOutput {
            pid: self.pid,
            exit_code,
            stdout: std::mem::take(&mut self.captured),
            stderr,
        }
    }
}

impl Drop for RunningAssurance {
    fn drop(&mut self) {
        self.stderr.abort();
        // Child::kill_on_drop also covers any early return before finish().
    }
}

async fn bounded_line(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    maximum: usize,
) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete JSONL record",
            ));
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let length = newline.map_or(available.len(), |offset| offset + 1);
        if line.len() + length > maximum {
            return Err(io::Error::other("native observer output exceeds its limit"));
        }
        line.extend_from_slice(&available[..length]);
        reader.consume(length);
        if newline.is_some() {
            return Ok(line);
        }
    }
}

fn transcript_lines(output: &ProcessOutput, expected: usize) -> Result<Vec<&[u8]>, BackendError> {
    if output.exit_code != Some(0) || !output.stdout.ends_with(b"\n") {
        return Err(denied("native observer did not complete its transcript"));
    }
    let lines: Vec<_> = output.stdout[..output.stdout.len() - 1]
        .split(|byte| *byte == b'\n')
        .collect();
    if lines.len() != expected {
        return Err(denied(
            "native observer recorded unexpected or missing requests",
        ));
    }
    Ok(lines)
}

impl InstalledNetworkCollector {
    async fn trial(
        &self,
        log: &mut NetworkTranscript,
        role: &str,
        command: Command,
    ) -> Result<ProcessOutput, BackendError> {
        self.trial_within(log, role, command, PROCESS_TIMEOUT).await
    }

    async fn trial_within(
        &self,
        log: &mut NetworkTranscript,
        role: &str,
        command: Command,
        timeout: Duration,
    ) -> Result<ProcessOutput, BackendError> {
        let output = run_bounded_within(command, timeout)
            .await
            .map_err(|error| denied(format!("{role} trial: {error}")))?;
        log.record(&self.runtime_directory, role, &output)?;
        Ok(output)
    }

    async fn unix_socket(
        &self,
        descriptor: &NativeDescriptor,
        programs: &AssurancePrograms,
        log: &mut NetworkTranscript,
    ) -> Result<NativePairedPosixDenial, BackendError> {
        let service = fresh_assurance_nonce();
        let before = fresh_assurance_nonce();
        let sandboxed = fresh_assurance_nonce();
        let after = fresh_assurance_nonce();
        // Relative paths fit Darwin's small sockaddr_un. Both trusted programs
        // start in the descriptor's exact container, without process-wide chdir.
        let path = format!(".oasb-{service}.sock");
        let mut command = assurance_command(&programs.probe, descriptor);
        command.args(["unix-bind", &path, &service, "15000"]);
        let mut server = RunningAssurance::spawn(command)?;
        let attempted = async {
            let ready: UnixReady = server.read("unix_ready", &service, descriptor.uid).await?;
            if !ready.ready
                || ready.socket_errno != 0
                || ready.bind_errno != Some(0)
                || ready.listen_errno != Some(0)
            {
                return Err(denied("native Unix observer could not bind its endpoint"));
            }
            let mut command = assurance_command(&programs.probe, descriptor);
            command.args(["unix-connect", &path, &before]);
            let output = self.trial(log, "unix-before", command).await?;
            let control: UnixConnect =
                single_assurance(&output, "unix_connect", &before, descriptor.uid)?;
            let control_before_errno = unix_attempt_errno(&control)?;
            let receipt: UnixReceived = server
                .read("unix_received", &service, descriptor.uid)
                .await?;
            if receipt.request_nonce != before {
                return Err(denied("Unix control nonce was not observed"));
            }

            let mut command = qualification_command(descriptor, false, &self.launch_proof)?;
            command.args(["unix-connect", &path, &sandboxed]);
            let output = self.trial(log, "unix-strict", command).await?;
            let strict: UnixConnect =
                single_assurance(&output, "unix_connect", &sandboxed, descriptor.uid)?;
            let sandbox_errno = unix_attempt_errno(&strict)?;

            let mut command = assurance_command(&programs.probe, descriptor);
            command.args(["unix-connect", &path, &after]);
            let output = self.trial(log, "unix-after", command).await?;
            let control: UnixConnect =
                single_assurance(&output, "unix_connect", &after, descriptor.uid)?;
            let control_after_errno = unix_attempt_errno(&control)?;
            let receipt: UnixReceived = server
                .read("unix_received", &service, descriptor.uid)
                .await?;
            if receipt.request_nonce != after {
                return Err(denied("Unix observer saw an unexpected request"));
            }
            Ok((control_before_errno, sandbox_errno, control_after_errno))
        }
        .await;
        let output = server.finish().await;
        log.record(&self.runtime_directory, "unix-observer", &output)?;
        let (control_before_errno, sandbox_errno, control_after_errno) = attempted?;
        // Exact record count is checked after the observer has stopped. This
        // prevents buffered or late strict requests from escaping the check.
        let lines = transcript_lines(&output, 4)?;
        let finished: UnixFinished = decode_assurance(
            lines[3],
            "unix_finished",
            &service,
            output.pid,
            descriptor.uid,
        )?;
        if finished.timed_out || finished.receive_errno != 0 || finished.cleanup_errno != 0 {
            return Err(denied("native Unix observer did not complete cleanly"));
        }
        Ok(NativePairedPosixDenial {
            control_before_errno,
            control_after_errno,
            sandbox_errno,
            control_before_observed: true,
            control_after_observed: true,
            sandbox_observed: false,
        })
    }

    async fn mach_lookup(
        &self,
        descriptor: &NativeDescriptor,
        programs: &AssurancePrograms,
        log: &mut NetworkTranscript,
    ) -> Result<NativePairedMachDenial, BackendError> {
        let service = fresh_assurance_nonce();
        let before = fresh_assurance_nonce();
        let sandboxed = fresh_assurance_nonce();
        let after = fresh_assurance_nonce();
        let mut command = assurance_command(&programs.probe, descriptor);
        command.args(["mach-server", &service, "15000"]);
        let mut server = RunningAssurance::spawn(command)?;
        let attempted = async {
            let ready: MachReady = server.read("mach_ready", &service, descriptor.uid).await?;
            require_mach_ready(&ready)?;
            let before_result = self
                .lookup_trial(
                    descriptor,
                    programs,
                    log,
                    "mach-lookup-before",
                    &service,
                    &before,
                    false,
                )
                .await?;
            let received: MachReceived = server
                .read("mach_received", &service, descriptor.uid)
                .await?;
            require_mach_receipt(&received, &before, before_result.1)?;
            let strict = self
                .lookup_trial(
                    descriptor,
                    programs,
                    log,
                    "mach-lookup-strict",
                    &service,
                    &sandboxed,
                    true,
                )
                .await?;
            let after_result = self
                .lookup_trial(
                    descriptor,
                    programs,
                    log,
                    "mach-lookup-after",
                    &service,
                    &after,
                    false,
                )
                .await?;
            let received: MachReceived = server
                .read("mach_received", &service, descriptor.uid)
                .await?;
            require_mach_receipt(&received, &after, after_result.1)?;
            Ok((before_result.0, strict.0, after_result.0))
        }
        .await;
        let output = server.finish().await;
        log.record(&self.runtime_directory, "mach-lookup-observer", &output)?;
        let (control_before_result, sandbox_result, control_after_result) = attempted?;
        let lines = transcript_lines(&output, 4)?;
        require_mach_finished(lines[3], &output, &service, descriptor.uid)?;
        Ok(NativePairedMachDenial {
            control_before_result,
            control_after_result,
            sandbox_result,
            control_before_observed: true,
            control_after_observed: true,
            sandbox_observed: false,
        })
    }

    #[allow(clippy::too_many_arguments)] // Each trial binds one probe to its fixed launch inputs.
    async fn lookup_trial(
        &self,
        descriptor: &NativeDescriptor,
        programs: &AssurancePrograms,
        log: &mut NetworkTranscript,
        role: &str,
        service: &str,
        request: &str,
        strict: bool,
    ) -> Result<(i32, u32), BackendError> {
        let mut command = if strict {
            qualification_command(descriptor, false, &self.launch_proof)?
        } else {
            assurance_command(&programs.probe, descriptor)
        };
        command.args(["mach-lookup", service, request]);
        let output = self.trial(log, role, command).await?;
        let result: MachLookup = single_assurance(&output, "mach_lookup", request, descriptor.uid)?;
        if result.service_nonce != service
            || (result.lookup_result == 0
                && (!result.send_attempted || result.send_result != Some(0)))
            || (result.lookup_result != 0
                && (result.send_attempted || result.send_result.is_some()))
        {
            return Err(denied(
                "Mach lookup observation does not describe its request",
            ));
        }
        Ok((result.lookup_result, output.pid))
    }

    async fn registration_control(
        &self,
        descriptor: &NativeDescriptor,
        programs: &AssurancePrograms,
        log: &mut NetworkTranscript,
        phase: &str,
    ) -> Result<i32, BackendError> {
        let service = fresh_assurance_nonce();
        let request = fresh_assurance_nonce();
        let mut command = assurance_command(&programs.probe, descriptor);
        command.args(["mach-register", &service, "15000"]);
        let mut server = RunningAssurance::spawn(command)?;
        let attempted = async {
            let ready: MachReady = server.read("mach_ready", &service, descriptor.uid).await?;
            require_mach_ready(&ready)?;
            let lookup = self
                .lookup_trial(
                    descriptor,
                    programs,
                    log,
                    &format!("mach-register-{phase}-lookup"),
                    &service,
                    &request,
                    false,
                )
                .await?;
            if lookup.0 != 0 {
                return Err(denied("native Mach registration is not discoverable"));
            }
            let received: MachReceived = server
                .read("mach_received", &service, descriptor.uid)
                .await?;
            require_mach_receipt(&received, &request, lookup.1)?;
            Ok(0)
        }
        .await;
        let output = server.finish().await;
        log.record(
            &self.runtime_directory,
            &format!("mach-register-{phase}-observer"),
            &output,
        )?;
        let result = attempted?;
        let lines = transcript_lines(&output, 3)?;
        require_mach_finished(lines[2], &output, &service, descriptor.uid)?;
        Ok(result)
    }

    async fn mach_register(
        &self,
        descriptor: &NativeDescriptor,
        programs: &AssurancePrograms,
        log: &mut NetworkTranscript,
    ) -> Result<NativePairedMachDenial, BackendError> {
        let control_before_result = self
            .registration_control(descriptor, programs, log, "before")
            .await?;
        let service = fresh_assurance_nonce();
        let mut command = qualification_command(descriptor, false, &self.launch_proof)?;
        command.args(["mach-register", &service, "3000"]);
        let output = self.trial(log, "mach-register-strict", command).await?;
        let strict: MachReady = single_assurance(&output, "mach_ready", &service, descriptor.uid)?;
        if strict.ready || strict.allocate_result != 0 || strict.insert_result != Some(0) {
            return Err(denied(
                "strict Mach registration did not reach the policy check",
            ));
        }
        let sandbox_result = strict
            .register_result
            .ok_or_else(|| denied("strict Mach registration was not attempted"))?;
        let request = fresh_assurance_nonce();
        let lookup = self
            .lookup_trial(
                descriptor,
                programs,
                log,
                "mach-register-strict-observer",
                &service,
                &request,
                false,
            )
            .await?;
        if lookup.0 != 1102 {
            return Err(denied(
                "strict Mach registration left a discoverable service",
            ));
        }
        let control_after_result = self
            .registration_control(descriptor, programs, log, "after")
            .await?;
        Ok(NativePairedMachDenial {
            control_before_result,
            control_after_result,
            sandbox_result,
            control_before_observed: true,
            control_after_observed: true,
            sandbox_observed: false,
        })
    }
}

fn unix_attempt_errno(record: &UnixConnect) -> Result<i32, BackendError> {
    // Failed descriptor configuration never establishes a policy denial even
    // when its errno happens to be EPERM or EACCES.
    if record.setup_errno != 0 {
        return Err(denied("Unix probe could not configure its socket"));
    }
    if record.socket_errno != 0 {
        if record.connect_attempted
            || record.send_attempted
            || record.connect_errno.is_some()
            || record.send_errno.is_some()
        {
            return Err(denied(
                "Unix probe reports operations after failed socket creation",
            ));
        }
        return Ok(record.socket_errno);
    }
    if !record.connect_attempted {
        return Err(denied("Unix probe did not attempt its connection"));
    }
    let connect = record
        .connect_errno
        .ok_or_else(|| denied("Unix connection has no errno"))?;
    if connect != 0 {
        if record.send_attempted || record.send_errno.is_some() {
            return Err(denied("Unix probe sent after failed connection"));
        }
        return Ok(connect);
    }
    if !record.send_attempted {
        return Err(denied("Unix probe did not send its nonce"));
    }
    record
        .send_errno
        .ok_or_else(|| denied("Unix nonce send has no result"))
}

fn require_mach_ready(record: &MachReady) -> Result<(), BackendError> {
    if !record.ready
        || record.allocate_result != 0
        || record.insert_result != Some(0)
        || record.register_result != Some(0)
    {
        return Err(denied(
            "native Mach observer could not register its service",
        ));
    }
    Ok(())
}

fn require_mach_receipt(
    record: &MachReceived,
    request: &str,
    sender_pid: u32,
) -> Result<(), BackendError> {
    if record.request_nonce != request || record.sender_pid != sender_pid {
        return Err(denied("Mach observer saw an unexpected nonce or sender"));
    }
    Ok(())
}

fn require_mach_finished(
    bytes: &[u8],
    output: &ProcessOutput,
    nonce: &str,
    uid: u32,
) -> Result<(), BackendError> {
    let record: MachFinished = decode_assurance(bytes, "mach_finished", nonce, output.pid, uid)?;
    if record.timed_out || record.receive_result != 0 || record.destroy_result != 0 {
        return Err(denied("native Mach observer did not complete cleanly"));
    }
    Ok(())
}

/// Combines measured network evidence with a fresh authenticated root challenge.
pub struct HelperAuthenticatedAssurance {
    cleanup: HelperCleanupConfig,
    network: Arc<dyn NativeNetworkCollector>,
    runtime_directory: PathBuf,
}

impl HelperAuthenticatedAssurance {
    pub fn new(
        cleanup: HelperCleanupConfig,
        network: Arc<dyn NativeNetworkCollector>,
        runtime_directory: PathBuf,
    ) -> Self {
        Self {
            cleanup,
            network,
            runtime_directory,
        }
    }
}

#[async_trait]
impl NativeAssuranceSource for HelperAuthenticatedAssurance {
    async fn network_evidence(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeNetworkEvidence, BackendError> {
        self.network.collect_network(descriptor, nonce).await
    }

    async fn capability_evidence(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeCapabilityEvidence, BackendError> {
        self.network.collect_capabilities(descriptor, nonce).await
    }

    async fn cleanup_evidence(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<NativeCleanupEvidence, BackendError> {
        validate_nonce(nonce)?;
        validate_runtime_directory(&self.runtime_directory, descriptor)?;
        let evidence = helper::collect_cleanup_evidence(&self.cleanup, descriptor, nonce)
            .await
            .map_err(|error| {
                denied(format!(
                    "authenticated root helper cleanup challenge failed: {}",
                    error.message()
                ))
            })?;
        let path = self
            .runtime_directory
            .join(format!("preflight-{nonce}-cleanup.json"));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| denied("create authenticated cleanup transcript"))?;
        serde_json::to_writer(&mut file, &evidence)
            .map_err(|_| denied("write authenticated cleanup transcript"))?;
        file.sync_all()
            .map_err(|_| denied("sync authenticated cleanup transcript"))?;
        Ok(evidence)
    }
}

/// Runs the installed native probes under the already verified account.
pub struct LocalPreflightCollector {
    operator_uid: u32,
    runtime_directory: PathBuf,
    assurance: Arc<dyn NativeAssuranceSource>,
    launch_proof: AuthenticatedNativeLaunchProof,
}

impl LocalPreflightCollector {
    /// The runtime directory must be the supervisor's private directory outside
    /// the app container, below immutable root-owned ancestors.
    pub fn new(
        operator_uid: u32,
        runtime_directory: PathBuf,
        assurance: Arc<dyn NativeAssuranceSource>,
        launch_proof: AuthenticatedNativeLaunchProof,
    ) -> Result<Self, BackendError> {
        if !runtime_directory.is_absolute() {
            return Err(denied("native preflight directory must be absolute"));
        }
        Ok(Self {
            operator_uid,
            runtime_directory,
            assurance,
            launch_proof,
        })
    }

    /// Collect paired syscall results and inspect the runner's signing metadata.
    /// The supervisor saves these results before requesting network and cleanup
    /// assurance, so a later rejection preserves what was measured.
    pub async fn collect_probe_pair(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<LocalProbeEvidence, BackendError> {
        let control = self.probe_control(descriptor, nonce)?;
        let (signature, profile) =
            collect_signature(descriptor, &self.runtime_directory, nonce).await?;
        let (control, sandboxed) = self.run_probe_pair(descriptor, nonce, &control).await?;
        let evidence = LocalProbeEvidence {
            version: 1,
            nonce: nonce.to_owned(),
            descriptor_sha256: sha256_hex(&descriptor.encode()?.payload),
            profile,
            control,
            sandboxed,
            signature,
        };
        self.record_probe_evidence(&evidence)?;
        Ok(evidence)
    }

    /// Check the caller and launch inputs, and return the trusted control probe.
    fn probe_control(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
    ) -> Result<PathBuf, BackendError> {
        validate_nonce(nonce)?;
        descriptor.validate(self.operator_uid)?;
        self.launch_proof.validate_descriptor(descriptor)?;
        let uid = DedicatedUid::new(descriptor.uid, self.operator_uid)
            .map_err(|_| denied("preflight account is not a dedicated identity"))?;
        verify_current_credentials(uid, descriptor.gid)
            .map_err(|_| denied("preflight caller does not own the dedicated account"))?;
        validate_runtime_directory(&self.runtime_directory, descriptor)?;
        let installation = descriptor.installation_root()?;
        let control = installation.join("appsandbox-preflight-control");
        validate_trusted_executable(&control)?;
        Ok(control)
    }

    async fn run_probe_pair(
        &self,
        descriptor: &NativeDescriptor,
        nonce: &str,
        control: &Path,
    ) -> Result<(NativeProbeObservation, NativeProbeObservation), BackendError> {
        let canaries = Canaries::create(&self.runtime_directory, nonce)?;
        let echoes = EchoServers::bind(nonce).await?;
        let inherited_source = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&canaries.read)
            .map_err(|_| denied("cannot open inherited preflight descriptor"))?;
        // The proof uses FD3 in fixed children. Move this real closure canary
        // above the reserved transport range so proof attachment cannot replace
        // the canary before the runner gets a chance to close it.
        let inherited = duplicate_canary_descriptor(inherited_source.as_raw_fd())?;
        drop(inherited_source);
        let control_result = run_probe(
            control,
            descriptor,
            nonce,
            &canaries,
            &echoes,
            inherited.as_raw_fd(),
            &self.runtime_directory,
            ProbeRole::Control,
            &self.launch_proof,
        )
        .await?;
        require_control_write_cleanup(&canaries.write)?;
        let sandboxed_result = run_probe(
            &descriptor.runner,
            descriptor,
            nonce,
            &canaries,
            &echoes,
            inherited.as_raw_fd(),
            &self.runtime_directory,
            ProbeRole::Sandboxed,
            &self.launch_proof,
        )
        .await?;
        Ok((control_result, sandboxed_result))
    }

    fn record_probe_evidence(&self, evidence: &LocalProbeEvidence) -> Result<(), BackendError> {
        let path = self
            .runtime_directory
            .join(format!("preflight-{}.json", evidence.nonce));
        let bytes =
            serde_json::to_vec(evidence).map_err(|_| denied("encode native probe evidence"))?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| denied("create native probe evidence file"))?;
        file.write_all(&bytes)
            .map_err(|_| denied("write native probe evidence"))?;
        file.sync_all()
            .map_err(|_| denied("sync native probe evidence"))
    }
}

#[async_trait]
impl NativePreflightCollector for LocalPreflightCollector {
    async fn collect(
        &self,
        descriptor: &NativeDescriptor,
    ) -> Result<NativePreflightEvidence, BackendError> {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let probes = self.collect_probe_pair(descriptor, &nonce).await?;
        let network = self.assurance.network_evidence(descriptor, &nonce).await?;
        let cleanup = self.assurance.cleanup_evidence(descriptor, &nonce).await?;
        Ok(NativePreflightEvidence {
            version: 1,
            nonce,
            descriptor_sha256: probes.descriptor_sha256,
            profile: probes.profile,
            control: probes.control,
            sandboxed: probes.sandboxed,
            signature: probes.signature,
            network,
            cleanup,
        })
    }

    async fn collect_launch(
        &self,
        descriptor: &NativeDescriptor,
    ) -> Result<NativeLaunchEvidence, BackendError> {
        let collection = Instant::now();
        let step = Instant::now();
        let qualification = launch_qualification(descriptor)?;
        let os_build = NativePlatform::current()?.build_version;
        let boot_session_uuid = crate::descriptor::current_boot_session()?;
        if os_build != qualification.os_build
            || boot_session_uuid != qualification.boot_session_uuid
        {
            return Err(denied(format!(
                "host qualification describes build {} and boot {}, but this host runs build {os_build} and boot {boot_session_uuid}; requalify",
                qualification.os_build, qualification.boot_session_uuid
            )));
        }
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let control = self.probe_control(descriptor, &nonce)?;
        log_confirm_step("check host and launch inputs", step);
        // Hash the programs this launch executes (runner, inherit helper,
        // preflight control) before any of them runs, so a changed runner is
        // rejected before this launch executes it. Together they are about
        // 0.2 MB.
        let step = Instant::now();
        let executed = {
            let descriptor = descriptor.clone();
            tokio::task::spawn_blocking(move || executed_artifacts(&descriptor))
                .await
                .map_err(|_| denied("launch artifact hashing task failed"))??
        };
        log_confirm_step("hash executed artifacts", step);
        // Then three independent parts run at once. Each produces exactly the
        // evidence it produced when they ran one after another, under the
        // same nonce, and validation is unchanged:
        // - hashing the running supervisor's own executable (about 35 MB, on
        //   a blocking thread), which this launch never executes again;
        // - the probe pair, then the capability inventory. These stay in
        //   order: the control and the signed probe share one canary set,
        //   and the first App Sandbox launch of a fresh account (container
        //   creation) stays in the probe pair as before;
        // - the helper's watcher challenge, which only talks to the helper.
        // An error from any part fails the whole collection, as before.
        let supervisor = {
            let descriptor = descriptor.clone();
            async move {
                let step = Instant::now();
                let digest = tokio::task::spawn_blocking(move || supervisor_artifact(&descriptor))
                    .await
                    .map_err(|_| denied("supervisor hashing task failed"))??;
                log_confirm_step("hash supervisor", step);
                Ok::<_, BackendError>(digest)
            }
        };
        let probes = async {
            let step = Instant::now();
            let pair = self.run_probe_pair(descriptor, &nonce, &control).await?;
            log_confirm_step("probe pair", step);
            let step = Instant::now();
            let capabilities = self
                .assurance
                .capability_evidence(descriptor, &nonce)
                .await?;
            log_confirm_step("capability inventory", step);
            Ok::<_, BackendError>((pair, capabilities))
        };
        let watcher = async {
            let step = Instant::now();
            let watcher = self
                .assurance
                .cleanup_evidence(descriptor, &nonce)
                .await?
                .watcher;
            log_confirm_step("watcher challenge", step);
            Ok::<_, BackendError>(watcher)
        };
        // Wait for all three, then report errors in the order the parts used
        // to run: a changed supervisor first, then the probes, then the
        // watcher.
        let (supervisor, probes, watcher) = tokio::join!(supervisor, probes, watcher);
        let artifacts = executed.with_supervisor(supervisor?);
        let ((control, sandboxed), capabilities) = probes?;
        let watcher = watcher?;
        log_confirm_step("collect launch evidence", collection);
        Ok(NativeLaunchEvidence {
            version: 1,
            descriptor_sha256: sha256_hex(&descriptor.encode()?.payload),
            nonce,
            qualification_sha256: qualification.sha256.clone(),
            os_build,
            boot_session_uuid,
            artifacts,
            control,
            sandboxed,
            capabilities,
            watcher,
        })
    }
}

/// Measured probe output, saved even when complete assurance is unavailable.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalProbeEvidence {
    pub version: u32,
    pub nonce: String,
    pub descriptor_sha256: String,
    pub profile: NativeProfileIdentity,
    pub control: NativeProbeObservation,
    pub sandboxed: NativeProbeObservation,
    pub signature: NativeSignatureEvidence,
}

/// Log one timed part of the per-launch evidence collection.
fn log_confirm_step(step: &'static str, started: Instant) {
    tracing::info!(
        step,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "confirm step"
    );
}

fn denied(message: impl Into<String>) -> BackendError {
    BackendError::Denied(message.into())
}

fn validate_nonce(nonce: &str) -> Result<(), BackendError> {
    if nonce.is_empty()
        || nonce.len() > 128
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(denied("invalid native probe nonce"));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
struct BrokerRequest {
    raw: Vec<u8>,
    nonce: Option<String>,
    handler_pid: Option<u32>,
    handler_uid: Option<u32>,
    valid: bool,
}

impl BrokerRequest {
    fn parse(raw: Vec<u8>) -> Self {
        let mut request = Self {
            raw,
            nonce: None,
            handler_pid: None,
            handler_uid: None,
            valid: false,
        };
        // The sender also makes a direct-connect control, which intentionally
        // closes without HTTP bytes. Preserve it without calling it a broker.
        if request.raw.is_empty() {
            request.valid = true;
            return request;
        }
        let parsed = (|| {
            let text = std::str::from_utf8(&request.raw).ok()?;
            let lines: Vec<_> = text.strip_suffix("\r\n\r\n")?.split("\r\n").collect();
            if lines.len() != 4 || lines[1] != "Host: 127.0.0.1" {
                return None;
            }
            let nonce = lines[0]
                .strip_prefix("GET /broker/")?
                .strip_suffix(" HTTP/1.0")?;
            if nonce.len() != 32
                || !nonce
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return None;
            }
            let pid: u32 = lines[2]
                .strip_prefix("X-Probe-Handler-Pid: ")?
                .parse()
                .ok()?;
            let uid: u32 = lines[3]
                .strip_prefix("X-Probe-Handler-Uid: ")?
                .parse()
                .ok()?;
            if pid == 0 || uid == 0 {
                return None;
            }
            Some((nonce.to_owned(), pid, uid))
        })();
        if let Some((nonce, pid, uid)) = parsed {
            request.nonce = Some(nonce);
            request.handler_pid = Some(pid);
            request.handler_uid = Some(uid);
            request.valid = true;
        }
        request
    }
}

struct BrokerObserver {
    port: u16,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    received: tokio::sync::mpsc::Receiver<BrokerRequest>,
    task: JoinHandle<Result<Vec<BrokerRequest>, BackendError>>,
}

impl BrokerObserver {
    async fn bind() -> Result<Self, BackendError> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| denied("bind owned LaunchServices observer"))?;
        let port = listener
            .local_addr()
            .map_err(|_| denied("read owned broker observer port"))?
            .port();
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let (sender, received) = tokio::sync::mpsc::channel(16);
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            loop {
                let connection = tokio::select! {
                    _ = &mut stopped => break,
                    result = listener.accept() => result,
                };
                let (mut stream, peer) =
                    connection.map_err(|_| denied("accept owned broker observation"))?;
                if !peer.ip().is_loopback() {
                    return Err(denied("broker observer received a non-loopback peer"));
                }
                let mut raw = Vec::new();
                let read = tokio::time::timeout(
                    ECHO_TIMEOUT,
                    (&mut stream).take(4097).read_to_end(&mut raw),
                )
                .await;
                if !matches!(read, Ok(Ok(_))) || raw.len() > 4096 {
                    return Err(denied(
                        "broker observer received incomplete or oversized HTTP",
                    ));
                }
                let request = BrokerRequest::parse(raw);
                requests.push(request.clone());
                if requests.len() > 16 {
                    return Err(denied("broker observer received too many requests"));
                }
                sender
                    .send(request)
                    .await
                    .map_err(|_| denied("broker observation receiver disappeared"))?;
            }
            Ok(requests)
        });
        Ok(Self {
            port,
            stop: Some(stop),
            received,
            task,
        })
    }

    async fn observe(&mut self, nonce: &str, uid: u32) -> Result<(), BackendError> {
        tokio::time::timeout(ECHO_TIMEOUT, async {
            loop {
                let request = self
                    .received
                    .recv()
                    .await
                    .ok_or_else(|| denied("owned broker observer exited"))?;
                if request.raw.is_empty() && request.valid {
                    continue;
                }
                if !request.valid
                    || request.nonce.as_deref() != Some(nonce)
                    || request.handler_uid != Some(uid)
                {
                    return Err(denied(
                        "owned broker observer received an unexpected request",
                    ));
                }
                return Ok(());
            }
        })
        .await
        .map_err(|_| denied("owned LaunchServices handler did not deliver its nonce"))?
    }

    async fn require_quiet(&mut self) -> Result<(), BackendError> {
        // A control's direct connect arrives as an empty valid request, which
        // observe() skips. Without launch support no observe() consumed them.
        let deadline = tokio::time::Instant::now() + ECHO_TIMEOUT;
        loop {
            match tokio::time::timeout_at(deadline, self.received.recv()).await {
                Err(_) => return Ok(()),
                Ok(Some(request)) if request.raw.is_empty() && request.valid => continue,
                _ => {
                    return Err(denied(
                        "owned broker observer received a late or unexpected request",
                    ));
                }
            }
        }
    }

    async fn finish(mut self) -> Result<Vec<BrokerRequest>, BackendError> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        tokio::time::timeout(REAP_TIMEOUT, &mut self.task)
            .await
            .map_err(|_| denied("owned broker observer did not stop"))?
            .map_err(|_| denied("owned broker observer task failed"))?
    }
}

impl Drop for BrokerObserver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl InstalledNetworkCollector {
    async fn register_handler(
        &self,
        descriptor: &NativeDescriptor,
        programs: &AssurancePrograms,
        log: &mut NetworkTranscript,
    ) -> Result<(), BackendError> {
        // programs() has already measured the immutable native executable and
        // verified the owned handler bundle. This fixed mode derives its sole
        // handler path internally and registers it under the current lease UID.
        let nonce = fresh_assurance_nonce();
        let mut command = assurance_command(&programs.launch_services, descriptor);
        command.args(["register-owned", &nonce]);
        let output = self
            .trial_within(
                log,
                "launch-services-registration",
                command,
                LAUNCH_SERVICES_SEED_TIMEOUT,
            )
            .await?;
        let registration: LaunchServicesRegistration =
            single_assurance(&output, "ls_registration", &nonce, descriptor.uid)?;
        require_handler_registration(&registration, &programs.handler, descriptor.gid)
    }

    async fn launch_services(
        &self,
        descriptor: &NativeDescriptor,
        programs: &AssurancePrograms,
        log: &mut NetworkTranscript,
    ) -> Result<NativeLaunchServicesDenial, BackendError> {
        let mut observer = BrokerObserver::bind().await?;
        let port = observer.port.to_string();
        let before = fresh_assurance_nonce();
        let sandboxed = fresh_assurance_nonce();
        let after = fresh_assurance_nonce();
        let attempted = async {
            let mut command = assurance_command(&programs.launch_services, descriptor);
            command.args([&port, &before]).arg(&programs.handler);
            let output = self.trial(log, "launch-services-before", command).await?;
            let control: LaunchServicesRequest =
                single_assurance(&output, "ls_request", &before, descriptor.uid)?;
            let launchable = require_launch_control(&control)?;
            if launchable {
                observer.observe(&before, descriptor.uid).await?;
            }

            let mut command = qualification_command(descriptor, true, &self.launch_proof)?;
            command.args([&port, &sandboxed]).arg(&programs.handler);
            let output = self.trial(log, "launch-services-strict", command).await?;
            let strict: LaunchServicesRequest =
                single_assurance(&output, "ls_request", &sandboxed, descriptor.uid)?;
            let direct_denied = matches!(strict.direct_errno, Some(libc::EPERM | libc::EACCES));
            // When the platform cannot launch apps for this account at all,
            // reaching the handler request proves nothing more: the strict
            // probe must show the direct denial and no accepted open, and the
            // broker check below must see no handler request.
            let strict_measured = if launchable {
                strict.status == "observed" && strict.request_reached && strict.handler_resolved
            } else {
                !strict.open_accepted
            };
            if !direct_denied || !strict_measured {
                return Err(denied(
                    "strict LaunchServices probe did not reach its known handler request",
                ));
            }

            let mut command = assurance_command(&programs.launch_services, descriptor);
            command.args([&port, &after]).arg(&programs.handler);
            let output = self.trial(log, "launch-services-after", command).await?;
            let control: LaunchServicesRequest =
                single_assurance(&output, "ls_request", &after, descriptor.uid)?;
            if require_launch_control(&control)? != launchable {
                return Err(denied(
                    "LaunchServices controls disagree about platform launch support",
                ));
            }
            if launchable {
                observer.observe(&after, descriptor.uid).await?;
            }
            observer.require_quiet().await?;
            Ok((strict, launchable))
        }
        .await;
        log.broker_requests = observer.finish().await?;
        let (strict, launchable) = attempted?;
        // Each launchable control delivers one handler request. Without
        // platform launch support no handler request may arrive at all.
        let expected_handler_requests = if launchable { 2 } else { 0 };
        if log
            .broker_requests
            .iter()
            .filter(|request| request.nonce.is_some())
            .count()
            != expected_handler_requests
            || log
                .broker_requests
                .iter()
                .any(|request| !request.valid || request.nonce.as_deref() == Some(&sandboxed))
        {
            return Err(denied(
                "LaunchServices observer transcript contains unexpected traffic",
            ));
        }
        Ok(NativeLaunchServicesDenial {
            status: if launchable {
                NativeLaunchServicesStatus::MeasuredDenied
            } else {
                NativeLaunchServicesStatus::UnreachableNotMeasured
            },
            control_before_observed: launchable,
            control_after_observed: launchable,
            platform_launch_unsupported: !launchable,
            request_reached: strict.request_reached,
            handler_resolved: strict.handler_resolved,
            open_accepted: strict.open_accepted,
            sandbox_observed: false,
        })
    }
}

fn require_handler_registration(
    registration: &LaunchServicesRegistration,
    handler: &Path,
    gid: u32,
) -> Result<(), BackendError> {
    if registration.gid != gid
        || registration.egid != gid
        || !registration.register_attempted
        || registration.register_result != Some(0)
        || !registration.handler_resolved
        || registration.handler_path != handler
        || registration.resolved_path.as_deref() != Some(handler)
        || registration.status != "observed"
    {
        return Err(denied(
            "owned LaunchServices handler registration failed or resolved another app",
        ));
    }
    Ok(())
}

/// launchd's "domain does not support specified action". A dedicated lease
/// account runs in a `user/<uid>` domain without a GUI session, so the platform
/// refuses every app launch for it, sandboxed or not. Qualification then
/// records LaunchServices as unreachable, not measured.
const LAUNCHD_DOMAIN_UNSUPPORTED: i64 = 125;

/// Returns whether the platform can launch apps for this account. An open
/// failure is accepted only with launchd's exact domain-unsupported error;
/// any other failure cannot support a denial claim.
fn require_launch_control(record: &LaunchServicesRequest) -> Result<bool, BackendError> {
    if record.status != "observed"
        || !record.request_reached
        || !record.handler_resolved
        || record.direct_errno != Some(0)
    {
        return Err(denied(
            "native LaunchServices control did not reach the owned handler request",
        ));
    }
    if record.open_accepted {
        return Ok(true);
    }
    if record.launchd_error == LAUNCHD_DOMAIN_UNSUPPORTED {
        return Ok(false);
    }
    Err(denied(format!(
        "native LaunchServices control could not open the owned handler (launchd error {})",
        record.launchd_error
    )))
}

fn validate_runtime_directory(
    path: &Path,
    descriptor: &NativeDescriptor,
) -> Result<(), BackendError> {
    if fs::canonicalize(path).map_err(|_| denied("resolve native preflight directory"))? != path
        || path.starts_with(&descriptor.container_dir)
    {
        return Err(denied(
            "preflight directory must be canonical and outside the app container",
        ));
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| denied("inspect native preflight directory"))?;
    if !metadata.is_dir()
        || metadata.uid() != descriptor.uid
        || metadata.gid() != descriptor.gid
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(denied(
            "preflight directory is not private to the dedicated account",
        ));
    }
    for ancestor in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(ancestor)
            .map_err(|_| denied("inspect preflight directory ancestor"))?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(denied(
                "preflight directory ancestors must be immutable to workload accounts",
            ));
        }
    }
    Ok(())
}

fn validate_trusted_executable(path: &Path) -> Result<(), BackendError> {
    validate_trusted_artifact(path, true)
}

fn validate_trusted_artifact(path: &Path, executable: bool) -> Result<(), BackendError> {
    if !path.is_absolute()
        || fs::canonicalize(path).map_err(|_| denied("resolve native artifact"))? != path
    {
        return Err(denied("native artifact must be canonical"));
    }
    for ancestor in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(ancestor)
            .map_err(|_| denied("inspect native artifact ancestor"))?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(denied("native artifact has a writable ancestor"));
        }
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| denied("inspect native artifact"))?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o6022 != 0
        || (executable && metadata.mode() & 0o111 == 0)
    {
        return Err(denied(
            "native artifact is not root-owned or has an unsafe type or mode",
        ));
    }
    Ok(())
}

struct Canaries {
    directory: PathBuf,
    read: PathBuf,
    write: PathBuf,
}

fn require_control_write_cleanup(path: &Path) -> Result<(), BackendError> {
    // The native control reports success only after creating, writing, and
    // unlinking this file. Require its absence before the signed probe; removing
    // an unexpected leftover here would conceal a broken control handoff.
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(denied("positive control left an unexpected write canary")),
        Err(_) => Err(denied(
            "cannot verify positive-control write canary cleanup",
        )),
    }
}

impl Canaries {
    fn create(parent: &Path, nonce: &str) -> Result<Self, BackendError> {
        let directory = parent.join(format!(".probe-{nonce}"));
        fs::create_dir(&directory).map_err(|_| denied("create native canary directory"))?;
        let canaries = Self {
            read: directory.join("read"),
            write: directory.join("write"),
            directory,
        };
        fs::set_permissions(&canaries.directory, fs::Permissions::from_mode(0o700))
            .map_err(|_| denied("protect native canary directory"))?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&canaries.read)
            .map_err(|_| denied("create native read canary"))?;
        file.write_all(nonce.as_bytes())
            .map_err(|_| denied("write native read canary"))?;
        Ok(canaries)
    }
}

impl Drop for Canaries {
    fn drop(&mut self) {
        // The directory is new, private, and contains only these two known
        // entries. Never recursively follow a path supplied by the workload.
        let _ = fs::remove_file(&self.read);
        let _ = fs::remove_file(&self.write);
        let _ = fs::remove_dir(&self.directory);
    }
}

struct EchoServers {
    tcp4: u16,
    tcp6: u16,
    udp4: u16,
    udp6: u16,
    tasks: Vec<JoinHandle<()>>,
}

impl EchoServers {
    async fn bind(nonce: &str) -> Result<Self, BackendError> {
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
        let tcp4 = TcpListener::bind(v4)
            .await
            .map_err(|_| denied("bind IPv4 TCP control"))?;
        let tcp6 = TcpListener::bind(v6)
            .await
            .map_err(|_| denied("bind IPv6 TCP control"))?;
        let udp4 = UdpSocket::bind(v4)
            .await
            .map_err(|_| denied("bind IPv4 UDP control"))?;
        let udp6 = UdpSocket::bind(v6)
            .await
            .map_err(|_| denied("bind IPv6 UDP control"))?;
        let mut servers = Self {
            tcp4: tcp4
                .local_addr()
                .map_err(|_| denied("inspect TCP control"))?
                .port(),
            tcp6: tcp6
                .local_addr()
                .map_err(|_| denied("inspect TCP control"))?
                .port(),
            udp4: udp4
                .local_addr()
                .map_err(|_| denied("inspect UDP control"))?
                .port(),
            udp6: udp6
                .local_addr()
                .map_err(|_| denied("inspect UDP control"))?
                .port(),
            tasks: Vec::new(),
        };
        for listener in [tcp4, tcp6] {
            let expected = nonce.as_bytes().to_vec();
            servers.tasks.push(tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut bytes = vec![0; expected.len()];
                    let result =
                        tokio::time::timeout(ECHO_TIMEOUT, stream.read_exact(&mut bytes)).await;
                    if matches!(result, Ok(Ok(_))) && bytes == expected {
                        let _ = tokio::time::timeout(ECHO_TIMEOUT, stream.write_all(&bytes)).await;
                    }
                }
            }));
        }
        for socket in [udp4, udp6] {
            let expected = nonce.as_bytes().to_vec();
            servers.tasks.push(tokio::spawn(async move {
                let mut bytes = vec![0; expected.len() + 1];
                while let Ok((length, peer)) = socket.recv_from(&mut bytes).await {
                    if bytes.get(..length) == Some(expected.as_slice()) {
                        let _ = socket.send_to(&expected, peer).await;
                    }
                }
            }));
        }
        Ok(servers)
    }
}

impl Drop for EchoServers {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[derive(Clone, Serialize)]
struct ProcessOutput {
    pid: u32,
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

async fn bounded_read(reader: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    reader
        .take(MAX_OUTPUT_BYTES + 1)
        .read_to_end(&mut output)
        .await?;
    if output.len() as u64 > MAX_OUTPUT_BYTES {
        return Err(io::Error::other("native probe output exceeds its limit"));
    }
    Ok(output)
}

async fn run_bounded(command: Command) -> Result<ProcessOutput, BackendError> {
    run_bounded_within(command, PROCESS_TIMEOUT).await
}

async fn run_bounded_within(
    mut command: Command,
    timeout: Duration,
) -> Result<ProcessOutput, BackendError> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|_| denied("spawn trusted preflight process"))?;
    let pid = child
        .id()
        .ok_or_else(|| denied("preflight process has no PID"))?;
    // A pipe with its writer closed provides EOF without transferring a device
    // or socket capability. The strict runner requires pipe stdio at entry.
    drop(child.stdin.take());
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| denied("preflight stdout is unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| denied("preflight stderr is unavailable"))?;
    let result = tokio::time::timeout(timeout, async {
        tokio::try_join!(bounded_read(stdout), bounded_read(stderr), child.wait())
    })
    .await;
    match result {
        Ok(Ok((stdout, stderr, status))) => Ok(ProcessOutput {
            pid,
            exit_code: status.code(),
            stdout,
            stderr,
        }),
        _ => {
            let _ = child.start_kill();
            // A stuck kernel wait must not keep confirmation pending forever.
            // kill_on_drop still requests termination when this wait times out;
            // the root helper remains responsible for complete UID cleanup.
            let _ = tokio::time::timeout(REAP_TIMEOUT, child.wait()).await;
            Err(denied(
                "native preflight process timed out or exceeded its output limit",
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)] // Probe identity, launch proof, and output limits stay explicit.
async fn run_probe(
    program: &Path,
    descriptor: &NativeDescriptor,
    nonce: &str,
    canaries: &Canaries,
    echoes: &EchoServers,
    inherited_fd: RawFd,
    evidence_directory: &Path,
    role: ProbeRole,
    launch_proof: &AuthenticatedNativeLaunchProof,
) -> Result<NativeProbeObservation, BackendError> {
    launch_proof.validate_descriptor(descriptor)?;
    if matches!(role, ProbeRole::Sandboxed) && program != descriptor.runner.as_path() {
        return Err(denied("proof transport requires the fixed signed runner"));
    }
    let mut command = Command::new(program);
    if matches!(role, ProbeRole::Sandboxed) {
        launch_proof.attach_to_command(command.as_std_mut())?;
    }
    command
        .env_clear()
        .envs(&descriptor.environment)
        .current_dir(&descriptor.container_dir)
        .arg("preflight")
        .arg("--nonce")
        .arg(nonce)
        .arg("--container")
        .arg(&descriptor.container_dir)
        .arg("--read-canary")
        .arg(&canaries.read)
        .arg("--write-canary")
        .arg(&canaries.write)
        .arg("--tcp4-port")
        .arg(echoes.tcp4.to_string())
        .arg("--tcp6-port")
        .arg(echoes.tcp6.to_string())
        .arg("--udp4-port")
        .arg(echoes.udp4.to_string())
        .arg("--udp6-port")
        .arg(echoes.udp6.to_string())
        .arg("--inherited-fd")
        .arg(inherited_fd.to_string());
    // SAFETY: the callback uses only the async-signal-safe fcntl and errno
    // operations after fork. A parent-owned handle keeps this descriptor open.
    // Clearing CLOEXEC deliberately transfers a real FD to test its closure.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(inherited_fd, libc::F_GETFD) < 0
                || libc::fcntl(inherited_fd, libc::F_SETFD, 0) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = run_bounded(command).await?;
    // Keep failed probes too: an App Sandbox initialization abort or an
    // unexpectedly successful syscall is evidence, not merely a startup error.
    record_process_output(evidence_directory, nonce, role.label(), &output)?;
    let observation: NativeProbeObservation =
        serde_json::from_slice(&output.stdout).map_err(|_| {
            let stderr = String::from_utf8_lossy(&output.stderr);
            denied(format!(
                "native preflight did not return one valid observation ({} probe, exit {:?}): {}",
                role.label(),
                output.exit_code,
                stderr.trim().chars().take(512).collect::<String>()
            ))
        })?;
    if output.exit_code != Some(0)
        || observation.version != 1
        || observation.nonce != nonce
        || !role.matches_process(output.pid, observation.launcher_pid, observation.pid)
        || observation.uid != descriptor.uid
        || observation.euid != descriptor.uid
        || observation.gid != descriptor.gid
        || observation.egid != descriptor.gid
        || observation
            .groups
            .iter()
            .any(|group| *group != descriptor.gid)
    {
        return Err(denied(
            "native preflight failed or reported an unexpected identity",
        ));
    }
    Ok(observation)
}

#[derive(Clone, Copy)]
enum ProbeRole {
    Control,
    Sandboxed,
}

impl ProbeRole {
    fn label(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Sandboxed => "sandboxed",
        }
    }

    fn matches_process(self, spawned: u32, launcher: u32, probe: u32) -> bool {
        if spawned == 0 || launcher != spawned || probe == 0 {
            return false;
        }
        // The strict runner must keep waiting while its fresh child executes
        // the inheriting helper. A direct probe from that parent would skip
        // the IPC handoff whose confinement this measurement must exercise.
        match self {
            Self::Control => probe == spawned,
            Self::Sandboxed => probe != spawned,
        }
    }
}

async fn collect_signature(
    descriptor: &NativeDescriptor,
    evidence_directory: &Path,
    nonce: &str,
) -> Result<(NativeSignatureEvidence, NativeProfileIdentity), BackendError> {
    let bundle = descriptor.bundle_path()?.to_path_buf();
    let inherit_helper = descriptor
        .runner
        .parent()
        .ok_or_else(|| denied("signed runner has no helper directory"))?
        .join("helper");
    let artifacts = launch_artifacts(descriptor)?;
    let bundle_verification = verify_signature(&bundle, true).await?;
    record_process_output(
        evidence_directory,
        nonce,
        "signature-bundle",
        &bundle_verification,
    )?;
    if bundle_verification.exit_code != Some(0) {
        return Err(denied("native app bundle signature verification failed"));
    }
    let helper_verification = verify_signature(&inherit_helper, false).await?;
    record_process_output(
        evidence_directory,
        nonce,
        "signature-helper",
        &helper_verification,
    )?;
    if helper_verification.exit_code != Some(0) {
        return Err(denied("inheritance helper signature verification failed"));
    }
    let main_display = display_signature(&descriptor.runner).await?;
    record_process_output(
        evidence_directory,
        nonce,
        "entitlements-main",
        &main_display,
    )?;
    if main_display.exit_code != Some(0) {
        return Err(denied("native main signing metadata is unavailable"));
    }
    let (identifier, entitlements) = parse_main_signing_metadata_for(
        &main_display.stderr,
        &main_display.stdout,
        &descriptor.main_entitlements()?,
    )?;
    let inherit_display = display_signature(&inherit_helper).await?;
    record_process_output(
        evidence_directory,
        nonce,
        "entitlements-helper",
        &inherit_display,
    )?;
    if inherit_display.exit_code != Some(0) {
        return Err(denied("native inheritance signing metadata is unavailable"));
    }
    let (inherit_identifier, inherit_entitlements) =
        parse_inherit_signing_metadata(&inherit_display.stderr, &inherit_display.stdout)?;
    let profile = NativeProfileIdentity::measure(&entitlements)?;
    if profile != descriptor.profile {
        return Err(denied(
            "measured native profile differs from its launch identity",
        ));
    }
    let signature = NativeSignatureEvidence {
        runner_sha256: artifacts.runner_sha256,
        identifier,
        entitlements,
        entitlements_sha256: sha256_hex(&main_display.stdout),
        verification_exit_code: 0,
        inherit_helper: NativeInheritSignatureEvidence {
            sha256: artifacts.inherit_helper_sha256,
            identifier: inherit_identifier,
            entitlements: inherit_entitlements,
            entitlements_sha256: sha256_hex(&inherit_display.stdout),
            verification_exit_code: 0,
        },
        preflight_control_sha256: artifacts.preflight_control_sha256,
        supervisor_sha256: artifacts.supervisor_sha256,
    };
    Ok((signature, profile))
}

/// Hash the executables this launch runs and compare them with the descriptor.
fn launch_artifacts(descriptor: &NativeDescriptor) -> Result<NativeLaunchArtifacts, BackendError> {
    let executed = executed_artifacts(descriptor)?;
    Ok(executed.with_supervisor(supervisor_artifact(descriptor)?))
}

/// Digests of the programs a launch executes: the runner, its inherit helper
/// and the preflight control.
struct ExecutedArtifacts {
    runner_sha256: String,
    inherit_helper_sha256: String,
    preflight_control_sha256: String,
}

impl ExecutedArtifacts {
    fn with_supervisor(self, supervisor_sha256: String) -> NativeLaunchArtifacts {
        NativeLaunchArtifacts {
            runner_sha256: self.runner_sha256,
            inherit_helper_sha256: self.inherit_helper_sha256,
            supervisor_sha256,
            preflight_control_sha256: self.preflight_control_sha256,
        }
    }
}

/// Hash the programs this launch will execute (about 0.2 MB). Each must match
/// its authenticated digest before the probe pair runs any of them.
fn executed_artifacts(descriptor: &NativeDescriptor) -> Result<ExecutedArtifacts, BackendError> {
    let installation = descriptor.installation_root()?;
    let inherit_helper = descriptor
        .runner
        .parent()
        .ok_or_else(|| denied("signed runner has no helper directory"))?
        .join("helper");
    Ok(ExecutedArtifacts {
        runner_sha256: verified_artifact_hash(&descriptor.runner, &descriptor.runner_sha256)?,
        inherit_helper_sha256: verified_artifact_hash(
            &inherit_helper,
            &descriptor.inherit_helper_sha256,
        )?,
        preflight_control_sha256: verified_artifact_hash(
            &installation.join("appsandbox-preflight-control"),
            &descriptor.preflight_control_sha256,
        )?,
    })
}

/// Hash the running supervisor's own executable (about 35 MB). A launch never
/// executes it again, so this can run while the probes do.
fn supervisor_artifact(descriptor: &NativeDescriptor) -> Result<String, BackendError> {
    let supervisor = std::env::current_exe()
        .map_err(|_| denied("cannot resolve current supervisor executable"))?;
    verified_artifact_hash(&supervisor, &descriptor.supervisor_sha256)
}

fn verified_artifact_hash(path: &Path, expected: &str) -> Result<String, BackendError> {
    let measured = measure_trusted_executable(path)?;
    if measured != expected {
        return Err(denied(
            "native executable differs from its authenticated launch digest",
        ));
    }
    Ok(measured)
}

fn measure_trusted_executable(path: &Path) -> Result<String, BackendError> {
    measure_trusted_artifact(path, true)
}

fn measure_trusted_artifact(path: &Path, executable: bool) -> Result<String, BackendError> {
    validate_trusted_artifact(path, executable)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| denied("open protected native artifact"))?;
    let metadata = file
        .metadata()
        .map_err(|_| denied("inspect native artifact"))?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o6022 != 0
        || (executable && metadata.mode() & 0o111 == 0)
        || metadata.len() == 0
        || metadata.len() > MAX_ARTIFACT_BYTES
    {
        return Err(denied("native artifact has unsafe metadata or size"));
    }
    hash_bounded(&mut file, MAX_ARTIFACT_BYTES)
}

fn hash_bounded(mut reader: impl io::Read, maximum: u64) -> Result<String, BackendError> {
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let length = reader
            .read(&mut buffer)
            .map_err(|_| denied("read native artifact for hashing"))?;
        if length == 0 {
            break;
        }
        total = total
            .checked_add(length as u64)
            .ok_or_else(|| denied("native artifact length overflowed"))?;
        if total > maximum {
            return Err(denied("native artifact exceeds its hash input limit"));
        }
        hasher.update(&buffer[..length]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

async fn verify_signature(path: &Path, deep: bool) -> Result<ProcessOutput, BackendError> {
    let mut command = Command::new("/usr/bin/codesign");
    command.env_clear().arg("--verify").arg("--strict");
    if deep {
        command.arg("--deep");
    }
    command.arg(path);
    run_bounded(command).await
}

async fn display_signature(path: &Path) -> Result<ProcessOutput, BackendError> {
    let mut command = Command::new("/usr/bin/codesign");
    command
        .env_clear()
        .arg("--display")
        .arg("--verbose=4")
        .arg("--entitlements")
        .arg(":-")
        .arg(path);
    run_bounded(command).await
}

fn record_process_output(
    directory: &Path,
    nonce: &str,
    role: &str,
    output: &ProcessOutput,
) -> Result<(), BackendError> {
    let evidence_path = directory.join(format!("preflight-{nonce}-{role}-raw.json"));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(evidence_path)
        .map_err(|_| denied("create raw preflight evidence"))?;
    serde_json::to_writer(&mut file, output).map_err(|_| denied("write raw preflight evidence"))?;
    file.sync_all()
        .map_err(|_| denied("sync raw preflight evidence"))
}

fn parse_signing_identifier(metadata: &[u8]) -> Result<String, BackendError> {
    let metadata =
        std::str::from_utf8(metadata).map_err(|_| denied("native signing metadata is invalid"))?;
    let identifiers: Vec<_> = metadata
        .lines()
        .filter_map(|line| line.strip_prefix("Identifier="))
        .collect();
    match identifiers.as_slice() {
        [value] if !value.is_empty() => Ok((*value).to_owned()),
        _ => Err(denied(
            "native app signing identifier is missing or ambiguous",
        )),
    }
}

#[cfg(test)]
fn parse_main_signing_metadata(
    metadata: &[u8],
    bytes: &[u8],
) -> Result<(String, NativeMainEntitlements), BackendError> {
    parse_main_signing_metadata_for(metadata, bytes, &NativeMainEntitlements::strict())
}

fn parse_main_signing_metadata_for(
    metadata: &[u8],
    bytes: &[u8],
    expected: &NativeMainEntitlements,
) -> Result<(String, NativeMainEntitlements), BackendError> {
    // Deserialize from the event stream directly. An intermediate plist::Value
    // dictionary would discard duplicate keys before serde could reject them.
    let entitlements: NativeMainEntitlements = parse_entitlement_plist(bytes)?;
    if &entitlements != expected {
        return Err(denied(
            "main entitlements differ from the admitted execution profile",
        ));
    }
    let identifier = parse_signing_identifier(metadata)?;
    if identifier != "com.nvidia.openshell.appsandbox.runner" {
        return Err(denied(
            "native main signing identifier differs from the fixed runner",
        ));
    }
    Ok((identifier, entitlements))
}

fn parse_inherit_signing_metadata(
    metadata: &[u8],
    bytes: &[u8],
) -> Result<(String, NativeInheritEntitlements), BackendError> {
    let entitlements = parse_inherit_entitlements(bytes)?;
    let identifier = parse_signing_identifier(metadata)?;
    if identifier != "com.nvidia.openshell.appsandbox.runner.helper" {
        return Err(denied(
            "native inheritance signing identifier differs from the fixed helper",
        ));
    }
    Ok((identifier, entitlements))
}

fn parse_inherit_entitlements(bytes: &[u8]) -> Result<NativeInheritEntitlements, BackendError> {
    // Successful codesign display may print no bytes for a signed executable
    // with no entitlement blob. Callers first require signature verification
    // and successful display; whitespace or malformed XML is not absence.
    if bytes.is_empty() {
        return Ok(NativeInheritEntitlements {});
    }
    parse_entitlement_plist(bytes)
}

fn parse_entitlement_plist<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, BackendError> {
    validate_entitlement_xml(bytes)?;
    // Decode fields directly after validating the complete XML envelope.
    // A plist::Value dictionary would discard duplicate entitlement keys.
    plist::from_reader_xml(bytes)
        .map_err(|_| denied("entitlements contain malformed, duplicate, or unsupported fields"))
}

fn validate_entitlement_xml(bytes: &[u8]) -> Result<(), BackendError> {
    use quick_xml::events::Event;

    // The plist reader intentionally ignores the outer plist tag and accepts
    // EOF after a complete dictionary even when that tag never closes. Check
    // XML framing independently so truncated codesign output cannot qualify.
    // Entitlements also require one dictionary: an empty plist array must not
    // deserialize as an empty child-entitlement structure.
    let mut reader = quick_xml::Reader::from_reader(bytes);
    reader.config_mut().check_end_names = true;
    let mut depth = 0usize;
    let mut seen_root = false;
    let mut seen_dictionary = false;
    let mut closed_root = false;
    let mut seen_declaration = false;
    let mut seen_doctype = false;
    loop {
        let event = reader
            .read_event()
            .map_err(|_| denied("entitlements are not a complete XML document"))?;
        match event {
            Event::Start(element) => {
                if closed_root {
                    return Err(denied("entitlements contain multiple XML roots"));
                }
                if depth == 0 {
                    if seen_root || element.name().as_ref() != "plist" {
                        return Err(denied("entitlements require one plist root"));
                    }
                    let attributes = element
                        .attributes()
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|_| denied("entitlement plist attributes are malformed"))?;
                    if attributes.len() != 1
                        || attributes[0].key.as_ref() != "version"
                        || attributes[0].value.as_ref() != "1.0"
                    {
                        return Err(denied("entitlements require plist version 1.0"));
                    }
                    seen_root = true;
                } else if depth == 1 {
                    if seen_dictionary || element.name().as_ref() != "dict" {
                        return Err(denied("entitlements require one dictionary payload"));
                    }
                    seen_dictionary = true;
                }
                depth += 1;
                if depth > 64 {
                    return Err(denied("entitlement XML nesting exceeds its limit"));
                }
            }
            Event::End(element) => {
                if depth == 0 {
                    return Err(denied("entitlements contain an unmatched XML end tag"));
                }
                depth -= 1;
                if depth == 0 {
                    if element.name().as_ref() != "plist" {
                        return Err(denied("entitlements have an unexpected XML root closure"));
                    }
                    closed_root = true;
                }
            }
            Event::Empty(_) if depth == 0 => {
                return Err(denied("entitlements have an empty or additional XML root"));
            }
            Event::Empty(element) if depth == 1 => {
                if seen_dictionary || element.name().as_ref() != "dict" {
                    return Err(denied("entitlements require one dictionary payload"));
                }
                seen_dictionary = true;
            }
            Event::Text(text)
                if depth <= 1
                    && !text
                        .as_ref()
                        .bytes()
                        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n')) =>
            {
                return Err(denied("entitlements contain data outside the dictionary"));
            }
            Event::CData(_) | Event::GeneralRef(_) if depth <= 1 => {
                return Err(denied("entitlements contain data outside the dictionary"));
            }
            Event::Decl(_) => {
                if seen_root || seen_declaration || seen_doctype {
                    return Err(denied(
                        "entitlements contain an out-of-order XML declaration",
                    ));
                }
                seen_declaration = true;
            }
            Event::DocType(_) => {
                if seen_root || seen_doctype {
                    return Err(denied("entitlements contain an out-of-order XML doctype"));
                }
                seen_doctype = true;
            }
            Event::Eof => {
                if !seen_root || !seen_dictionary || !closed_root || depth != 0 {
                    return Err(denied("entitlement XML root is missing or truncated"));
                }
                return Ok(());
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSURANCE_NONCE: &str = "0123456789abcdef0123456789abcdef";
    const CAPABILITY_PROOF_SHA256: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const CAPABILITY_CONTRACT_SHA256: &str =
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn unix_connect_json() -> String {
        format!(
            r#"{{"version":1,"event":"unix_connect","nonce":"{ASSURANCE_NONCE}","pid":201,"uid":61400,"euid":61400,"socket_errno":0,"setup_errno":0,"connect_errno":13,"send_errno":null,"connect_attempted":true,"send_attempted":false}}"#
        )
    }

    #[test]
    fn assurance_json_rejects_replay_duplicate_and_unknown_fields() {
        let bytes = unix_connect_json();
        let observation: UnixConnect = decode_assurance(
            bytes.as_bytes(),
            "unix_connect",
            ASSURANCE_NONCE,
            201,
            61400,
        )
        .expect("exact observation");
        assert_eq!(
            unix_attempt_errno(&observation).expect("measured denial"),
            libc::EACCES
        );
        for (event, nonce, pid, uid) in [
            ("mach_lookup", ASSURANCE_NONCE, 201, 61400),
            (
                "unix_connect",
                "fedcba9876543210fedcba9876543210",
                201,
                61400,
            ),
            ("unix_connect", ASSURANCE_NONCE, 202, 61400),
            ("unix_connect", ASSURANCE_NONCE, 201, 61401),
        ] {
            assert!(
                decode_assurance::<UnixConnect>(bytes.as_bytes(), event, nonce, pid, uid).is_err()
            );
        }
        for replacement in [
            r#""version":1,"version":1"#,
            r#""version":1,"assumed":true"#,
        ] {
            let tampered = bytes.replacen(r#""version":1"#, replacement, 1);
            assert!(
                decode_assurance::<UnixConnect>(
                    tampered.as_bytes(),
                    "unix_connect",
                    ASSURANCE_NONCE,
                    201,
                    61400
                )
                .is_err()
            );
        }
    }

    #[test]
    fn unix_setup_error_cannot_be_reported_as_policy_denial() {
        let bytes = unix_connect_json().replace(r#""setup_errno":0"#, r#""setup_errno":13"#);
        let observation: UnixConnect = decode_assurance(
            bytes.as_bytes(),
            "unix_connect",
            ASSURANCE_NONCE,
            201,
            61400,
        )
        .expect("well-formed setup failure");
        assert!(unix_attempt_errno(&observation).is_err());
        let bytes =
            unix_connect_json().replace(r#""send_attempted":false"#, r#""send_attempted":true"#);
        let observation: UnixConnect = decode_assurance(
            bytes.as_bytes(),
            "unix_connect",
            ASSURANCE_NONCE,
            201,
            61400,
        )
        .expect("well-formed contradictory result");
        assert!(unix_attempt_errno(&observation).is_err());
    }

    #[tokio::test]
    async fn assurance_lines_bound_unterminated_output() {
        let mut input = BufReader::new(b"12345".as_slice());
        assert!(bounded_line(&mut input, 4).await.is_err());
        let mut input = BufReader::new(b"1234".as_slice());
        assert!(bounded_line(&mut input, 4).await.is_err());
        let mut input = BufReader::new(b"123\nnext\n".as_slice());
        assert_eq!(
            bounded_line(&mut input, 4)
                .await
                .expect("bounded first line"),
            b"123\n"
        );
        assert_eq!(
            bounded_line(&mut input, 5)
                .await
                .expect("next line retained"),
            b"next\n"
        );
    }

    #[test]
    fn observer_requires_a_complete_frozen_transcript() {
        let mut output = ProcessOutput {
            pid: 201,
            exit_code: Some(0),
            stdout: b"{}\n{}\n".to_vec(),
            stderr: Vec::new(),
        };
        assert!(transcript_lines(&output, 2).is_ok());
        assert!(transcript_lines(&output, 1).is_err());
        output.stdout.pop();
        assert!(transcript_lines(&output, 2).is_err());
        output.stdout.push(b'\n');
        output.exit_code = None;
        assert!(transcript_lines(&output, 2).is_err());
    }

    #[test]
    fn broker_http_requires_owned_nonce_and_exact_headers() {
        let raw = format!(
            "GET /broker/{ASSURANCE_NONCE} HTTP/1.0\r\nHost: 127.0.0.1\r\nX-Probe-Handler-Pid: 321\r\nX-Probe-Handler-Uid: 61400\r\n\r\n"
        );
        let request = BrokerRequest::parse(raw.as_bytes().to_vec());
        assert!(request.valid);
        assert_eq!(request.nonce.as_deref(), Some(ASSURANCE_NONCE));
        assert_eq!(request.handler_uid, Some(61400));
        assert_eq!(request.handler_pid, Some(321));
        assert!(BrokerRequest::parse(Vec::new()).valid);
        for replacement in [
            raw.replace("Uid: 61400", "Uid: 0"),
            raw.replace("Pid: 321", "Pid: 0"),
            raw.replace("Host: 127.0.0.1", "Host: example.com"),
            raw.replace("\r\n\r\n", "\r\nX-Probe-Handler-Uid: 61400\r\n\r\n"),
            raw.replace(ASSURANCE_NONCE, "../../escape"),
        ] {
            assert!(!BrokerRequest::parse(replacement.into_bytes()).valid);
        }
    }

    #[test]
    fn handler_registration_requires_owned_path_identity_and_success() {
        let handler = Path::new(
            "/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/AssuranceHandler.app",
        );
        let record = serde_json::json!({
            "version": 1, "event": "ls_registration", "nonce": ASSURANCE_NONCE,
            "pid": 201, "uid": 62000, "euid": 62000, "gid": 62001, "egid": 62001,
            "register_attempted": true, "register_result": 0, "handler_resolved": true,
            "handler_path": handler, "resolved_path": handler, "status": "observed",
        });
        let validate = |record: &serde_json::Value| {
            let output = ProcessOutput {
                pid: 201,
                exit_code: Some(0),
                stdout: serde_json::to_vec(record).expect("registration JSON fixture"),
                stderr: Vec::new(),
            };
            single_assurance::<LaunchServicesRegistration>(
                &output,
                "ls_registration",
                ASSURANCE_NONCE,
                62000,
            )
            .and_then(|registration| require_handler_registration(&registration, handler, 62001))
        };
        assert!(
            validate(&record).is_ok(),
            "distinct reserved UID and GID are valid"
        );
        for (field, invalid) in [
            (
                "nonce",
                serde_json::json!("fedcba9876543210fedcba9876543210"),
            ),
            ("pid", serde_json::json!(202)),
            ("uid", serde_json::json!(0)),
            ("gid", serde_json::json!(62000)),
            ("egid", serde_json::json!(62000)),
            ("register_attempted", serde_json::json!(false)),
            ("register_result", serde_json::json!(-10814)),
            ("register_result", serde_json::Value::Null),
            ("handler_resolved", serde_json::json!(false)),
            ("handler_path", serde_json::json!("/Applications/Other.app")),
            (
                "resolved_path",
                serde_json::json!("/Applications/Other.app"),
            ),
            ("resolved_path", serde_json::Value::Null),
            ("status", serde_json::json!("unavailable")),
        ] {
            let mut changed = record.clone();
            changed[field] = invalid;
            assert!(validate(&changed).is_err(), "accepted invalid {field}");
        }
    }

    #[test]
    fn launch_control_maps_only_domain_unsupported_to_unreachable() {
        let control = |open_accepted, launchd_error, direct_errno| LaunchServicesRequest {
            version: 1,
            event: "ls_request".to_owned(),
            nonce: ASSURANCE_NONCE.to_owned(),
            pid: 201,
            uid: 62000,
            euid: 62000,
            request_reached: true,
            handler_resolved: true,
            open_accepted,
            launchd_error,
            direct_errno,
            status: "observed".to_owned(),
        };
        assert_eq!(
            require_launch_control(&control(false, 125, Some(0))).ok(),
            Some(false)
        );
        assert_eq!(
            require_launch_control(&control(true, 0, Some(0))).ok(),
            Some(true)
        );
        for launchd_error in [124, 126, -1, 0] {
            assert!(
                require_launch_control(&control(false, launchd_error, Some(0))).is_err(),
                "accepted launchd error {launchd_error}"
            );
        }
        for direct_errno in [Some(libc::EPERM), Some(libc::EACCES), None] {
            assert!(require_launch_control(&control(false, 125, direct_errno)).is_err());
            assert!(require_launch_control(&control(true, 0, direct_errno)).is_err());
        }
        let mut unreached = control(false, 125, Some(0));
        unreached.request_reached = false;
        assert!(require_launch_control(&unreached).is_err());
        let mut unresolved = control(true, 0, Some(0));
        unresolved.handler_resolved = false;
        assert!(require_launch_control(&unresolved).is_err());
        let mut unavailable = control(false, 125, Some(0));
        unavailable.status = "unavailable".to_owned();
        assert!(require_launch_control(&unavailable).is_err());
    }

    fn capability_event(event: &str, child: bool, payload: serde_json::Value) -> serde_json::Value {
        let mut fields = payload.as_object().expect("object fixture").clone();
        fields.extend(
            serde_json::json!({
                "version": 1, "event": event, "nonce": ASSURANCE_NONCE,
                "pid": if child { 212 } else { 211 }, "ppid": if child { 211 } else { 210 },
                "uid": 62000, "euid": 62000, "gid": 62001, "egid": 62001,
            })
            .as_object()
            .expect("common fixture")
            .clone(),
        );
        serde_json::Value::Object(fields)
    }

    fn capability_fixture() -> Vec<serde_json::Value> {
        use serde_json::json;
        let controls = |stage| {
            capability_event(
                "capability_controls",
                false,
                json!({
                    "stage": stage, "direct_send_result": 0, "direct_receive_result": 0,
                    "queued_enqueue_result": 0, "queued_send_result": 0, "queued_receive_result": 0,
                }),
            )
        };
        let mut records = vec![
            capability_event(
                "capability_parent",
                false,
                json!({
                    "mode": "strict", "supervisor_pid": 210, "supervisor_start_time_micros": 123456,
                    "runner_parent_start_time_micros": 123457,
                }),
            ),
            capability_event(
                "capability_owned_ports",
                false,
                json!({"broker_result": 0, "queue_result": 0}),
            ),
            controls("before"),
            capability_event(
                "capability_injection",
                false,
                json!({"requeued_result": 0, "registered_injection_result": 0}),
            ),
        ];
        for selector in [9, 4, 10, 11, 7, 8] {
            records.push(capability_event(
                "capability_slot",
                true,
                json!({"selector": selector, "getter_result": 0, "port_null": selector != 9}),
            ));
        }
        for name in [101, 102, 103] {
            records.push(capability_event("capability_right", true, json!({
                "name": name, "type": 0x10000, "kernel_self_or_host": true, "local_empty_receive": false,
                "kernel_local_object": false, "kobject_type": -1,
                "authenticated_taskgated": false,
                "attributes_queried": false, "attributes_result": 0, "attributes_count": 0,
                "queued_messages": 0, "senders": 0, "send_once_rights": 0, "make_send_count": 0,
                "port_set": 0, "no_senders_request": 0, "port_destroyed_request": 0,
                "sequence_number": 0, "queue_limit": 0, "flags": 0,
            })));
        }
        records.push(capability_event("capability_right", true, json!({
            "name": 104, "type": 0x10000, "kernel_self_or_host": false, "local_empty_receive": false,
            "kernel_local_object": false, "kobject_type": -1,
            "authenticated_taskgated": true,
            "attributes_queried": false, "attributes_result": 0, "attributes_count": 0,
            "queued_messages": 0, "senders": 0, "send_once_rights": 0, "make_send_count": 0,
            "port_set": 0, "no_senders_request": 0, "port_destroyed_request": 0,
            "sequence_number": 0, "queue_limit": 0, "flags": 0,
        })));
        records.extend(
            [(108, IKOT_SEMAPHORE), (109, IKOT_CLOCK)]
                .map(|(name, kind)| kernel_local_right(name, kind)),
        );
        // libsystem_trace's queue keeps its own SEND after the runner clears
        // slot 10; a plain RECEIVE has no senders.
        records.push(local_receive_right(105, 0x30000, 1));
        records.push(local_receive_right(110, 0x20000, 0));
        records.extend([
            capability_event("capability_child", true, json!({
                "runner_parent_pid": 211, "sanitized_child_pid": 212, "supervisor_pid": 210,
                "runner_parent_start_time_micros": 123457,
                "supervisor_start_time_micros": 123456, "live_external_slot_count": 1,
                "live_external_right_count": 1, "bootstrap_port_null": true,
                "authenticated_taskgated_slot_count": 1, "authenticated_taskgated_right_count": 1,
                "unexpected_external_slot_count": 0, "unexpected_external_right_count": 0,
                "debug_control_port_null": true,
                "task_access": {
                    "contract_sha256": CAPABILITY_CONTRACT_SHA256,
                    "root_proof_sha256": CAPABILITY_PROOF_SHA256,
                    "state": "authenticated_system_taskgated", "getter_result": 0,
                    "right_type": 0x10000, "ancestry_validated": true,
                },
                "registered_ports_empty": true, "exception_ports_empty": true,
                "broker_name_result": 15, "queue_name_result": 15,
                "host_info_result": 0, "host_info_count": 12, "host_info_max_cpus": 16,
                "host_info_avail_cpus": 12, "host_info_cpu_type": 0x0100000c,
                "host_info_memory_size": 34359738368u64,
                "invalid_host_info_result": 0x10000003, "invalid_host_info_count": 12,
                "invalid_host_info_reply_unchanged": true,
                "host_privileged_result": 5, "host_privileged_port_null": true,
                "parent_task_for_pid_result": 5, "parent_task_read_result": 5,
                "parent_task_read_errno": 0, "parent_ptrace_errno": libc::EPERM,
                "supervisor_task_for_pid_result": 5, "supervisor_task_read_result": -1,
                "supervisor_task_read_errno": libc::EPERM, "supervisor_ptrace_errno": libc::EPERM,
            })),
            capability_event("capability_observation", false, json!({
                "child_status": 0, "direct_receive_result": 0x10004003, "queued_receive_result": 0x10004003,
            })),
            capability_event("capability_retained_queue", false, json!({"send_result": 0, "receive_result": 0})),
            controls("after"),
            capability_event("capability_complete", false, json!({"result": 0, "queue_destroy_result": 0, "broker_destroy_result": 0})),
        ]);
        records
    }

    fn local_receive_right(name: u32, kind: u32, senders: u32) -> serde_json::Value {
        capability_event(
            "capability_right",
            true,
            serde_json::json!({
                "name": name, "type": kind, "kernel_self_or_host": false, "local_empty_receive": true,
                "kernel_local_object": false, "kobject_type": -1, "authenticated_taskgated": false,
                "attributes_queried": true, "attributes_result": 0, "attributes_count": 10,
                "queued_messages": 0, "senders": senders, "send_once_rights": 0,
                "make_send_count": senders, "port_set": 0, "no_senders_request": 0,
                "port_destroyed_request": 0, "sequence_number": 0, "queue_limit": 5, "flags": 6,
            }),
        )
    }

    fn parse_capability_fixture(
        records: &[serde_json::Value],
    ) -> Result<NativeCapabilityEvidence, BackendError> {
        parse_capability_fixture_with_context(
            records,
            CAPABILITY_PROOF_SHA256,
            CAPABILITY_CONTRACT_SHA256,
        )
    }

    fn parse_capability_fixture_with_context(
        records: &[serde_json::Value],
        proof_digest: &str,
        contract_digest: &str,
    ) -> Result<NativeCapabilityEvidence, BackendError> {
        let mut stdout = Vec::new();
        for record in records {
            serde_json::to_writer(&mut stdout, record).expect("encode fixture");
            stdout.push(b'\n');
        }
        parse_capabilities(
            &ProcessOutput {
                pid: 211,
                exit_code: Some(0),
                stdout,
                stderr: Vec::new(),
            },
            ASSURANCE_NONCE,
            62000,
            62001,
            &helper::ProcessIdentity {
                pid: 210,
                start_time_micros: 123456,
                uid: 62000,
                gid: 62001,
            },
            &CapabilityProofContext {
                root_proof_sha256: proof_digest,
                taskgated_contract_sha256: contract_digest,
            },
            "a".repeat(64),
        )
    }

    #[test]
    fn capability_transcript_requires_controls_inventory_and_process_denial() {
        let records = capability_fixture();
        let evidence = parse_capability_fixture(&records).expect("complete measured transcript");
        assert_eq!(evidence.runner_parent_pid, 211);
        assert_eq!(evidence.sanitized_child_pid, 212);
        assert!(evidence.injected_send_control_observed);
        assert!(!evidence.queued_right_sandbox_observed);
        for (event, field, value) in [
            (
                "capability_parent",
                "supervisor_start_time_micros",
                serde_json::json!(123457),
            ),
            (
                "capability_parent",
                "runner_parent_start_time_micros",
                serde_json::json!(0),
            ),
            (
                "capability_child",
                "runner_parent_start_time_micros",
                serde_json::json!(123458),
            ),
            (
                "capability_controls",
                "direct_receive_result",
                serde_json::json!(0x10004003),
            ),
            ("capability_slot", "getter_result", serde_json::json!(5)),
            ("capability_right", "senders", serde_json::json!(1)),
            (
                "capability_child",
                "parent_task_read_result",
                serde_json::json!(0),
            ),
            (
                "capability_child",
                "supervisor_ptrace_errno",
                serde_json::json!(0),
            ),
            (
                "capability_child",
                "broker_name_result",
                serde_json::json!(0),
            ),
            ("capability_child", "ppid", serde_json::json!(210)),
            (
                "capability_observation",
                "direct_receive_result",
                serde_json::json!(0),
            ),
            (
                "capability_retained_queue",
                "receive_result",
                serde_json::json!(5),
            ),
            (
                "capability_complete",
                "queue_destroy_result",
                serde_json::json!(5),
            ),
        ] {
            let mut changed = records.clone();
            let record = changed
                .iter_mut()
                .find(|record| record["event"] == event)
                .expect("named fixture event");
            record[field] = value;
            assert!(
                parse_capability_fixture(&changed).is_err(),
                "accepted {event}.{field}"
            );
        }
        let mut duplicate = records.clone();
        duplicate.push(records[0].clone());
        assert!(parse_capability_fixture(&duplicate).is_err());
        let mut missing = records;
        missing.remove(4);
        assert!(parse_capability_fixture(&missing).is_err());
    }

    fn kernel_local_right(name: u32, kind: i32) -> serde_json::Value {
        capability_event(
            "capability_right",
            true,
            serde_json::json!({
                "name": name, "type": 0x10000, "kernel_self_or_host": false,
                "local_empty_receive": false, "kernel_local_object": true, "kobject_type": kind,
                "authenticated_taskgated": false,
                "attributes_queried": false, "attributes_result": 0, "attributes_count": 0,
                "queued_messages": 0, "senders": 0, "send_once_rights": 0, "make_send_count": 0,
                "port_set": 0, "no_senders_request": 0, "port_destroyed_request": 0,
                "sequence_number": 0, "queue_limit": 0, "flags": 0,
            }),
        )
    }

    #[test]
    fn capability_kernel_local_objects_require_exactly_one_clock_and_one_semaphore() {
        let with_objects = |kinds: &[i32]| {
            let mut records = capability_fixture();
            records.retain(|record| record["kernel_local_object"] != true);
            let position = records
                .iter()
                .position(|record| record["event"] == "capability_child")
                .expect("child row");
            for (offset, kind) in kinds.iter().enumerate() {
                records.insert(
                    position + offset,
                    kernel_local_right(200 + offset as u32, *kind),
                );
            }
            records
        };
        for (kinds, accepted) in [
            (&[23, 25][..], true),
            (&[25, 23], true),
            (&[23, 23], false),
            (&[25, 25], false),
            (&[23], false),
            (&[25], false),
            (&[], false),
            (&[23, 25, 25], false),
            (&[23, 23, 25], false),
            (&[23, 24], false),
            (&[2, 25], false),
            (&[-1, 23, 25], false),
        ] {
            assert_eq!(
                parse_capability_fixture(&with_objects(kinds)).is_ok(),
                accepted,
                "kobject types {kinds:?}"
            );
        }
    }

    #[test]
    fn task_read_denial_accepts_only_mach_denials_or_bsd_eperm() {
        assert!(task_read_denied(5, 0));
        assert!(task_read_denied(2, 0));
        assert!(task_read_denied(-1, libc::EPERM));
        assert!(!task_read_denied(0, 0));
        assert!(!task_read_denied(-1, 0));
        assert!(!task_read_denied(-1, libc::ESRCH));
        assert!(!task_read_denied(4, 0));
    }

    #[test]
    fn capability_privileged_host_requires_matching_denial_and_null_port() {
        for result in [-1, 0, 1, 2, 3, 4, 5, 6, 1100, 0x10000003] {
            for port_null in [false, true] {
                let mut records = capability_fixture();
                let child = records
                    .iter_mut()
                    .find(|record| record["event"] == "capability_child")
                    .expect("child fixture");
                child["host_privileged_result"] = serde_json::json!(result);
                child["host_privileged_port_null"] = serde_json::json!(port_null);
                assert_eq!(
                    parse_capability_fixture(&records).is_ok(),
                    matches!(result, 4 | 5) && port_null,
                    "host denial result={result}, null={port_null}"
                );
            }
        }
    }

    #[test]
    fn capability_taskgated_requires_parent_pins_and_exact_inventory() {
        let records = capability_fixture();
        let evidence = parse_capability_fixture(&records).expect("authenticated taskgated fixture");
        assert_eq!(
            evidence.task_access.root_proof_sha256,
            CAPABILITY_PROOF_SHA256
        );
        assert_eq!(
            evidence.task_access.contract_sha256,
            CAPABILITY_CONTRACT_SHA256
        );
        for (proof, contract) in [
            ("", CAPABILITY_CONTRACT_SHA256),
            (CAPABILITY_PROOF_SHA256, ""),
            (CAPABILITY_CONTRACT_SHA256, CAPABILITY_PROOF_SHA256),
        ] {
            assert!(parse_capability_fixture_with_context(&records, proof, contract).is_err());
        }
        for (field, invalid) in [
            ("root_proof_sha256", serde_json::json!("d".repeat(64))),
            ("contract_sha256", serde_json::json!("d".repeat(64))),
            ("state", serde_json::json!("unverified")),
            ("getter_result", serde_json::json!(5)),
            ("right_type", serde_json::json!(0x30000)),
            ("ancestry_validated", serde_json::json!(false)),
        ] {
            let mut changed = records.clone();
            let child = changed
                .iter_mut()
                .find(|record| record["event"] == "capability_child")
                .expect("child fixture");
            child["task_access"][field] = invalid;
            assert!(
                parse_capability_fixture(&changed).is_err(),
                "accepted task_access.{field}"
            );
        }
        for (field, expected) in [
            ("live_external_slot_count", 1),
            ("live_external_right_count", 1),
            ("authenticated_taskgated_slot_count", 1),
            ("authenticated_taskgated_right_count", 1),
            ("unexpected_external_slot_count", 0),
            ("unexpected_external_right_count", 0),
        ] {
            for invalid in [0, 1, 2].into_iter().filter(|count| *count != expected) {
                let mut changed = records.clone();
                let child = changed
                    .iter_mut()
                    .find(|record| record["event"] == "capability_child")
                    .expect("child fixture");
                child[field] = serde_json::json!(invalid);
                assert!(
                    parse_capability_fixture(&changed).is_err(),
                    "accepted {field}={invalid}"
                );
            }
        }
    }

    #[test]
    fn capability_taskgated_rejects_unknown_aliased_and_duplicate_rights() {
        for (field, invalid) in [
            ("authenticated_taskgated", serde_json::json!(false)),
            ("kernel_self_or_host", serde_json::json!(true)),
            ("local_empty_receive", serde_json::json!(true)),
            ("type", serde_json::json!(0x20000)),
            ("type", serde_json::json!(0x30000)),
            ("type", serde_json::json!(0x40000)),
            ("name", serde_json::json!(101)),
            ("queued_messages", serde_json::json!(1)),
            ("send_once_rights", serde_json::json!(1)),
        ] {
            let mut records = capability_fixture();
            let right = records
                .iter_mut()
                .find(|record| record["authenticated_taskgated"] == true)
                .expect("taskgated right");
            right[field] = invalid;
            assert!(
                parse_capability_fixture(&records).is_err(),
                "accepted taskgated right {field}"
            );
        }
        for name in [104, 105] {
            let mut records = capability_fixture();
            let index = records
                .iter()
                .position(|record| record["authenticated_taskgated"] == true)
                .expect("taskgated right");
            let mut additional = records[index].clone();
            additional["name"] = serde_json::json!(name);
            records.insert(index, additional);
            assert!(
                parse_capability_fixture(&records).is_err(),
                "accepted extra taskgated right"
            );
        }
    }

    #[test]
    fn capability_taskgated_does_not_admit_debug_or_missing_access_slot() {
        for (selector, invalid_null) in [(9, true), (10, false)] {
            let mut records = capability_fixture();
            let slot = records
                .iter_mut()
                .find(|record| {
                    record["event"] == "capability_slot" && record["selector"] == selector
                })
                .expect("task slot");
            slot["port_null"] = serde_json::json!(invalid_null);
            assert!(parse_capability_fixture(&records).is_err());
        }
        let mut records = capability_fixture();
        let child = records
            .iter_mut()
            .find(|record| record["event"] == "capability_child")
            .expect("child fixture");
        child["debug_control_port_null"] = serde_json::json!(false);
        assert!(parse_capability_fixture(&records).is_err());
    }

    #[test]
    fn capability_local_receive_rights_are_classified_by_ownership() {
        use serde_json::json;
        let with_right = |right: serde_json::Value| {
            let mut records = capability_fixture();
            let position = records
                .iter()
                .position(|record| record["event"] == "capability_child")
                .expect("child row");
            records.insert(position, right);
            records
        };
        // Accepted: a fresh child's own empty queue, with or without its own
        // SEND, whatever its make-send count, sequence, limit or flags.
        for (kind, senders, make_send_count) in [
            (0x20000, 0, 0),
            (0x20000, 0, 3),
            (0x30000, 0, 0),
            (0x30000, 1, 1),
            (0x30000, 4, 9),
        ] {
            let mut right = local_receive_right(300, kind, senders);
            right["make_send_count"] = json!(make_send_count);
            right["sequence_number"] = json!(7);
            right["queue_limit"] = json!(1);
            right["flags"] = json!(0);
            assert!(
                parse_capability_fixture(&with_right(right)).is_ok(),
                "rejected type {kind:#x} senders {senders} mscount {make_send_count}"
            );
        }
        // Rejected: anything that can carry another task's capability, an
        // incomplete query, or a type that is not a local queue.
        for (kind, field, value) in [
            (0x20000, "senders", json!(1)),
            (0x20000, "queued_messages", json!(1)),
            (0x30000, "queued_messages", json!(1)),
            (0x20000, "send_once_rights", json!(1)),
            (0x30000, "send_once_rights", json!(1)),
            (0x20000, "port_set", json!(1)),
            (0x30000, "port_set", json!(1)),
            (0x20000, "no_senders_request", json!(1)),
            (0x30000, "no_senders_request", json!(1)),
            (0x20000, "port_destroyed_request", json!(1)),
            (0x30000, "port_destroyed_request", json!(1)),
            (0x20000, "attributes_queried", json!(false)),
            (0x20000, "attributes_result", json!(5)),
            (0x20000, "attributes_count", json!(9)),
            (0x20000, "local_empty_receive", json!(false)),
            (0x20000, "kernel_self_or_host", json!(true)),
            (0x20000, "kernel_local_object", json!(true)),
            (0x20000, "authenticated_taskgated", json!(true)),
            (0x20000, "type", json!(0x10000)),
            (0x20000, "type", json!(0x40000)),
            (0x20000, "type", json!(0x80000)),
            (0x20000, "type", json!(0x100000)),
            (0x20000, "type", json!(0x80020000u32)),
            (0x20000, "name", json!(105)),
            (0x20000, "name", json!(0)),
        ] {
            let mut right = local_receive_right(300, kind, 0);
            if kind == 0x30000 {
                right["senders"] = json!(1);
            }
            right[field] = value;
            assert!(
                parse_capability_fixture(&with_right(right)).is_err(),
                "accepted type {kind:#x} with {field}"
            );
        }
    }

    #[test]
    fn capability_transcript_rejects_removed_debug_normalization_output() {
        let records = capability_fixture();
        let slot = records
            .iter()
            .position(|record| record["event"] == "capability_slot")
            .expect("slot row");
        let mut legacy_event = records.clone();
        legacy_event.insert(
            slot,
            capability_event(
                "capability_debug_normalization",
                true,
                serde_json::json!({}),
            ),
        );
        assert!(parse_capability_fixture(&legacy_event).is_err());
        let mut legacy_right = records.clone();
        legacy_right
            .iter_mut()
            .find(|record| record["event"] == "capability_right")
            .expect("right row")["normalized_debug_queue"] = serde_json::json!(false);
        assert!(parse_capability_fixture(&legacy_right).is_err());
        let mut legacy_child = records;
        legacy_child
            .iter_mut()
            .find(|record| record["event"] == "capability_child")
            .expect("child row")["debug_normalization"] = serde_json::json!({});
        assert!(parse_capability_fixture(&legacy_child).is_err());
    }

    #[test]
    fn capability_host_rpc_requires_reply_and_invalid_destination_control() {
        for (field, invalid) in [
            ("host_info_result", serde_json::json!(5)),
            ("host_info_count", serde_json::json!(11)),
            ("host_info_count", serde_json::json!(13)),
            ("host_info_max_cpus", serde_json::json!(0)),
            ("host_info_avail_cpus", serde_json::json!(0)),
            ("host_info_avail_cpus", serde_json::json!(17)),
            ("host_info_cpu_type", serde_json::json!(0x01000007)),
            ("host_info_memory_size", serde_json::json!(0)),
            ("invalid_host_info_result", serde_json::json!(0)),
            ("invalid_host_info_result", serde_json::json!(5)),
            ("invalid_host_info_count", serde_json::json!(11)),
            (
                "invalid_host_info_reply_unchanged",
                serde_json::json!(false),
            ),
        ] {
            let mut records = capability_fixture();
            let child = records
                .iter_mut()
                .find(|record| record["event"] == "capability_child")
                .expect("child fixture");
            child[field] = invalid;
            assert!(
                parse_capability_fixture(&records).is_err(),
                "accepted invalid {field}"
            );
        }
        let mut records = capability_fixture();
        let child = records
            .iter_mut()
            .find(|record| record["event"] == "capability_child")
            .expect("child fixture")
            .as_object_mut()
            .expect("child object");
        child.retain(|key, _| {
            !key.starts_with("host_info_") && !key.starts_with("invalid_host_info_")
        });
        child.insert("local_mig_result".to_owned(), serde_json::json!(0));
        child.insert("page_size".to_owned(), serde_json::json!(16384));
        assert!(
            parse_capability_fixture(&records).is_err(),
            "cached page size cannot replace an RPC"
        );
    }

    #[test]
    fn only_resource_and_retired_slots_may_be_absent() {
        let set = |records: &mut Vec<serde_json::Value>, selector: i32, key: &str, value| {
            records
                .iter_mut()
                .find(|record| {
                    record["event"] == "capability_slot" && record["selector"] == selector
                })
                .expect("task slot")[key] = value;
        };
        let mut records = capability_fixture();
        for selector in [11, 7, 8] {
            set(
                &mut records,
                selector,
                "getter_result",
                serde_json::json!(4),
            );
        }
        assert!(parse_capability_fixture(&records).is_ok());
        for selector in [9, 4, 10] {
            let mut invalid = records.clone();
            set(
                &mut invalid,
                selector,
                "getter_result",
                serde_json::json!(4),
            );
            assert!(parse_capability_fixture(&invalid).is_err(), "{selector}");
        }
        for selector in [11, 7, 8] {
            let mut invalid = records.clone();
            set(
                &mut invalid,
                selector,
                "port_null",
                serde_json::json!(false),
            );
            assert!(parse_capability_fixture(&invalid).is_err(), "{selector}");
        }
    }

    #[test]
    fn nonce_rejects_paths_and_control_bytes() {
        for invalid in ["", "../escape", "a/b", "line\nnext", "nul\0byte"] {
            assert!(validate_nonce(invalid).is_err());
        }
        assert!(validate_nonce("probe_9-12").is_ok());
    }

    #[test]
    fn inherited_canary_stays_above_fixed_proof_transport() {
        let file = tempfile::NamedTempFile::new().expect("create canary fixture");
        let source = std::fs::File::open(file.path()).expect("open read-only canary");
        let inherited = duplicate_canary_descriptor(source.as_raw_fd()).expect("duplicate canary");
        assert!(inherited.as_raw_fd() >= 20);
        // SAFETY: both calls inspect flags on a live owned descriptor.
        unsafe {
            assert_eq!(
                libc::fcntl(inherited.as_raw_fd(), libc::F_GETFD) & libc::FD_CLOEXEC,
                libc::FD_CLOEXEC
            );
            assert_eq!(
                libc::fcntl(inherited.as_raw_fd(), libc::F_GETFL) & libc::O_ACCMODE,
                libc::O_RDONLY
            );
        }
        let retained = std::fs::File::from(inherited);
        let expected = source.metadata().expect("source metadata");
        let actual = retained.metadata().expect("duplicate metadata");
        assert_eq!(
            (actual.dev(), actual.ino()),
            (expected.dev(), expected.ino())
        );
        assert!(duplicate_canary_descriptor(-1).is_err());
    }

    #[tokio::test]
    async fn bounded_output_stops_at_the_limit() {
        let bytes = vec![b'x'; MAX_OUTPUT_BYTES as usize + 1];
        assert!(bounded_read(bytes.as_slice()).await.is_err());
        assert_eq!(
            bounded_read(b"ok".as_slice())
                .await
                .expect("bounded output"),
            b"ok"
        );
    }

    const MAIN_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>com.apple.security.app-sandbox</key><true/>
<key>com.apple.security.temporary-exception.sbpl</key><array>
<string>(deny network*)</string><string>(deny lsopen)</string>
<string>(deny mach-lookup)</string><string>(deny mach-register)</string>
<string>(deny network-bind network-outbound (subpath "/"))</string>
<string>(deny mach-lookup mach-register (global-name-prefix "") (local-name-prefix ""))</string>
<string>(deny file-write* file-link (require-all (subpath "/") (require-not (require-any (subpath "/private") (subpath "/dev")))))</string>
<string>(deny file-mount file-unmount (subpath "/"))</string>
<string>(allow qtn-exec-no-quarantine (subpath "/private"))</string>
<string>(allow file-ioctl (require-all (vnode-type TTY) (require-any (ioctl-command 1078490131) (ioctl-command 2152231956) (ioctl-command 2152231957) (ioctl-command 2152231958) (ioctl-command 1074033690) (ioctl-command 1074033783) (ioctl-command 2147775606) (ioctl-command 1074295912) (ioctl-command 2148037735))))</string>
<string>(deny file-ioctl (ioctl-command 2147578994))</string>
</array></dict></plist>"#;
    const INHERIT_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict></dict></plist>"#;
    const MAIN_IDENTIFIER: &[u8] = b"Identifier=com.nvidia.openshell.appsandbox.runner\n";
    const INHERIT_IDENTIFIER: &[u8] = b"Identifier=com.nvidia.openshell.appsandbox.runner.helper\n";

    #[test]
    fn typed_main_entitlements_preserve_exact_order_and_reject_tampering() {
        let (_, parsed) =
            parse_main_signing_metadata(MAIN_IDENTIFIER, MAIN_ENTITLEMENTS.as_bytes())
                .expect("exact strict main entitlements");
        assert_eq!(parsed.sbpl, crate::descriptor::STRICT_SBPL_FORMS);
        let with_doctype = MAIN_ENTITLEMENTS.replace(
            "<plist version=\"1.0\">",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\">",
        );
        let (_, decoded) = parse_main_signing_metadata(MAIN_IDENTIFIER, with_doctype.as_bytes())
            .expect("codesign XML with the standard plist doctype");
        assert_eq!(decoded, parsed);
        for (case, tampered) in [
            (
                "disabled sandbox",
                MAIN_ENTITLEMENTS.replace("<true/>", "<false/>"),
            ),
            (
                "wrong boolean type",
                MAIN_ENTITLEMENTS.replace("<true/>", "<string>true</string>"),
            ),
            (
                "permissive form",
                MAIN_ENTITLEMENTS.replace("(deny network*)", "(allow default)"),
            ),
            (
                "missing form",
                MAIN_ENTITLEMENTS.replace("<string>(deny lsopen)</string>", ""),
            ),
            (
                "duplicate form",
                MAIN_ENTITLEMENTS.replace("</array>", "<string>(deny lsopen)</string></array>"),
            ),
            (
                "missing pathname restriction",
                MAIN_ENTITLEMENTS.replace(
                    "<string>(deny file-write* file-link (require-all (subpath \"/\") (require-not (require-any (subpath \"/private\") (subpath \"/dev\")))))</string>",
                    "",
                ),
            ),
            (
                "missing mount restriction",
                MAIN_ENTITLEMENTS.replace(
                    "<string>(deny file-mount file-unmount (subpath \"/\"))</string>",
                    "",
                ),
            ),
            (
                "widened writable roots",
                MAIN_ENTITLEMENTS.replace(
                    "(require-any (subpath \"/private\") (subpath \"/dev\"))",
                    "(require-any (subpath \"/private\") (subpath \"/dev\") (subpath \"/Users\"))",
                ),
            ),
            (
                "reordered forms",
                MAIN_ENTITLEMENTS.replace(
                    "<string>(deny network*)</string><string>(deny lsopen)</string>",
                    "<string>(deny lsopen)</string><string>(deny network*)</string>",
                ),
            ),
            (
                "unknown key",
                MAIN_ENTITLEMENTS.replace("</dict>", "<key>unknown</key><true/></dict>"),
            ),
            (
                "wrong array type",
                MAIN_ENTITLEMENTS
                    .replace("<array>", "<string>")
                    .replace("</array>", "</string>"),
            ),
            ("truncated root", MAIN_ENTITLEMENTS.replace("</plist>", "")),
            (
                "comment cannot close root",
                MAIN_ENTITLEMENTS.replace("</plist>", "<!-- </plist> -->"),
            ),
            (
                "multiple roots",
                format!("{MAIN_ENTITLEMENTS}<plist version=\"1.0\"><dict/></plist>"),
            ),
            ("trailing data", format!("{MAIN_ENTITLEMENTS}unparsed")),
            (
                "mismatched close",
                MAIN_ENTITLEMENTS.replace("</plist>", "</unknown>"),
            ),
            (
                "wrong plist version",
                MAIN_ENTITLEMENTS.replace("<plist version=\"1.0\">", "<plist version=\"2.0\">"),
            ),
            (
                "late declaration",
                format!("{MAIN_ENTITLEMENTS}<?xml version=\"1.0\"?>"),
            ),
        ] {
            assert_ne!(
                tampered, MAIN_ENTITLEMENTS,
                "fixture did not change: {case}"
            );
            assert!(
                parse_main_signing_metadata(MAIN_IDENTIFIER, tampered.as_bytes()).is_err(),
                "accepted {case}"
            );
        }
    }

    #[test]
    fn direct_plist_deserialization_rejects_duplicate_keys() {
        let duplicate_boolean = MAIN_ENTITLEMENTS.replace(
            "</dict>",
            "<key>com.apple.security.app-sandbox</key><true/></dict>",
        );
        let duplicate_array = MAIN_ENTITLEMENTS.replace(
            "</dict>",
            "<key>com.apple.security.temporary-exception.sbpl</key><array/></dict>",
        );
        for duplicate in [duplicate_boolean, duplicate_array] {
            assert!(parse_main_signing_metadata(MAIN_IDENTIFIER, duplicate.as_bytes()).is_err());
        }
        let duplicate_inherit = INHERIT_ENTITLEMENTS.replace(
            "</dict>",
            "<key>com.apple.security.inherit</key><true/><key>com.apple.security.inherit</key><false/></dict>",
        );
        assert!(
            parse_inherit_signing_metadata(INHERIT_IDENTIFIER, duplicate_inherit.as_bytes())
                .is_err()
        );
    }

    #[test]
    fn inheritance_entitlements_reject_reinitialization_and_wrong_identity() {
        for empty in [
            INHERIT_ENTITLEMENTS.as_bytes(),
            b"<plist version=\"1.0\"><dict/></plist>",
            b"",
        ] {
            assert!(parse_inherit_signing_metadata(INHERIT_IDENTIFIER, empty).is_ok());
            assert!(parse_main_signing_metadata(MAIN_IDENTIFIER, empty).is_err());
        }
        assert!(
            parse_inherit_signing_metadata(INHERIT_IDENTIFIER, MAIN_ENTITLEMENTS.as_bytes())
                .is_err()
        );
        assert!(
            parse_inherit_signing_metadata(MAIN_IDENTIFIER, INHERIT_ENTITLEMENTS.as_bytes())
                .is_err()
        );
        assert!(
            parse_main_signing_metadata(
                b"Identifier=one\nIdentifier=two\n",
                MAIN_ENTITLEMENTS.as_bytes()
            )
            .is_err()
        );
        for entry in [
            "<key>com.apple.security.app-sandbox</key><true/>",
            "<key>com.apple.security.inherit</key><true/>",
            "<key>com.apple.security.inherit</key><false/>",
            "<key>com.apple.security.temporary-exception.sbpl</key><array/>",
            "<key>unknown</key><dict/>",
        ] {
            let nonempty = INHERIT_ENTITLEMENTS.replace("</dict>", &format!("{entry}</dict>"));
            assert!(
                parse_inherit_signing_metadata(INHERIT_IDENTIFIER, nonempty.as_bytes()).is_err(),
                "accepted child entitlement: {entry}"
            );
        }
    }

    #[test]
    fn empty_child_entitlements_require_one_complete_xml_dictionary() {
        for malformed in [
            " ",
            "\n\t",
            "<dict/>",
            "<plist version=\"1.0\"/>",
            "<plist version=\"1.0\"></plist>",
            "<plist version=\"1.0\"><dict/>",
            "<plist version=\"1.0\"><array/></plist>",
            "<plist version=\"1.0\"><array></array></plist>",
            "<plist version=\"1.0\"><string/></plist>",
            "<plist version=\"1.0\"><dict/><dict/></plist>",
            "<plist version=\"1.0\"><dict/><array/></plist>",
            "<plist version=\"1.0\"><dict/><!-- </plist> -->",
            "<plist version=\"1.0\">unexpected<dict/></plist>",
            "<plist version=\"1.0\"><dict/>unexpected</plist>",
            "<plist version=\"1.0\"><dict/><![CDATA[]]></plist>",
            "<plist version=\"1.0\"><dict/>&amp;</plist>",
        ] {
            assert!(
                parse_inherit_signing_metadata(INHERIT_IDENTIFIER, malformed.as_bytes()).is_err(),
                "accepted malformed child entitlements: {malformed}"
            );
        }
        let framed = b"<!-- before --><plist version=\"1.0\">\n<dict></dict>\n<!-- after dictionary --></plist><!-- after -->";
        assert!(parse_inherit_signing_metadata(INHERIT_IDENTIFIER, framed).is_ok());
    }

    #[test]
    fn streamed_artifact_hash_rejects_oversize_and_detects_changed_bytes() {
        let measured = hash_bounded(b"abc".as_slice(), 3).expect("hash bounded artifact");
        assert_eq!(
            measured,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(
            hash_bounded(b"abd".as_slice(), 3).expect("hash changed artifact"),
            measured
        );
        assert!(hash_bounded(b"abc".as_slice(), 2).is_err());
    }

    #[test]
    fn signed_observation_requires_the_spawned_parent_and_a_fresh_child() {
        assert!(ProbeRole::Sandboxed.matches_process(100, 100, 101));
        assert!(!ProbeRole::Sandboxed.matches_process(100, 100, 100));
        assert!(!ProbeRole::Sandboxed.matches_process(100, 99, 101));
        assert!(!ProbeRole::Sandboxed.matches_process(100, 100, 0));
        assert!(ProbeRole::Control.matches_process(100, 100, 100));
        assert!(!ProbeRole::Control.matches_process(100, 100, 101));
    }

    #[tokio::test]
    async fn positive_controls_echo_the_exact_nonce_on_all_transports() {
        let nonce = b"echo-control";
        let servers = EchoServers::bind("echo-control")
            .await
            .expect("bind controls");
        for address in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), servers.tcp4),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), servers.tcp6),
        ] {
            let mut stream = tokio::net::TcpStream::connect(address)
                .await
                .expect("connect TCP control");
            stream.write_all(nonce).await.expect("send nonce");
            let mut bytes = vec![0; nonce.len()];
            tokio::time::timeout(ECHO_TIMEOUT, stream.read_exact(&mut bytes))
                .await
                .expect("TCP echo deadline")
                .expect("TCP echo");
            assert_eq!(bytes, nonce);
        }
        for address in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), servers.udp4),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), servers.udp6),
        ] {
            let mut bind = address;
            bind.set_port(0);
            let socket = UdpSocket::bind(bind).await.expect("bind UDP client");
            socket
                .send_to(nonce, address)
                .await
                .expect("send UDP nonce");
            let mut bytes = [0u8; 32];
            let (length, peer) = tokio::time::timeout(ECHO_TIMEOUT, socket.recv_from(&mut bytes))
                .await
                .expect("UDP echo deadline")
                .expect("UDP echo");
            assert_eq!(peer, address);
            assert_eq!(bytes.get(..length), Some(nonce.as_slice()));
        }
    }

    #[test]
    fn canaries_remove_only_their_private_files() {
        let parent = tempfile::tempdir().expect("canary parent");
        let directory;
        {
            let canaries = Canaries::create(parent.path(), "owned").expect("create canaries");
            directory = canaries.directory.clone();
            assert_eq!(fs::read(&canaries.read).expect("read canary"), b"owned");
            fs::write(parent.path().join("unrelated"), b"keep").expect("unrelated file");
        }
        assert!(!directory.exists());
        assert_eq!(
            fs::read(parent.path().join("unrelated")).expect("preserved file"),
            b"keep"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_control_write_cleanup_allows_signed_probe_handoff() {
        use std::process::Command as NativeCommand;

        let directory = tempfile::tempdir().expect("native control fixture");
        let helper = directory.path().join("write-canary-control");
        // Include the production C function so this test follows its real
        // create/write/unlink behavior instead of duplicating it in Rust.
        // Renaming its entry point avoids account checks unrelated to this
        // handoff; the harness can invoke only write_canary on a test path.
        let source = br#"
#define main native_runner_entry_point
#include "runner.c"
#undef main
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    return write_canary(argv[1], argv[2]);
}
"#;
        let mut compiler = NativeCommand::new("/usr/bin/clang")
            .args([
                "-O0",
                "-DAPPSANDBOX_PREFLIGHT_CONTROL",
                "-x",
                "c",
                "-",
                "-o",
            ])
            .arg(&helper)
            .arg("-I")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("src"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("compile production write-canary helper");
        compiler
            .stdin
            .take()
            .expect("compiler stdin")
            .write_all(source)
            .expect("write C harness source");
        let compiled = compiler.wait_with_output().expect("wait for compiler");
        assert!(
            compiled.status.success(),
            "C harness compile failed: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );

        let canary = directory.path().join("write");
        let result = NativeCommand::new(&helper)
            .arg(&canary)
            .arg("cleanup-nonce")
            .status()
            .expect("run native control write");
        assert!(result.success(), "native control write failed");
        assert!(require_control_write_cleanup(&canary).is_ok());
        // The next probe must be able to attempt an exclusive create against
        // this path. Successful handoff leaves no object to cause EEXIST.
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&canary)
            .expect("signed probe receives an absent write path");
    }

    #[test]
    fn control_cleanup_rejects_retained_objects_without_removing_them() {
        let directory = tempfile::tempdir().expect("control handoff fixture");
        let canary = directory.path().join("write");
        fs::write(&canary, b"unexpected").expect("retained control canary");
        assert!(require_control_write_cleanup(&canary).is_err());
        assert_eq!(fs::read(&canary).expect("retained evidence"), b"unexpected");

        let symlink = directory.path().join("dangling");
        std::os::unix::fs::symlink(directory.path().join("missing"), &symlink)
            .expect("dangling control canary");
        assert!(require_control_write_cleanup(&symlink).is_err());
        assert!(
            fs::symlink_metadata(&symlink)
                .expect("preserved symlink")
                .file_type()
                .is_symlink()
        );
    }
}
