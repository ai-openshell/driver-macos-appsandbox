// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Root-authenticated, secret-free authority for one native supervisor launch.
//!
//! The launch document commits this record's digest. The record commits the
//! complete descriptor, so a different generation, profile, or executable
//! cannot reuse its authority. Only an unlinked root-owned read-only vnode is
//! accepted; pipe ownership is not evidence of the creating process on Darwin.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::sync::Arc;

use openshell_isolation_interface::contract::BackendError;
use sha2::{Digest, Sha256};

#[cfg(feature = "runtime")]
use crate::descriptor::NativeDescriptor;
#[cfg(feature = "runtime")]
use crate::helper::{HelperAuditToken, ProcessIdentity};

/// Reserved only after the root worker releases the UID lease fence.
pub const SUPERVISOR_PROOF_FD: RawFd = 6;
/// Secret-free proof passed only to a verified fixed native child.
pub const RUNNER_PROOF_FD: RawFd = 3;
/// Fixed canonical record size shared with `native_launch_proof.h`.
pub const NATIVE_LAUNCH_PROOF_SIZE: usize = 352;
const MAGIC: &[u8; 8] = b"OSAPRF02";
const DESCRIPTOR: usize = 16;
const CONTRACT: usize = 48;
const NONCE: usize = 80;
const HELPER_TOKEN: usize = 96;
const SUPERVISOR_PID: usize = 128;
const UID: usize = 132;
const GID: usize = 136;
const ENDPOINT: usize = 140;
const SUPERVISOR_BIRTH: usize = 144;
const RUNNER: usize = 152;
const INHERIT: usize = 184;
const CAPABILITIES: usize = 216;
const SUPERVISOR: usize = 248;
const NATIVE_CAPABILITIES: usize = 280;
const SUPERVISOR_PATH: usize = 312;
const RESERVED: usize = 344;
const HIGH_FD: RawFd = 20;

fn denied(message: impl Into<String>) -> BackendError {
    BackendError::Denied(message.into())
}

fn io_error(operation: &str, error: io::Error) -> BackendError {
    BackendError::Process(format!("{operation}: {error}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn u32_at(bytes: &[u8; NATIVE_LAUNCH_PROOF_SIZE], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn u64_at(bytes: &[u8; NATIVE_LAUNCH_PROOF_SIZE], offset: usize) -> u64 {
    let mut value = [0; 8];
    value.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(value)
}

fn validate_record(bytes: &[u8; NATIVE_LAUNCH_PROOF_SIZE]) -> Result<(), BackendError> {
    if &bytes[..8] != MAGIC
        || u32_at(bytes, 8) != 2
        || u32_at(bytes, 12) != NATIVE_LAUNCH_PROOF_SIZE as u32
        || u32_at(bytes, ENDPOINT) != 1
        || u32_at(bytes, SUPERVISOR_PID) <= 1
        || u32_at(bytes, SUPERVISOR_PID) > i32::MAX as u32
        || !(62_000..=62_999).contains(&u32_at(bytes, UID))
        || u32_at(bytes, UID) != u32_at(bytes, GID)
        || u64_at(bytes, SUPERVISOR_BIRTH) == 0
        || bytes[NONCE..NONCE + 16].iter().all(|byte| *byte == 0)
        || bytes[RESERVED..].iter().any(|byte| *byte != 0)
    {
        return Err(denied(
            "native launch proof has an invalid canonical record",
        ));
    }
    Ok(())
}

fn read_protected_record(fd: &OwnedFd) -> Result<[u8; NATIVE_LAUNCH_PROOF_SIZE], BackendError> {
    let duplicate = duplicate_high(fd.as_raw_fd())?;
    let file = File::from(duplicate);
    let metadata = file
        .metadata()
        .map_err(|error| io_error("inspect launch proof", error))?;
    // SAFETY: F_GETFL reads flags of the live descriptor owned by this file.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.gid() != 0
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 0
        || metadata.len() != NATIVE_LAUNCH_PROOF_SIZE as u64
        || flags < 0
        || flags & libc::O_ACCMODE != libc::O_RDONLY
    {
        return Err(denied(
            "native launch proof is not an unlinked root-owned read-only file",
        ));
    }
    let mut bytes = [0; NATIVE_LAUNCH_PROOF_SIZE];
    // pread does not change the open-file offset shared by concurrent children.
    file.read_exact_at(&mut bytes, 0)
        .map_err(|error| io_error("read launch proof", error))?;
    validate_record(&bytes)?;
    Ok(bytes)
}

fn duplicate_high(fd: RawFd) -> Result<OwnedFd, BackendError> {
    // SAFETY: fcntl creates a new owned descriptor and does not alter the source.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, HIGH_FD) };
    if duplicate < 0 {
        return Err(io_error(
            "duplicate launch proof",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: the successful fcntl result is a fresh descriptor owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

/// Validated authority retained by the supervisor and its fixed-child launchers.
///
/// No public byte constructor exists. A child-reported digest can be compared
/// with this handle but cannot create it or change its expected bindings.
#[derive(Debug, Clone)]
pub struct AuthenticatedNativeLaunchProof {
    fd: Arc<OwnedFd>,
    bytes: [u8; NATIVE_LAUNCH_PROOF_SIZE],
    descriptor_digest: String,
    contract_digest: String,
    digest: String,
}

impl AuthenticatedNativeLaunchProof {
    /// Read FD6 before starting threads and authenticate it against launchFD3.
    ///
    /// # Errors
    /// Rejects malformed file authority, mismatched launch bindings, and a
    /// process other than the permanently dropped supervisor named by the root.
    #[cfg(feature = "runtime")]
    pub fn read_supervisor(
        fd: OwnedFd,
        descriptor: &NativeDescriptor,
        helper_token: HelperAuditToken,
        expected_digest: &str,
    ) -> Result<Self, BackendError> {
        let bytes = read_protected_record(&fd)?;
        let digest = sha256(&bytes);
        if expected_digest != digest {
            return Err(denied(
                "native launch proof digest differs from authenticated launch",
            ));
        }
        let proof = Self {
            fd: Arc::new(duplicate_high(fd.as_raw_fd())?),
            descriptor_digest: hex(&bytes[DESCRIPTOR..DESCRIPTOR + 32]),
            contract_digest: hex(&bytes[CONTRACT..CONTRACT + 32]),
            bytes,
            digest,
        };
        if proof.helper_audit_token() != helper_token {
            return Err(denied("native launch proof helper audit identity changed"));
        }
        proof.validate_descriptor(descriptor)?;
        proof.validate_current_supervisor()?;
        Ok(proof)
    }

    /// Require the exact descriptor and service contract sealed by the root.
    ///
    /// # Errors
    /// Rejects another generation, identity, executable set, or service policy.
    #[cfg(feature = "runtime")]
    pub fn validate_descriptor(&self, descriptor: &NativeDescriptor) -> Result<(), BackendError> {
        descriptor.profile.taskgated.validate()?;
        if self.descriptor_digest != sha256(&descriptor.encode()?.payload)
            || self.contract_digest != descriptor.profile.taskgated.digest()?
            || self.uid() != descriptor.uid
            || self.gid() != descriptor.gid
        {
            return Err(denied(
                "native launch proof does not authorize this descriptor",
            ));
        }
        for (offset, expected) in [
            (RUNNER, &descriptor.runner_sha256),
            (INHERIT, &descriptor.inherit_helper_sha256),
            (CAPABILITIES, &descriptor.assurance.inherited_capabilities),
            (SUPERVISOR, &descriptor.supervisor_sha256),
            (
                NATIVE_CAPABILITIES,
                &descriptor.assurance.native_capabilities,
            ),
        ] {
            if hex(&self.bytes[offset..offset + 32]) != *expected {
                return Err(denied("native launch proof executable binding changed"));
            }
        }
        Ok(())
    }

    /// Digest of the full descriptor, including its generation and session.
    #[must_use]
    pub fn descriptor_digest(&self) -> &str {
        &self.descriptor_digest
    }
    /// Digest of the exact pinned Taskgated contract.
    #[must_use]
    pub fn contract_digest(&self) -> &str {
        &self.contract_digest
    }
    /// Digest independently authenticated by the root launch document.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
    /// Dedicated supervisor UID committed by the root.
    #[must_use]
    pub fn uid(&self) -> u32 {
        u32_at(&self.bytes, UID)
    }
    /// Dedicated supervisor GID committed by the root.
    #[must_use]
    pub fn gid(&self) -> u32 {
        u32_at(&self.bytes, GID)
    }
    /// Descriptor to preserve while closing unrelated supervisor descriptors.
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
    /// Complete helper token, without interpreting or dropping audit fields.
    #[cfg(feature = "runtime")]
    #[must_use]
    pub fn helper_audit_token(&self) -> HelperAuditToken {
        HelperAuditToken::from_wire_words(std::array::from_fn(|index| {
            u32_at(&self.bytes, HELPER_TOKEN + index * 4)
        }))
    }

    fn validate_current_supervisor(&self) -> Result<(), BackendError> {
        #[cfg(target_os = "macos")]
        {
            let identity = current_identity()?;
            if identity.pid != u32_at(&self.bytes, SUPERVISOR_PID)
                || identity.start != u64_at(&self.bytes, SUPERVISOR_BIRTH)
                || identity.uid != self.uid()
                || identity.gid != self.gid()
            {
                return Err(denied("native launch proof belongs to another supervisor"));
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        Err(BackendError::Unsupported(
            "native launch proof requires macOS".into(),
        ))
    }

    /// Attach this authority only to a caller-selected verified fixed child.
    ///
    /// The parent descriptor remains CLOEXEC. The callback duplicates it onto3
    /// in the child, and its captured Arc keeps the source alive through spawn.
    ///
    /// # Errors
    /// Rejects a caller outside the authenticated supervisor. Spawn reports a
    /// failed descriptor duplication before the fixed child can execute.
    pub fn attach_to_command(
        &self,
        command: &mut std::process::Command,
    ) -> Result<(), BackendError> {
        self.validate_current_supervisor()?;
        let proof = Arc::clone(&self.fd);
        // SAFETY: the callback only invokes async-signal-safe dup2. Its owned
        // high descriptor cannot alias stdio or destination3. No allocation,
        // locks, Rust formatting, or root lease manipulation occurs here.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(proof.as_raw_fd(), RUNNER_PROOF_FD) != RUNNER_PROOF_FD {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_fixture(uid: u32, gid: u32) -> Self {
        // Tests of environment/path admission never spawn with this handle.
        // Deliberately invalid authority prevents it passing production reads.
        let file = File::open("/dev/null").expect("test fixture can open /dev/null");
        let mut bytes = [0; NATIVE_LAUNCH_PROOF_SIZE];
        bytes[UID..UID + 4].copy_from_slice(&uid.to_le_bytes());
        bytes[GID..GID + 4].copy_from_slice(&gid.to_le_bytes());
        Self {
            fd: Arc::new(file.into()),
            bytes,
            descriptor_digest: String::new(),
            contract_digest: String::new(),
            digest: String::new(),
        }
    }
}

#[cfg(target_os = "macos")]
struct CurrentIdentity {
    pid: u32,
    start: u64,
    uid: u32,
    gid: u32,
}

#[cfg(target_os = "macos")]
fn current_identity() -> Result<CurrentIdentity, BackendError> {
    // SAFETY: all-zero bytes are valid storage for this public C record; the
    // kernel must return the exact complete size before any field is consumed.
    let mut identity: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>();
    // SAFETY: own PID, writable record of exactly the advertised byte length.
    let count = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut identity).cast(),
            size as i32,
        )
    };
    if count != size as i32
        || identity.pbi_pid != std::process::id()
        || identity.pbi_uid != identity.pbi_ruid
        || identity.pbi_uid != identity.pbi_svuid
        || identity.pbi_gid != identity.pbi_rgid
        || identity.pbi_gid != identity.pbi_svgid
        || identity.pbi_start_tvusec >= 1_000_000
    {
        return Err(denied(
            "native launch proof process credentials are inconsistent",
        ));
    }
    let start = identity
        .pbi_start_tvsec
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(identity.pbi_start_tvusec))
        .ok_or_else(|| denied("native supervisor birth time overflow"))?;
    Ok(CurrentIdentity {
        pid: identity.pbi_pid,
        start,
        uid: identity.pbi_uid,
        gid: identity.pbi_gid,
    })
}

/// Root worker's sealed record, retained at a high CLOEXEC descriptor.
#[cfg(feature = "runtime")]
pub struct RootNativeLaunchProof {
    fd: OwnedFd,
    digest: String,
}

#[cfg(feature = "runtime")]
impl RootNativeLaunchProof {
    /// Seal a proof after the root worker validates its inherited launch.
    ///
    /// `system_taskgated_authenticated` must come from the daemon's protected
    /// launch document, after a system-bootstrap lookup before `asuser`.
    /// This function checks the immutable current slot, never a user bootstrap
    /// lookup. FD6 remains the helper's lease fence throughout this operation.
    /// `supervisor_executable` is the installed program already measured by the
    /// root helper. Its protected path binds the child's kernel observation.
    ///
    /// # Errors
    /// Rejects non-root callers, a missing authenticated origin, a changed
    /// process identity, or any failure sealing the read-only root vnode.
    pub fn create(
        directory: &std::path::Path,
        descriptor: &NativeDescriptor,
        helper_token: HelperAuditToken,
        supervisor: &ProcessIdentity,
        supervisor_executable: &std::path::Path,
        system_taskgated_authenticated: bool,
    ) -> Result<Self, BackendError> {
        #[cfg(target_os = "macos")]
        {
            let current = current_identity()?;
            if current.uid != 0
                || current.gid != 0
                || !system_taskgated_authenticated
                || current.pid != supervisor.pid
                || current.start != supervisor.start_time_micros
                || supervisor.uid != descriptor.uid
                || supervisor.gid != descriptor.gid
            {
                return Err(denied(
                    "root launch proof identity or endpoint origin is invalid",
                ));
            }
            require_live_task_access()?;
            descriptor.profile.taskgated.validate()?;
            crate::account::protected_path(supervisor_executable, false)
                .map_err(|_| denied("supervisor executable path is not root-protected"))?;
            let mut bytes = [0; NATIVE_LAUNCH_PROOF_SIZE];
            bytes[..8].copy_from_slice(MAGIC);
            bytes[8..12].copy_from_slice(&2_u32.to_le_bytes());
            bytes[12..16].copy_from_slice(&(NATIVE_LAUNCH_PROOF_SIZE as u32).to_le_bytes());
            put_digest(
                &mut bytes,
                DESCRIPTOR,
                &sha256(&descriptor.encode()?.payload),
            )?;
            put_digest(
                &mut bytes,
                CONTRACT,
                &descriptor.profile.taskgated.digest()?,
            )?;
            bytes[NONCE..NONCE + 16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            for (index, word) in helper_token.wire_words().iter().enumerate() {
                bytes[HELPER_TOKEN + index * 4..HELPER_TOKEN + index * 4 + 4]
                    .copy_from_slice(&word.to_le_bytes());
            }
            for (offset, value) in [
                (SUPERVISOR_PID, supervisor.pid),
                (UID, descriptor.uid),
                (GID, descriptor.gid),
                (ENDPOINT, 1),
            ] {
                bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            bytes[SUPERVISOR_BIRTH..SUPERVISOR_BIRTH + 8]
                .copy_from_slice(&supervisor.start_time_micros.to_le_bytes());
            for (offset, digest) in [
                (RUNNER, &descriptor.runner_sha256),
                (INHERIT, &descriptor.inherit_helper_sha256),
                (CAPABILITIES, &descriptor.assurance.inherited_capabilities),
                (SUPERVISOR, &descriptor.supervisor_sha256),
                (
                    NATIVE_CAPABILITIES,
                    &descriptor.assurance.native_capabilities,
                ),
            ] {
                put_digest(&mut bytes, offset, digest)?;
            }
            put_digest(
                &mut bytes,
                SUPERVISOR_PATH,
                &sha256(supervisor_executable.as_os_str().as_encoded_bytes()),
            )?;
            validate_record(&bytes)?;
            let fd = seal_root_file(directory, &bytes)?;
            // Re-read through the same authority checks used by the supervisor.
            if read_protected_record(&fd)? != bytes {
                return Err(denied("sealed proof bytes changed"));
            }
            Ok(Self {
                fd,
                digest: sha256(&bytes),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (
                directory,
                descriptor,
                helper_token,
                supervisor,
                supervisor_executable,
                system_taskgated_authenticated,
            );
            Err(BackendError::Unsupported(
                "root launch proof requires macOS".into(),
            ))
        }
    }

    /// Digest to place in the root-authenticated launch document.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
    /// Borrow the high descriptor without changing FD6 or its lease lock.
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
    /// Transfer ownership to the credential-drop handoff.
    #[must_use]
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }
}

#[cfg(all(feature = "runtime", target_os = "macos"))]
fn put_digest(
    bytes: &mut [u8; NATIVE_LAUNCH_PROOF_SIZE],
    offset: usize,
    digest: &str,
) -> Result<(), BackendError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(denied("launch proof requires canonical SHA256 digests"));
    }
    for (index, pair) in digest.as_bytes().chunks_exact(2).enumerate() {
        let nibble = |byte: u8| {
            if byte <= b'9' {
                byte - b'0'
            } else {
                byte - b'a' + 10
            }
        };
        bytes[offset + index] = nibble(pair[0]) * 16 + nibble(pair[1]);
    }
    Ok(())
}

#[cfg(all(feature = "runtime", target_os = "macos"))]
unsafe extern "C" {
    // Public mach/task.h and mach/mach_port.h typedef these arguments as
    // 32-bit names and natural_t values. libc does not expose every Mach MIG
    // entry point, so keep this small declaration at the native boundary.
    fn task_get_special_port(
        task: u32,
        selector: libc::c_int,
        port: *mut u32,
    ) -> libc::kern_return_t;
    fn mach_port_type(task: u32, name: u32, kind: *mut u32) -> libc::kern_return_t;
    fn mach_port_deallocate(task: u32, name: u32) -> libc::kern_return_t;
}

#[cfg(all(feature = "runtime", target_os = "macos"))]
fn require_live_task_access() -> Result<(), BackendError> {
    let mut port = 0;
    // Public task_special_ports.h defines TASK_ACCESS_PORT as9. The getter
    // creates a reference in this task only; names never cross processes.
    #[allow(deprecated)]
    // SAFETY: mach_task_self_ is initialized by libSystem before Rust entry.
    let task = unsafe { libc::mach_task_self_ };
    // SAFETY: own task and writable mach_port_t storage.
    let result = unsafe { task_get_special_port(task, 9, &raw mut port) };
    let mut kind = 0;
    // SAFETY: the query uses the name returned to this IPC namespace.
    let kind_result = if result == 0 && port != 0 && port != u32::MAX {
        unsafe { mach_port_type(task, port, &raw mut kind) }
    } else {
        -1
    };
    // SAFETY: release exactly the getter-owned reference, even after rejection.
    let released = if port != 0 && port != u32::MAX {
        unsafe { mach_port_deallocate(task, port) }
    } else {
        0
    };
    if result != 0 || kind_result != 0 || kind != (1 << 16) || released != 0 {
        return Err(denied("root task-access slot is not a live send right"));
    }
    Ok(())
}

#[cfg(all(feature = "runtime", target_os = "macos"))]
fn seal_root_file(
    directory: &std::path::Path,
    bytes: &[u8; NATIVE_LAUNCH_PROOF_SIZE],
) -> Result<OwnedFd, BackendError> {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    let directory = std::ffi::CString::new(directory.as_os_str().as_bytes())
        .map_err(|_| denied("proof directory contains NUL"))?;
    // SAFETY: NUL-terminated path and fixed flags; result becomes uniquely owned.
    let raw = unsafe {
        libc::open(
            directory.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io_error("open proof directory", io::Error::last_os_error()));
    }
    // SAFETY: open returned a newly owned descriptor.
    let directory = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    let metadata = directory
        .metadata()
        .map_err(|error| io_error("inspect proof directory", error))?;
    if !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.gid() != 0
        || metadata.mode() & 0o022 != 0
    {
        return Err(denied("proof directory is not root-protected"));
    }
    let name = std::ffi::CString::new(format!(".native-proof-{}", uuid::Uuid::new_v4()))
        .map_err(|_| denied("invalid proof name"))?;
    // SAFETY: fixed child name, owned directory, exclusive creation without links.
    let raw = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if raw < 0 {
        return Err(io_error(
            "create root launch proof",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: successful exclusive open creates one new owned descriptor.
    let mut writer = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    let result = (|| {
        // Force the exact mode despite a restrictive inherited umask.
        // SAFETY: operations apply only to this just-created owned file.
        if unsafe { libc::fchmod(writer.as_raw_fd(), 0o600) } != 0
            || unsafe { libc::fchown(writer.as_raw_fd(), 0, 0) } != 0
        {
            return Err(io_error(
                "set proof owner and mode",
                io::Error::last_os_error(),
            ));
        }
        writer
            .write_all(bytes)
            .map_err(|error| io_error("write root launch proof", error))?;
        // SAFETY: the exclusive child path remains in the held root directory.
        let raw = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io_error(
                "reopen root launch proof read-only",
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: openat returned a fresh read-only descriptor owned here.
        let reader = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
        let written = writer
            .metadata()
            .map_err(|error| io_error("inspect written proof", error))?;
        let reopened = reader
            .metadata()
            .map_err(|error| io_error("inspect reopened proof", error))?;
        if written.dev() != reopened.dev()
            || written.ino() != reopened.ino()
            || written.nlink() != 1
            || reopened.nlink() != 1
        {
            return Err(denied("root launch proof inode changed while sealing"));
        }
        duplicate_high(reader.as_raw_fd())
    })();
    // Unlink even on failure, and close every writable owner before returning.
    // SAFETY: only the unique name exclusively created above is removed.
    let unlinked = unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) };
    drop(writer);
    if unlinked != 0 {
        return Err(io_error(
            "unlink root launch proof",
            io::Error::last_os_error(),
        ));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> [u8; NATIVE_LAUNCH_PROOF_SIZE] {
        let mut bytes = [0; NATIVE_LAUNCH_PROOF_SIZE];
        bytes[..8].copy_from_slice(MAGIC);
        for (offset, value) in [
            (8, 2_u32),
            (12, NATIVE_LAUNCH_PROOF_SIZE as u32),
            (SUPERVISOR_PID, 123),
            (UID, 62_001),
            (GID, 62_001),
            (ENDPOINT, 1),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[NONCE] = 1;
        bytes[SUPERVISOR_BIRTH..SUPERVISOR_BIRTH + 8].copy_from_slice(&456_u64.to_le_bytes());
        bytes
    }

    #[test]
    fn canonical_record_rejects_versions_reserved_bytes_and_identity_changes() {
        let bytes = record();
        assert!(validate_record(&bytes).is_ok());
        for offset in [0, 8, 12, UID, GID, ENDPOINT, RESERVED] {
            let mut changed = bytes;
            changed[offset] ^= 0x80;
            assert!(
                validate_record(&changed).is_err(),
                "accepted altered offset {offset}"
            );
        }
        let mut changed = bytes;
        changed[NONCE..NONCE + 16].fill(0);
        assert!(validate_record(&changed).is_err());
    }

    #[test]
    fn anonymous_or_linked_files_cannot_create_authenticated_proof()
    -> Result<(), Box<dyn std::error::Error>> {
        let pipe_file: OwnedFd = File::open("/dev/null")?.into();
        assert!(read_protected_record(&pipe_file).is_err());
        let temporary: OwnedFd = tempfile::tempfile()?.into();
        assert!(read_protected_record(&temporary).is_err());
        Ok(())
    }

    #[test]
    fn canonical_fixture_matches_c_field_offsets() {
        let bytes = include_bytes!("../tests/fixtures/native-launch-proof-v2.bin.fixture");
        assert_eq!(bytes.len(), NATIVE_LAUNCH_PROOF_SIZE);
        assert!(validate_record(bytes).is_ok());
        assert_eq!(u32_at(bytes, SUPERVISOR_PID), 12345);
        assert_eq!(u32_at(bytes, UID), 62001);
        assert_eq!(u64_at(bytes, SUPERVISOR_BIRTH), 1_700_000_000_123_456);
        assert_eq!(u32_at(bytes, HELPER_TOKEN + 28), 0x1020_3047);
        assert_eq!(hex(&bytes[DESCRIPTOR..DESCRIPTOR + 32]), "11".repeat(32));
        for (offset, value) in [
            (RUNNER, 0x31),
            (INHERIT, 0x32),
            (CAPABILITIES, 0x33),
            (SUPERVISOR, 0x34),
            (NATIVE_CAPABILITIES, 0x35),
            (SUPERVISOR_PATH, 0x36),
        ] {
            assert_eq!(&bytes[offset..offset + 32], &[value; 32]);
        }
    }
}
