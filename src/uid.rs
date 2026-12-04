// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Dedicated macOS account admission, complete process inspection, and cleanup.
//!
//! The caller authenticates the account lease and disables every source of new
//! launches before cleanup. A numeric UID alone is not proof of account ownership.
//! Inspection never supplies PIDs for a later privileged signal: that would race
//! PID reuse. Signaling occurs only after the calling process has permanently
//! adopted the dedicated account, so the kernel checks the target's credentials.

use serde::Serialize;
use std::io;
use std::time::{Duration, Instant};
use thiserror::Error;

/// First numeric UID/GID reserved by this driver for newly allocated accounts.
pub const MIN_DEDICATED_ID: u32 = 62_000;
/// Last numeric UID/GID reserved by this driver for newly allocated accounts.
pub const MAX_DEDICATED_ID: u32 = 62_999;

/// A driver-range UID checked against the authenticated operator's UID.
///
/// There is deliberately no deserializer or unchecked conversion. Persistent
/// leases must reconstruct this type using their independently verified operator
/// identity; accepting a caller-supplied operator UID would bypass that check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DedicatedUid {
    uid: u32,
    operator_uid: u32,
}

impl DedicatedUid {
    /// Admit a driver-range UID distinct from the operator and root.
    ///
    /// # Errors
    /// Returns an error for a UID outside the dedicated range or equal to the
    /// operator UID. The caller must separately verify the account's lease.
    pub fn new(uid: u32, operator_uid: u32) -> Result<Self, UidError> {
        if !(MIN_DEDICATED_ID..=MAX_DEDICATED_ID).contains(&uid) || uid == operator_uid {
            return Err(UidError::InvalidUid { uid, operator_uid });
        }
        Ok(Self { uid, operator_uid })
    }

    /// Return the admitted numeric UID.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.uid
    }
}

/// Process identity and credentials captured from one complete BSD record.
///
/// Start time disambiguates a reused PID in evidence. These observations are
/// never authorization to signal the PID from a privileged process.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UidProcess {
    /// Positive process identifier observed by the kernel.
    pub pid: i32,
    /// Process start time, seconds since the Unix epoch.
    pub start_time_seconds: u64,
    /// Microsecond component of the process start time.
    pub start_time_microseconds: u64,
    /// Real user identity.
    pub real_uid: u32,
    /// Effective user identity.
    pub effective_uid: u32,
    /// Saved user identity, which can survive effective-ID changes.
    pub saved_uid: u32,
    /// Real group identity.
    pub real_gid: u32,
    /// Effective group identity.
    pub effective_gid: u32,
    /// Saved group identity.
    pub saved_gid: u32,
}

impl UidProcess {
    /// Whether any user credential retains the dedicated account's identity.
    #[must_use]
    pub fn retains_uid(&self, uid: DedicatedUid) -> bool {
        [self.real_uid, self.effective_uid, self.saved_uid].contains(&uid.get())
    }
}

/// SHORTBSDINFO exposes these credentials across user identities without the
/// privileged full BSD query. It has no birth time, so retained processes still
/// require full records before they can appear in the account inventory.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Eq, PartialEq)]
struct ProcessCredentials {
    pid: i32,
    real_uid: u32,
    effective_uid: u32,
    saved_uid: u32,
    real_gid: u32,
    effective_gid: u32,
    saved_gid: u32,
}

#[cfg(any(target_os = "macos", test))]
impl ProcessCredentials {
    fn from_process(record: &UidProcess) -> Self {
        Self {
            pid: record.pid,
            real_uid: record.real_uid,
            effective_uid: record.effective_uid,
            saved_uid: record.saved_uid,
            real_gid: record.real_gid,
            effective_gid: record.effective_gid,
            saved_gid: record.saved_gid,
        }
    }

    fn retains_uid(&self, uid: DedicatedUid) -> bool {
        [self.real_uid, self.effective_uid, self.saved_uid].contains(&uid.get())
    }

    fn validate(&self, pid: i32) -> Result<(), UidError> {
        if pid <= 0 || self.pid != pid {
            return Err(UidError::InvalidRecord {
                pid,
                reason: "short credential record pid mismatch",
            });
        }
        Ok(())
    }
}

/// The collector needs complete PID lists, public credentials for every PID,
/// and full birth-time records only for accounts that retain the leased UID.
/// Keeping these reads injectable permits deterministic exit/reuse races in
/// tests without signaling a process or creating a privileged account.
#[cfg(any(target_os = "macos", test))]
trait UidInventoryReader {
    fn pids(&mut self) -> Result<Vec<i32>, UidError>;
    fn credentials(&mut self, pid: i32) -> Result<Option<ProcessCredentials>, UidError>;
    fn process(&mut self, pid: i32) -> Result<Option<UidProcess>, UidError>;
}

#[cfg(any(target_os = "macos", test))]
fn collect_uid_processes(
    uid: DedicatedUid,
    reader: &mut impl UidInventoryReader,
) -> Result<Vec<UidProcess>, UidError> {
    const INSPECTION_ATTEMPTS: usize = 8;
    let mut previous = None;
    'scan: for _ in 0..INSPECTION_ATTEMPTS {
        let before = reader.pids()?;
        let mut retained = Vec::new();
        for pid in &before {
            // Other accounts' processes come and go; one that exits during
            // the scan holds no UID. Only the leased UID's set must agree.
            let Some(first) = reader.credentials(*pid)? else {
                continue;
            };
            first.validate(*pid)?;
            let record = if first.retains_uid(uid) {
                let Some(record) = reader.process(*pid)? else {
                    continue;
                };
                validate_record(*pid, &record)?;
                Some(record)
            } else {
                None
            };
            // A PID can acquire or discard a saved UID between the filter and
            // full query, so recheck it. A change that touches the leased UID
            // invalidates the entire attempted scan.
            let Some(after) = reader.credentials(*pid)? else {
                continue;
            };
            after.validate(*pid)?;
            let changed = first != after
                || record
                    .as_ref()
                    .is_some_and(|record| ProcessCredentials::from_process(record) != first);
            if changed && (first.retains_uid(uid) || after.retains_uid(uid)) {
                previous = None;
                continue 'scan;
            }
            retained.extend(record);
        }
        // A PID that appeared during the scan was not read. Rescan if it holds
        // the leased UID or exits before it can be read.
        for pid in reader.pids()? {
            if before.contains(&pid) {
                continue;
            }
            let Some(credentials) = reader.credentials(pid)? else {
                previous = None;
                continue 'scan;
            };
            credentials.validate(pid)?;
            if credentials.retains_uid(uid) {
                previous = None;
                continue 'scan;
            }
        }
        // Two complete scans must agree on every retained process, birth time
        // included. No denied, missing or partial read is filtered away. This
        // remains an observation: the root owner must stop admission and
        // perform its final authoritative sweep before retiring the lease.
        if previous.as_ref() == Some(&retained) {
            return Ok(retained);
        }
        previous = Some(retained);
    }
    Err(UidError::UnstableSnapshot)
}

/// Whether a same-account supervisor may omit only its own process record.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CallerHandling {
    /// Include every process, including the caller when it retains the UID.
    #[default]
    Include,
    /// Exclude `getpid()` only after verifying permanent dedicated credentials.
    ExcludeVerifiedCaller,
}

/// Result of one signal broadcast; neither variant proves cleanup completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum KillOutcome {
    /// The kernel accepted a signal for at least one permitted target.
    SignalSent,
    /// The kernel reported that no permitted target process remained.
    NoPeers,
}

/// Admission, inspection, or credential-drop failure requiring quarantine.
#[derive(Debug, Error)]
pub enum UidError {
    /// The requested UID is outside the driver range or belongs to the operator.
    #[error("uid {uid} is not dedicated or matches operator uid {operator_uid}")]
    InvalidUid { uid: u32, operator_uid: u32 },
    /// Groups must use the same reserved numeric range as dedicated accounts.
    #[error("gid {0} is outside the dedicated range")]
    InvalidGid(u32),
    /// This implementation requires macOS process-inspection interfaces.
    #[error("dedicated account lifecycle requires macOS")]
    UnsupportedPlatform,
    /// A kernel operation failed; the error must never be treated as emptiness.
    #[error("{operation} failed: {source}")]
    System {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    /// Kernel list output was malformed, empty, or larger than the bounded buffer.
    #[error("invalid process list: {0}")]
    InvalidProcessList(&'static str),
    /// A process record was not returned in its entirety.
    #[error("incomplete process record for pid {pid}: got {received} bytes, expected {expected}")]
    IncompleteRecord {
        pid: i32,
        received: i32,
        expected: usize,
    },
    /// A complete record did not describe the requested process identity.
    #[error("invalid process record for pid {pid}: {reason}")]
    InvalidRecord { pid: i32, reason: &'static str },
    /// Process churn prevented consecutive complete, agreeing observations.
    #[error("process inventory did not stabilize; account must remain quarantined")]
    UnstableSnapshot,
    /// The caller still has operator, root, saved, or unrelated group credentials.
    #[error("unsafe cleanup credentials for pid {pid}: {reason}")]
    UnsafeCredentials { pid: i32, reason: &'static str },
    /// Dropping to another account requires the root helper's effective UID.
    #[error("credential drop requires an effective uid of zero")]
    NotRoot,
    /// Credential changes are restricted to a freshly executed cleanup process.
    #[error("credential drop requires exactly one thread, observed {0}")]
    NotSingleThreaded(i32),
}

fn validate_gid(gid: u32) -> Result<(), UidError> {
    if !(MIN_DEDICATED_ID..=MAX_DEDICATED_ID).contains(&gid) {
        return Err(UidError::InvalidGid(gid));
    }
    Ok(())
}

fn validate_record(pid: i32, record: &UidProcess) -> Result<(), UidError> {
    if pid <= 0 || record.pid != pid {
        return Err(UidError::InvalidRecord {
            pid,
            reason: "pid mismatch",
        });
    }
    if record.start_time_microseconds >= 1_000_000 {
        return Err(UidError::InvalidRecord {
            pid,
            reason: "invalid start-time microseconds",
        });
    }
    Ok(())
}

fn validate_permanent_credentials(
    uid: DedicatedUid,
    record: &UidProcess,
    groups: &[u32],
    expected_gid: Option<u32>,
) -> Result<(), UidError> {
    let reject = |reason| UidError::UnsafeCredentials {
        pid: record.pid,
        reason,
    };
    if uid.uid == uid.operator_uid
        || [record.real_uid, record.effective_uid, record.saved_uid]
            .iter()
            .any(|value| *value != uid.get())
    {
        return Err(reject(
            "real, effective, and saved uid must equal the dedicated uid",
        ));
    }
    validate_gid(record.effective_gid)?;
    if record.real_gid != record.effective_gid || record.saved_gid != record.effective_gid {
        return Err(reject("real, effective, and saved gid must agree"));
    }
    if expected_gid.is_some_and(|gid| gid != record.effective_gid) {
        return Err(reject("gid differs from the requested dedicated group"));
    }
    // Darwin may report the primary group after setgroups(0, NULL). Accept
    // that identity only; an additional unrelated group is an ambient grant.
    if groups.iter().any(|gid| *gid != record.effective_gid) {
        return Err(reject("supplementary groups contain an unrelated group"));
    }
    Ok(())
}

/// Inspect all processes retaining the dedicated real, effective, or saved UID.
///
/// The caller must disable new launches before using an empty result to retire
/// an account. This is a complete observation, not an atomic no-future-forks API.
///
/// # Errors
/// Permission failures and incomplete records fail closed. Churn of other
/// accounts' processes is tolerated; a change in the leased UID's processes
/// causes a rescan, and persistent churn there returns `UnstableSnapshot`.
pub fn inspect_uid_processes(uid: DedicatedUid) -> Result<Vec<UidProcess>, UidError> {
    inspect_uid_processes_with_caller(uid, CallerHandling::Include)
}

/// Inspect one process without inferring ownership from a PID alone.
///
/// # Errors
/// Disappearance, permission failures, and incomplete BSD records are errors.
pub fn inspect_process(pid: i32) -> Result<UidProcess, UidError> {
    #[cfg(target_os = "macos")]
    {
        macos::inspect_one(pid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        Err(UidError::UnsupportedPlatform)
    }
}

/// Verify the current process permanently holds the requested dedicated IDs.
///
/// # Errors
/// Returns an error for any unverified, saved-root, or unrelated credential.
pub fn verify_current_credentials(uid: DedicatedUid, gid: u32) -> Result<(), UidError> {
    validate_gid(gid)?;
    #[cfg(target_os = "macos")]
    {
        macos::verify_current(uid, gid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = uid;
        Err(UidError::UnsupportedPlatform)
    }
}

/// Inspect an account, optionally excluding only its verified current supervisor.
///
/// # Errors
/// Returns inspection failures or an error if caller exclusion is requested by
/// a process that has not permanently adopted the dedicated UID/GID.
pub fn inspect_uid_processes_with_caller(
    uid: DedicatedUid,
    caller: CallerHandling,
) -> Result<Vec<UidProcess>, UidError> {
    #[cfg(target_os = "macos")]
    {
        macos::inspect(uid, caller)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (uid, caller);
        Err(UidError::UnsupportedPlatform)
    }
}

/// Signal this account's peers only after verifying all permanent credentials.
///
/// The broadcast uses the kernel's caller-excluding `kill(-1, SIGKILL)`. The caller
/// must authenticate the lease and stop admission first. Repeat inspection after
/// this call; a successful broadcast does not prove every descendant has exited.
///
/// # Errors
/// Refuses root, retained operator credentials, saved root IDs, and unrelated
/// groups. Any credential-query or signal error is returned without fallback.
pub fn kill_own_uid_peers(uid: DedicatedUid) -> Result<KillOutcome, UidError> {
    #[cfg(target_os = "macos")]
    {
        macos::kill_peers(uid, None)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = uid;
        Err(UidError::UnsupportedPlatform)
    }
}

/// Signal this account's peers until a complete inventory finds none, or until
/// `wait` has passed. Returns whether the account was seen empty.
///
/// One broadcast does not reach a child that is still being forked, so a
/// workload that keeps forking outlives it; each further pass signals what the
/// last one missed. An inventory that cannot settle because processes are
/// still dying counts as not empty yet. A caller that retires the account must
/// still make its own complete inspection afterwards.
///
/// # Errors
/// Returns the credential or signal error of a broadcast, and any inspection
/// error other than an unstable snapshot.
pub fn sweep_own_uid_peers(uid: DedicatedUid, wait: Duration) -> Result<bool, UidError> {
    sweep_until_empty(
        wait,
        || kill_own_uid_peers(uid),
        || inspect_uid_processes_with_caller(uid, CallerHandling::ExcludeVerifiedCaller),
        std::thread::sleep,
    )
}

fn sweep_until_empty(
    wait: Duration,
    mut kill: impl FnMut() -> Result<KillOutcome, UidError>,
    mut inspect: impl FnMut() -> Result<Vec<UidProcess>, UidError>,
    mut pause: impl FnMut(Duration),
) -> Result<bool, UidError> {
    let deadline = Instant::now() + wait;
    loop {
        kill()?;
        match inspect() {
            Ok(remaining) if remaining.is_empty() => return Ok(true),
            Ok(_) | Err(UidError::UnstableSnapshot) => {}
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        pause(Duration::from_millis(10));
    }
}

/// Permanently drop a root cleanup process to the account, then signal its peers.
///
/// Call only in a freshly executed cleanup command before starting an async
/// runtime or other threads. This function is not a `pre_exec` callback: it uses
/// Rust allocation and errors, which are unsuitable between fork and exec in a
/// multithreaded parent. The helper must exit after success or failure, including
/// a partial credential-drop failure. Lease authentication belongs to the caller.
///
/// # Errors
/// Requires effective root and a single thread before the drop. It checks the
/// GID range, every credential syscall, and the resulting complete BSD record
/// before signaling. A failed drop never proceeds to the broadcast.
pub fn drop_and_kill(uid: DedicatedUid, gid: u32) -> Result<KillOutcome, UidError> {
    validate_gid(gid)?;
    #[cfg(target_os = "macos")]
    {
        macos::drop_and_kill(uid, gid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = uid;
        Err(UidError::UnsupportedPlatform)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::{
        mem::{MaybeUninit, size_of},
        ptr,
    };

    // sys/proc_info.h exports this public flavor, absent from libc's constants.
    const PROC_ALL_PIDS: u32 = 1;
    const MAX_PID_SLOTS: usize = 1_048_576;
    // PROC_ALL_PIDS includes exited children until their parents reap them.
    // BSD and SHORTBSDINFO need a nonzero argument to inspect those zombies;
    // otherwise an unrelated zombie repeatedly looks like a vanished process
    // and prevents the complete UID inventory from stabilizing. Keep their
    // credentials in the snapshot rather than treating ESRCH as absence.
    const INCLUDE_ZOMBIES: u64 = 1;

    enum FullRecordMode {
        // Identity callers use absence to detect a stopped supervisor, so they
        // must not accept an exited process awaiting its parent's wait call.
        LiveOnly,
        // Complete account inventories retain credentials until final reaping.
        IncludeZombies,
    }

    fn system(operation: &'static str) -> UidError {
        UidError::System {
            operation,
            source: io::Error::last_os_error(),
        }
    }

    fn clear_errno() {
        // SAFETY: __error returns this thread's valid errno cell on macOS.
        unsafe {
            *libc::__error() = 0;
        }
    }

    fn current_pid() -> i32 {
        // SAFETY: getpid has no pointer arguments or preconditions.
        unsafe { libc::getpid() }
    }

    fn all_pids() -> Result<Vec<i32>, UidError> {
        clear_errno();
        // SAFETY: a null buffer and zero size request the required byte count.
        let estimate = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, ptr::null_mut(), 0) };
        if estimate <= 0 {
            return Err(system("proc_listpids size"));
        }
        let mut slots = (estimate as usize / size_of::<i32>()).saturating_add(64);
        loop {
            if slots > MAX_PID_SLOTS {
                return Err(UidError::InvalidProcessList("capacity limit"));
            }
            let mut pids = vec![0_i32; slots];
            let bytes = i32::try_from(pids.len() * size_of::<i32>())
                .map_err(|_| UidError::InvalidProcessList("byte count overflow"))?;
            clear_errno();
            // SAFETY: pids is initialized, aligned storage for bytes writable
            // bytes; this public API returns a byte count, not a PID count.
            let received =
                unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, pids.as_mut_ptr().cast(), bytes) };
            if received <= 0 {
                return Err(system("proc_listpids"));
            }
            if received > bytes || !(received as usize).is_multiple_of(size_of::<i32>()) {
                return Err(UidError::InvalidProcessList("invalid returned byte count"));
            }
            if received == bytes {
                slots = slots.saturating_mul(2);
                continue;
            }
            pids.truncate(received as usize / size_of::<i32>());
            if pids.iter().any(|pid| *pid < 0) {
                return Err(UidError::InvalidProcessList("negative pid"));
            }
            // PID zero is the kernel, which cannot retain a dedicated user ID.
            // Empty buffer slots also contain zero; neither is a user process.
            pids.retain(|pid| *pid != 0);
            pids.sort_unstable();
            if pids.windows(2).any(|pair| pair.first() == pair.get(1)) {
                return Err(UidError::InvalidProcessList("duplicate pid"));
            }
            if !pids.contains(&current_pid()) {
                return Err(UidError::InvalidProcessList(
                    "caller missing from inventory",
                ));
            }
            return Ok(pids);
        }
    }

    fn process(pid: i32, mode: FullRecordMode) -> Result<Option<UidProcess>, UidError> {
        let mut raw = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let expected = size_of::<libc::proc_bsdinfo>();
        let bytes = i32::try_from(expected)
            .map_err(|_| UidError::InvalidProcessList("BSD record too large"))?;
        clear_errno();
        // SAFETY: raw provides correctly aligned, writable storage of exactly
        // the public proc_bsdinfo ABI size. Only a complete result is consumed.
        let received = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                match mode {
                    FullRecordMode::LiveOnly => 0,
                    FullRecordMode::IncludeZombies => INCLUDE_ZOMBIES,
                },
                raw.as_mut_ptr().cast(),
                bytes,
            )
        };
        if received <= 0 {
            let source = io::Error::last_os_error();
            if source.raw_os_error() == Some(libc::ESRCH) {
                return Ok(None);
            }
            return Err(UidError::System {
                operation: "proc_pidinfo BSD record",
                source,
            });
        }
        if received != bytes {
            return Err(UidError::IncompleteRecord {
                pid,
                received,
                expected,
            });
        }
        // SAFETY: the initialized scalar-only ABI structure was filled with the
        // expected byte count. The PID and timestamp are validated below.
        let raw = unsafe { raw.assume_init() };
        let observed_pid = i32::try_from(raw.pbi_pid).map_err(|_| UidError::InvalidRecord {
            pid,
            reason: "pid overflow",
        })?;
        let record = UidProcess {
            pid: observed_pid,
            start_time_seconds: raw.pbi_start_tvsec,
            start_time_microseconds: raw.pbi_start_tvusec,
            real_uid: raw.pbi_ruid,
            effective_uid: raw.pbi_uid,
            saved_uid: raw.pbi_svuid,
            real_gid: raw.pbi_rgid,
            effective_gid: raw.pbi_gid,
            saved_gid: raw.pbi_svgid,
        };
        validate_record(pid, &record)?;
        Ok(Some(record))
    }

    fn process_credentials(pid: i32) -> Result<Option<ProcessCredentials>, UidError> {
        let mut raw = MaybeUninit::<libc::proc_bsdshortinfo>::zeroed();
        let expected = size_of::<libc::proc_bsdshortinfo>();
        let bytes = i32::try_from(expected)
            .map_err(|_| UidError::InvalidProcessList("short BSD record too large"))?;
        clear_errno();
        // SAFETY: libc exposes the public SDK struct and flavor. The complete
        // scalar-only result is consumed only after its exact ABI size matches.
        let received = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDT_SHORTBSDINFO,
                INCLUDE_ZOMBIES,
                raw.as_mut_ptr().cast(),
                bytes,
            )
        };
        if received <= 0 {
            let source = io::Error::last_os_error();
            if source.raw_os_error() == Some(libc::ESRCH) {
                return Ok(None);
            }
            return Err(UidError::System {
                operation: "proc_pidinfo short BSD credentials",
                source,
            });
        }
        if received != bytes {
            return Err(UidError::IncompleteRecord {
                pid,
                received,
                expected,
            });
        }
        // SAFETY: the complete public ABI record was initialized by the kernel.
        let raw = unsafe { raw.assume_init() };
        let observed_pid = i32::try_from(raw.pbsi_pid).map_err(|_| UidError::InvalidRecord {
            pid,
            reason: "short credential record pid overflow",
        })?;
        let record = ProcessCredentials {
            pid: observed_pid,
            real_uid: raw.pbsi_ruid,
            effective_uid: raw.pbsi_uid,
            saved_uid: raw.pbsi_svuid,
            real_gid: raw.pbsi_rgid,
            effective_gid: raw.pbsi_gid,
            saved_gid: raw.pbsi_svgid,
        };
        record.validate(pid)?;
        Ok(Some(record))
    }

    struct KernelInventory;

    impl UidInventoryReader for KernelInventory {
        fn pids(&mut self) -> Result<Vec<i32>, UidError> {
            all_pids()
        }

        fn credentials(&mut self, pid: i32) -> Result<Option<ProcessCredentials>, UidError> {
            process_credentials(pid)
        }

        fn process(&mut self, pid: i32) -> Result<Option<UidProcess>, UidError> {
            process(pid, FullRecordMode::IncludeZombies)
        }
    }

    fn current_process() -> Result<UidProcess, UidError> {
        let pid = current_pid();
        process(pid, FullRecordMode::LiveOnly)?.ok_or(UidError::UnsafeCredentials {
            pid,
            reason: "caller record disappeared",
        })
    }

    pub(super) fn inspect_one(pid: i32) -> Result<UidProcess, UidError> {
        if pid <= 0 {
            return Err(UidError::InvalidRecord {
                pid,
                reason: "nonpositive pid",
            });
        }
        process(pid, FullRecordMode::LiveOnly)?.ok_or(UidError::InvalidRecord {
            pid,
            reason: "process disappeared",
        })
    }

    pub(super) fn verify_current(uid: DedicatedUid, gid: u32) -> Result<(), UidError> {
        verified_caller(uid, Some(gid)).map(|_| ())
    }

    fn supplementary_groups() -> Result<Vec<u32>, UidError> {
        // SAFETY: getgroups with a null buffer and zero count queries capacity.
        let count = unsafe { libc::getgroups(0, ptr::null_mut()) };
        if count < 0 {
            return Err(system("getgroups size"));
        }
        if count > 1024 {
            return Err(UidError::InvalidProcessList("group count exceeds limit"));
        }
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut groups = vec![0_u32; count as usize];
        // SAFETY: storage holds count gid_t elements; Darwin gid_t is u32.
        let received = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        if received < 0 {
            return Err(system("getgroups"));
        }
        if received > count {
            return Err(UidError::InvalidProcessList("group count increased"));
        }
        groups.truncate(received as usize);
        Ok(groups)
    }

    fn verified_caller(uid: DedicatedUid, gid: Option<u32>) -> Result<i32, UidError> {
        let record = current_process()?;
        validate_permanent_credentials(uid, &record, &supplementary_groups()?, gid)?;
        Ok(record.pid)
    }

    pub(super) fn inspect(
        uid: DedicatedUid,
        caller: CallerHandling,
    ) -> Result<Vec<UidProcess>, UidError> {
        let excluded = match caller {
            CallerHandling::Include => None,
            CallerHandling::ExcludeVerifiedCaller => Some(verified_caller(uid, None)?),
        };
        let records = collect_uid_processes(uid, &mut KernelInventory)?;
        if let Some(pid) = excluded {
            // Credentials may change while another thread scans the host. Do
            // not apply a previously authorized caller exclusion after that
            // authority has changed; the final root sweep still includes all.
            if verified_caller(uid, None)? != pid {
                return Err(UidError::UnsafeCredentials {
                    pid,
                    reason: "caller changed during process inventory",
                });
            }
        }
        Ok(records
            .into_iter()
            .filter(|record| Some(record.pid) != excluded)
            .collect())
    }

    pub(super) fn kill_peers(uid: DedicatedUid, gid: Option<u32>) -> Result<KillOutcome, UidError> {
        verified_caller(uid, gid)?;
        // libc's kill() is the POSIX (UNIX2003) variant, and XNU then includes
        // the caller in a -1 broadcast. Every caller must survive to verify or
        // report cleanup, so request the kill syscall's legacy semantics
        // (posix = 0), which exclude the calling process.
        const SYS_KILL: libc::c_int = 37;
        // SAFETY: integer-only syscall arguments. The permanent credential gate
        // above is essential: -1 as root has machine-wide scope. As the leased
        // non-root UID, the kernel authorizes each target.
        let result = unsafe { libc::syscall(SYS_KILL, -1, libc::SIGKILL, 0) };
        if result == 0 {
            return Ok(KillOutcome::SignalSent);
        }
        let source = io::Error::last_os_error();
        if source.raw_os_error() == Some(libc::ESRCH) {
            return Ok(KillOutcome::NoPeers);
        }
        Err(UidError::System {
            operation: "signal dedicated uid peers",
            source,
        })
    }

    pub(super) fn drop_and_kill(uid: DedicatedUid, gid: u32) -> Result<KillOutcome, UidError> {
        // SAFETY: geteuid has no pointer arguments or preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return Err(UidError::NotRoot);
        }
        let pid = current_pid();
        let mut task = MaybeUninit::<libc::proc_taskinfo>::zeroed();
        let expected = size_of::<libc::proc_taskinfo>();
        let bytes = i32::try_from(expected)
            .map_err(|_| UidError::InvalidProcessList("task record too large"))?;
        clear_errno();
        // SAFETY: task is aligned, initialized storage for the taskinfo ABI.
        let received = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTASKINFO,
                0,
                task.as_mut_ptr().cast(),
                bytes,
            )
        };
        if received <= 0 {
            return Err(system("proc_pidinfo thread count"));
        }
        if received != bytes {
            return Err(UidError::IncompleteRecord {
                pid,
                received,
                expected,
            });
        }
        // SAFETY: a full scalar-only task record was returned into valid storage.
        let threads = unsafe { task.assume_init() }.pti_threadnum;
        if threads != 1 {
            return Err(UidError::NotSingleThreaded(threads));
        }
        // SAFETY: zero groups requires no group array. This runs only in the
        // cleanup executable, before it creates threads or executes workload.
        if unsafe { libc::setgroups(0, ptr::null()) } != 0 {
            return Err(system("clear supplementary groups"));
        }
        // SAFETY: integer identity syscalls; root is dropped last because group
        // changes need its authority. Each failure stops before any broadcast.
        if unsafe { libc::setgid(gid) } != 0 {
            return Err(system("set dedicated gid"));
        }
        // SAFETY: privileged setuid on Darwin changes real/effective/saved UID.
        if unsafe { libc::setuid(uid.get()) } != 0 {
            return Err(system("set dedicated uid"));
        }
        kill_peers(uid, Some(gid))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{
            process::{Child, Command},
            time::{Duration, Instant},
        };

        // A failed assertion must still reap the child, including failures
        // while waiting for its exit. No unrelated process is ever signaled.
        struct ReapChild(Child);

        impl Drop for ReapChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        #[test]
        fn zombie_inventory_preserves_live_process_inspection()
        -> Result<(), Box<dyn std::error::Error>> {
            let mut child = ReapChild(Command::new("/usr/bin/true").spawn()?);
            let pid = i32::try_from(child.0.id())?;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let mut info = MaybeUninit::<libc::siginfo_t>::zeroed();
                // SAFETY: this PID names our unreaped child and info is exact,
                // writable siginfo storage. WNOWAIT preserves its zombie so
                // the subsequent production queries must inspect that state.
                let result = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        child.0.id(),
                        info.as_mut_ptr(),
                        libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                    )
                };
                if result != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                // SAFETY: waitid succeeded and initialized the output. A zero
                // PID indicates that WNOHANG has not observed an exit yet.
                let info = unsafe { info.assume_init() };
                if info.si_pid == pid {
                    assert_eq!(info.si_code, libc::CLD_EXITED);
                    assert_eq!(info.si_status, 0);
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(
                        io::Error::new(io::ErrorKind::TimedOut, "child did not exit").into(),
                    );
                }
                std::thread::sleep(Duration::from_millis(5));
            }

            assert!(all_pids()?.contains(&pid));
            let short = process_credentials(pid)?.ok_or("zombie short credentials missing")?;
            let full = KernelInventory
                .process(pid)?
                .ok_or("zombie full credentials missing")?;
            assert_eq!(short, ProcessCredentials::from_process(&full));
            let live_caller = current_process()?;
            assert_eq!(inspect_process(current_pid())?, live_caller);
            let mut caller = ProcessCredentials::from_process(&live_caller);
            caller.pid = pid;
            assert_eq!(short, caller);
            assert!(full.start_time_seconds > 0);
            assert!(matches!(
                inspect_process(pid),
                Err(UidError::InvalidRecord {
                    pid: observed_pid,
                    reason: "process disappeared",
                }) if observed_pid == pid
            ));
            assert!(child.0.wait()?.success());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    #[derive(Default)]
    struct InventoryFixture {
        records: BTreeMap<i32, UidProcess>,
        pid_reads: VecDeque<Result<Vec<i32>, UidError>>,
        short_reads: BTreeMap<i32, VecDeque<Result<Option<ProcessCredentials>, UidError>>>,
        full_reads: BTreeMap<i32, VecDeque<Result<Option<UidProcess>, UidError>>>,
        full_queries: Vec<i32>,
    }

    impl InventoryFixture {
        fn new(records: impl IntoIterator<Item = UidProcess>) -> Self {
            Self {
                records: records
                    .into_iter()
                    .map(|record| (record.pid, record))
                    .collect(),
                ..Self::default()
            }
        }

        fn short(
            &mut self,
            pid: i32,
            reads: impl IntoIterator<Item = Result<Option<ProcessCredentials>, UidError>>,
        ) {
            self.short_reads.insert(pid, reads.into_iter().collect());
        }

        fn full(
            &mut self,
            pid: i32,
            reads: impl IntoIterator<Item = Result<Option<UidProcess>, UidError>>,
        ) {
            self.full_reads.insert(pid, reads.into_iter().collect());
        }
    }

    impl UidInventoryReader for InventoryFixture {
        fn pids(&mut self) -> Result<Vec<i32>, UidError> {
            self.pid_reads
                .pop_front()
                .unwrap_or_else(|| Ok(self.records.keys().copied().collect()))
        }

        fn credentials(&mut self, pid: i32) -> Result<Option<ProcessCredentials>, UidError> {
            self.short_reads
                .get_mut(&pid)
                .and_then(VecDeque::pop_front)
                .unwrap_or_else(|| Ok(self.records.get(&pid).map(ProcessCredentials::from_process)))
        }

        fn process(&mut self, pid: i32) -> Result<Option<UidProcess>, UidError> {
            self.full_queries.push(pid);
            self.full_reads
                .get_mut(&pid)
                .and_then(VecDeque::pop_front)
                .unwrap_or_else(|| Ok(self.records.get(&pid).cloned()))
        }
    }

    fn denied_read() -> UidError {
        UidError::System {
            operation: "fixture process metadata",
            source: io::Error::from_raw_os_error(libc::EPERM),
        }
    }

    fn dedicated() -> DedicatedUid {
        DedicatedUid::new(62_010, 501).expect("test UID is dedicated")
    }

    fn record() -> UidProcess {
        UidProcess {
            pid: 1234,
            start_time_seconds: 1_000,
            start_time_microseconds: 5,
            real_uid: 62_010,
            effective_uid: 62_010,
            saved_uid: 62_010,
            real_gid: 62_010,
            effective_gid: 62_010,
            saved_gid: 62_010,
        }
    }

    #[test]
    fn sweep_repeats_the_broadcast_until_the_account_is_empty() -> Result<(), UidError> {
        // A survivor, then an inventory that cannot settle, then none.
        let mut inventories = VecDeque::from([
            Ok(vec![record()]),
            Err(UidError::UnstableSnapshot),
            Ok(Vec::new()),
        ]);
        let mut broadcasts = 0;
        let mut pauses = 0;
        let emptied = sweep_until_empty(
            Duration::from_secs(60),
            || {
                broadcasts += 1;
                Ok(KillOutcome::SignalSent)
            },
            || inventories.pop_front().unwrap_or_else(|| Ok(Vec::new())),
            |_| pauses += 1,
        )?;
        assert!(emptied);
        assert_eq!((broadcasts, pauses), (3, 2));

        // Out of time with a survivor left: not empty, and not an error.
        let mut broadcasts = 0;
        let emptied = sweep_until_empty(
            Duration::ZERO,
            || {
                broadcasts += 1;
                Ok(KillOutcome::SignalSent)
            },
            || Ok(vec![record()]),
            |_| {},
        )?;
        assert!(!emptied);
        assert_eq!(broadcasts, 1);

        // Any other inspection failure, and a failed broadcast, end the sweep.
        assert!(matches!(
            sweep_until_empty(
                Duration::from_secs(60),
                || Ok(KillOutcome::NoPeers),
                || Err(denied_read()),
                |_| {},
            ),
            Err(UidError::System { .. })
        ));
        assert!(matches!(
            sweep_until_empty(
                Duration::from_secs(60),
                || Err(UidError::NotRoot),
                || Ok(Vec::new()),
                |_| {},
            ),
            Err(UidError::NotRoot)
        ));
        Ok(())
    }

    #[test]
    fn inventory_keeps_saved_uid_without_querying_foreign_full_records() -> Result<(), UidError> {
        let mut saved_only = record();
        saved_only.real_uid = 501;
        saved_only.effective_uid = 501;
        let root = UidProcess {
            pid: 1,
            real_uid: 0,
            effective_uid: 0,
            saved_uid: 0,
            real_gid: 0,
            effective_gid: 0,
            saved_gid: 0,
            ..record()
        };
        let mut fixture = InventoryFixture::new([root, saved_only.clone()]);
        // Full root metadata is denied to the ordinary supervisor. The public
        // credential filter must exclude it without making that denied query.
        fixture.full(1, [Err(denied_read())]);
        assert_eq!(
            collect_uid_processes(dedicated(), &mut fixture)?,
            [saved_only.clone()]
        );
        assert_eq!(fixture.full_queries, [saved_only.pid, saved_only.pid]);
        Ok(())
    }

    #[test]
    fn inventory_never_turns_denied_or_incomplete_reads_into_emptiness() {
        for error in [
            denied_read(),
            UidError::IncompleteRecord {
                pid: 1,
                received: 4,
                expected: 64,
            },
        ] {
            let foreign = UidProcess {
                real_uid: 0,
                effective_uid: 0,
                saved_uid: 0,
                pid: 1,
                ..record()
            };
            let mut fixture = InventoryFixture::new([foreign]);
            fixture.short(1, [Err(error)]);
            assert!(matches!(
                collect_uid_processes(dedicated(), &mut fixture),
                Err(UidError::System { .. } | UidError::IncompleteRecord { .. })
            ));
        }
        let retained = record();
        let mut fixture = InventoryFixture::new([retained.clone()]);
        fixture.full(retained.pid, [Err(denied_read())]);
        assert!(matches!(
            collect_uid_processes(dedicated(), &mut fixture),
            Err(UidError::System { .. })
        ));
        let mut fixture = InventoryFixture::new([retained]);
        fixture.pid_reads.push_back(Err(denied_read()));
        assert!(matches!(
            collect_uid_processes(dedicated(), &mut fixture),
            Err(UidError::System { .. })
        ));
    }

    #[test]
    fn inventory_restarts_after_short_or_full_record_disappears() -> Result<(), UidError> {
        for missing_short in [true, false] {
            let retained = record();
            let mut fixture = InventoryFixture::new([retained.clone()]);
            if missing_short {
                fixture.short(retained.pid, [Ok(None)]);
            } else {
                fixture.full(retained.pid, [Ok(None)]);
            }
            assert_eq!(
                collect_uid_processes(dedicated(), &mut fixture)?,
                [retained]
            );
            // The missing record never counts as the first agreeing snapshot.
            assert_eq!(
                fixture.full_queries.len(),
                if missing_short { 2 } else { 3 }
            );
        }
        Ok(())
    }

    #[test]
    fn inventory_restarts_when_short_credentials_acquire_the_leased_uid() -> Result<(), UidError> {
        let retained = record();
        let mut before = ProcessCredentials::from_process(&retained);
        before.real_uid = 501;
        before.effective_uid = 501;
        before.saved_uid = 501;
        let mut fixture = InventoryFixture::new([retained.clone()]);
        fixture.short(retained.pid, [Ok(Some(before))]);
        assert_eq!(
            collect_uid_processes(dedicated(), &mut fixture)?,
            [retained]
        );
        assert_eq!(fixture.full_queries.len(), 2);
        Ok(())
    }

    #[test]
    fn inventory_restarts_on_short_full_credential_disagreement() -> Result<(), UidError> {
        let retained = record();
        let mut stale = retained.clone();
        stale.saved_uid = 501;
        let mut fixture = InventoryFixture::new([retained.clone()]);
        fixture.full(retained.pid, [Ok(Some(stale))]);
        assert_eq!(
            collect_uid_processes(dedicated(), &mut fixture)?,
            [retained]
        );
        assert_eq!(fixture.full_queries.len(), 3);
        Ok(())
    }

    #[test]
    fn inventory_requires_agreement_after_target_pid_reuse() -> Result<(), UidError> {
        let newest = record();
        let mut replaced = newest.clone();
        replaced.start_time_microseconds -= 1;
        let mut fixture = InventoryFixture::new([newest.clone()]);
        fixture.full(newest.pid, [Ok(Some(replaced))]);
        assert_eq!(collect_uid_processes(dedicated(), &mut fixture)?, [newest]);
        assert_eq!(fixture.full_queries.len(), 3);
        Ok(())
    }

    #[test]
    fn inventory_ignores_foreign_credential_changes_between_scans() -> Result<(), UidError> {
        let retained = record();
        let foreign = UidProcess {
            pid: 1,
            real_uid: 0,
            effective_uid: 0,
            saved_uid: 0,
            ..record()
        };
        let mut earlier = ProcessCredentials::from_process(&foreign);
        earlier.saved_gid = 20;
        let mut fixture = InventoryFixture::new([foreign, retained.clone()]);
        fixture.short(1, [Ok(Some(earlier.clone())), Ok(Some(earlier))]);
        assert_eq!(
            collect_uid_processes(dedicated(), &mut fixture)?,
            [retained]
        );
        // Only the leased UID's processes must agree between scans.
        assert_eq!(fixture.full_queries.len(), 2);
        Ok(())
    }

    #[test]
    fn inventory_tolerates_churn_from_other_accounts() -> Result<(), UidError> {
        let retained = record();
        let foreign = |pid| UidProcess {
            pid,
            real_uid: 501,
            effective_uid: 501,
            saved_uid: 501,
            ..record()
        };
        let mut fixture = InventoryFixture::new([retained.clone(), foreign(3000)]);
        // Every scan sees a foreign PID exit mid-scan and another appear.
        for scan in 0..4 {
            let exiting = 2000 + scan;
            fixture.pid_reads.push_back(Ok(vec![retained.pid, exiting]));
            fixture.short(exiting, [Ok(None)]);
            fixture.pid_reads.push_back(Ok(vec![retained.pid, 3000]));
        }
        assert_eq!(
            collect_uid_processes(dedicated(), &mut fixture)?,
            std::slice::from_ref(&retained)
        );
        assert_eq!(fixture.full_queries.len(), 2);

        // A PID that appears holding the leased UID, or exits before it can
        // be read, still forces a rescan.
        for exits_before_read in [false, true] {
            let other = UidProcess {
                pid: retained.pid + 1,
                ..retained.clone()
            };
            let mut fixture = InventoryFixture::new([retained.clone(), other.clone()]);
            fixture.pid_reads.push_back(Ok(vec![retained.pid]));
            if exits_before_read {
                fixture.short(other.pid, [Ok(None)]);
            }
            assert_eq!(
                collect_uid_processes(dedicated(), &mut fixture)?,
                [retained.clone(), other]
            );
            assert_eq!(
                fixture
                    .full_queries
                    .iter()
                    .filter(|pid| **pid == retained.pid)
                    .count(),
                3
            );
        }
        Ok(())
    }

    #[test]
    fn inventory_rejects_malformed_short_identity_and_target_birth_time() {
        let retained = record();
        let mut wrong_pid = ProcessCredentials::from_process(&retained);
        wrong_pid.pid += 1;
        let mut fixture = InventoryFixture::new([retained.clone()]);
        fixture.short(retained.pid, [Ok(Some(wrong_pid))]);
        assert!(matches!(
            collect_uid_processes(dedicated(), &mut fixture),
            Err(UidError::InvalidRecord { .. })
        ));
        let mut malformed = retained.clone();
        malformed.start_time_microseconds = 1_000_000;
        let mut fixture = InventoryFixture::new([retained.clone()]);
        fixture.full(retained.pid, [Ok(Some(malformed))]);
        assert!(matches!(
            collect_uid_processes(dedicated(), &mut fixture),
            Err(UidError::InvalidRecord { .. })
        ));
    }

    #[test]
    fn inventory_restarts_when_pid_list_changes() -> Result<(), UidError> {
        let first = record();
        let later = UidProcess {
            pid: first.pid + 1,
            ..first.clone()
        };
        let mut fixture = InventoryFixture::new([first.clone(), later.clone()]);
        fixture.pid_reads.push_back(Ok(vec![first.pid]));
        assert_eq!(
            collect_uid_processes(dedicated(), &mut fixture)?,
            [first.clone(), later.clone()]
        );
        assert_eq!(
            fixture
                .full_queries
                .iter()
                .filter(|pid| **pid == later.pid)
                .count(),
            2
        );
        assert_eq!(
            fixture
                .full_queries
                .iter()
                .filter(|pid| **pid == first.pid)
                .count(),
            3
        );
        Ok(())
    }

    #[test]
    fn inventory_rejects_persistent_credential_churn() {
        let retained = record();
        let mut foreign = ProcessCredentials::from_process(&retained);
        foreign.real_uid = 501;
        foreign.effective_uid = 501;
        foreign.saved_uid = 501;
        let mut fixture = InventoryFixture::new([retained.clone()]);
        fixture.short(
            retained.pid,
            (0..8).flat_map(|_| {
                [
                    Ok(Some(foreign.clone())),
                    Ok(Some(ProcessCredentials::from_process(&retained))),
                ]
            }),
        );
        assert!(matches!(
            collect_uid_processes(dedicated(), &mut fixture),
            Err(UidError::UnstableSnapshot)
        ));
        assert!(fixture.full_queries.is_empty());
    }

    #[test]
    fn admission_rejects_root_operator_and_every_outside_boundary() {
        for uid in [0, 501, 61_999, 63_000, u32::MAX] {
            assert!(DedicatedUid::new(uid, 501).is_err());
        }
        assert!(DedicatedUid::new(62_000, 62_000).is_err());
        assert!(DedicatedUid::new(62_000, 501).is_ok());
        assert!(DedicatedUid::new(62_999, 501).is_ok());
    }

    #[test]
    fn ownership_includes_saved_uid_without_real_or_effective_match() {
        let mut observed = record();
        observed.real_uid = 501;
        observed.effective_uid = 0;
        assert!(observed.retains_uid(dedicated()));
        observed.saved_uid = 501;
        assert!(!observed.retains_uid(dedicated()));
    }

    #[test]
    fn each_unrelated_user_credential_independently_blocks_signaling() {
        for field in 0..3 {
            let mut observed = record();
            match field {
                0 => observed.real_uid = 0,
                1 => observed.effective_uid = 501,
                _ => observed.saved_uid = 0,
            }
            assert!(validate_permanent_credentials(dedicated(), &observed, &[], None).is_err());
        }
    }

    #[test]
    fn root_saved_or_unrelated_groups_block_signaling() {
        let mut observed = record();
        observed.saved_gid = 0;
        assert!(validate_permanent_credentials(dedicated(), &observed, &[], None).is_err());
        observed = record();
        assert!(validate_permanent_credentials(dedicated(), &observed, &[0], None).is_err());
        assert!(validate_permanent_credentials(dedicated(), &observed, &[20], None).is_err());
        assert!(validate_permanent_credentials(dedicated(), &observed, &[], Some(62_011)).is_err());
        assert!(validate_gid(0).is_err());
        assert!(validate_gid(501).is_err());
    }

    #[test]
    fn permanent_credentials_accept_empty_or_only_primary_group() {
        assert!(validate_permanent_credentials(dedicated(), &record(), &[], Some(62_010)).is_ok());
        assert!(validate_permanent_credentials(dedicated(), &record(), &[62_010], None).is_ok());
    }

    #[test]
    fn process_record_rejects_wrong_pid_and_malformed_start_time() {
        assert!(validate_record(1235, &record()).is_err());
        assert!(validate_record(0, &record()).is_err());
        let mut observed = record();
        observed.start_time_microseconds = 1_000_000;
        assert!(validate_record(1234, &observed).is_err());
        observed.start_time_microseconds = 999_999;
        assert!(validate_record(1234, &observed).is_ok());
    }
}
