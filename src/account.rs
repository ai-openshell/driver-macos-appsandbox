// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Lease-bound creation and removal of dedicated macOS directory accounts.
//!
//! The root helper serializes every operation and persists the lease before
//! calling `create`. Failure leaves the lease quarantined and its UID retired.
//! Partial Directory Services records are never repaired or removed by guessing
//! their owner. Homes remain on disk after account deletion.
//!
//! Deployment must reserve all `_osasb*` record names and UID/GID 62000..62999
//! exclusively for this helper. Administrators and other provisioning services
//! must not change that namespace while the helper or retained leases exist.
//! The helper lock covers its own requests only; path-based Directory Services
//! mutations are not atomic against a concurrent privileged directory writer.
//!
//! The helper runs operations for different leases at the same time, and its
//! root workers verify their lease in separate processes. Every public
//! function here therefore takes one host-wide directory lock (a mutex plus
//! `flock` on a root-only file in the helper's state directory) for its
//! Directory Services reads and writes, so a verification never observes
//! another lease's record half-created or half-deleted. The lock is a leaf:
//! nothing that holds it waits for another helper lock or process.

use crate::backoff::Backoff;
use crate::uid::{self, DedicatedUid, MAX_DEDICATED_ID, MIN_DEDICATED_ID};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};
use tonic::Status;
use uuid::Uuid;

const DSCL: &str = "/usr/bin/dscl";
const PLUTIL: &str = "/usr/bin/plutil";
const LOCAL_NODE: &str = "/Local/Default";
const SEARCH_NODE: &str = "/Search";
const MAX_TOOL_OUTPUT: usize = 4 * 1024 * 1024;
const TOOL_TIMEOUT: Duration = Duration::from_secs(15);

/// Serializes the helper's Directory Services work across all leases.
///
/// `verify` compares several separate `dscl` reads: `-list` inventories and a
/// `-readall` of every group. Another lease's `create` writes its records one
/// attribute at a time and `remove` deletes them one by one, so between two of
/// those reads the directory can hold a record that one read sees and the
/// other doesn't. Holding this lock across every create, verify, removal and
/// allocation keeps each of them from seeing another one's partial state.
/// Threads of one process queue on the mutex; the daemon and its root workers
/// then exclude each other with `flock` on [`DIRECTORY_LOCK`].
static DIRECTORY: Mutex<()> = Mutex::new(());

/// Root-only lock file in the helper's state directory, whose path
/// `HelperConfig::check_fixed_fields` requires.
const DIRECTORY_LOCK: &str =
    "/Library/Application Support/OpenShellAppSandbox/state/directory.lock";

/// Proof that the caller holds its host's directory lock. Dropping it closes
/// the lock file, which releases the `flock`.
struct DirectoryHeld<'a> {
    _guard: MutexGuard<'a, ()>,
    _file: Option<File>,
}

fn lock_mutex(lock: &Mutex<()>) -> MutexGuard<'_, ()> {
    // The lock guards no data, so a panic elsewhere cannot leave it
    // inconsistent. Keep serializing instead of failing every later request.
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Open the root-only directory lock file and wait for its exclusive `flock`.
fn lock_directory_file(path: &Path) -> Result<File, Status> {
    protected_path(
        path.parent()
            .ok_or_else(|| Status::internal("directory lock has no parent"))?,
        true,
    )?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        // Close-on-exec: a dscl child must never keep the lock alive.
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            Status::failed_precondition(format!(
                "{}: cannot open the directory lock: {error}",
                path.display()
            ))
        })?;
    let metadata = file
        .metadata()
        .map_err(|_| Status::failed_precondition("cannot inspect the directory lock"))?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(Status::permission_denied(format!(
            "{}: directory lock is not a private root-owned file",
            path.display()
        )));
    }
    flock_exclusive(&file)?;
    Ok(file)
}

fn flock_exclusive(file: &File) -> Result<(), Status> {
    loop {
        // SAFETY: flock operates on an owned, live regular-file descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(Status::unavailable(format!(
                "cannot lock the directory lock: {error}"
            )));
        }
    }
}

/// The host side of account management: Directory Services, the home and
/// the UID's processes. The helper uses [`System`]; tests drive interleavings
/// through an in-memory directory.
trait AccountHost {
    /// Wait for the lock that serializes this host's directory operations.
    fn lock_directory(&self) -> Result<DirectoryHeld<'_>, Status>;
    /// Require root and a protected parent for the lease's home.
    fn check_home_root(&self, lease: &AccountLease) -> Result<(), Status>;
    fn create_home(&self, lease: &AccountLease) -> Result<(), Status>;
    fn verify_home(&self, lease: &AccountLease) -> Result<(), Status>;
    fn ensure_no_processes(&self, lease: &AccountLease) -> Result<(), Status>;
    /// `dscl /Search -list RECORDS ATTRIBUTE` output.
    fn list(&self, records: &str, attribute: &str) -> Result<Vec<u8>, Status>;
    /// One local record, as `dscl -plist -read` returns it.
    fn read_record(&self, path: &str) -> Result<Record, Status>;
    /// `dscl -plist NODE -readall RECORDS ATTRIBUTES...`; `invalid` names a
    /// malformed result.
    fn read_all(
        &self,
        node: &str,
        records: &str,
        attributes: &[&str],
        invalid: &'static str,
    ) -> Result<Vec<Record>, Status>;
    fn set_attribute(&self, record: &str, attribute: &str, value: &str) -> Result<(), Status>;
    fn delete_record(&self, record: &str) -> Result<(), Status>;
}

/// The real host, through `dscl`, `plutil` and the process inventory.
struct System;

impl AccountHost for System {
    fn lock_directory(&self) -> Result<DirectoryHeld<'_>, Status> {
        let guard = lock_mutex(&DIRECTORY);
        let file = lock_directory_file(Path::new(DIRECTORY_LOCK))?;
        Ok(DirectoryHeld {
            _guard: guard,
            _file: Some(file),
        })
    }

    fn check_home_root(&self, lease: &AccountLease) -> Result<(), Status> {
        require_root()?;
        protected_path(home_parent(lease)?, true)
    }

    fn create_home(&self, lease: &AccountLease) -> Result<(), Status> {
        create_home(lease)
    }

    fn verify_home(&self, lease: &AccountLease) -> Result<(), Status> {
        verify_home(lease)
    }

    fn ensure_no_processes(&self, lease: &AccountLease) -> Result<(), Status> {
        ensure_no_processes(lease)
    }

    fn list(&self, records: &str, attribute: &str) -> Result<Vec<u8>, Status> {
        successful_tool(DSCL, &[SEARCH_NODE, "-list", records, attribute], None)
    }

    fn read_record(&self, path: &str) -> Result<Record, Status> {
        let plist = successful_tool(DSCL, &["-plist", LOCAL_NODE, "-read", path], None)?;
        let json = successful_tool(PLUTIL, &["-convert", "json", "-o", "-", "-"], Some(&plist))?;
        serde_json::from_slice(&json).map_err(|_| {
            Status::data_loss("directory record has an unexpected property representation")
        })
    }

    fn read_all(
        &self,
        node: &str,
        records: &str,
        attributes: &[&str],
        invalid: &'static str,
    ) -> Result<Vec<Record>, Status> {
        let mut args = vec!["-plist", node, "-readall", records];
        args.extend_from_slice(attributes);
        let plist = successful_tool(DSCL, &args, None)?;
        let json = successful_tool(PLUTIL, &["-convert", "json", "-o", "-", "-"], Some(&plist))?;
        serde_json::from_slice(&json).map_err(|_| Status::data_loss(invalid))
    }

    fn set_attribute(&self, record: &str, attribute: &str, value: &str) -> Result<(), Status> {
        successful_tool(
            DSCL,
            &[LOCAL_NODE, "-create", record, attribute, value],
            None,
        )?;
        Ok(())
    }

    fn delete_record(&self, record: &str) -> Result<(), Status> {
        successful_tool(DSCL, &[LOCAL_NODE, "-delete", record], None)?;
        Ok(())
    }
}

/// Exact identities selected before the root helper mutates Directory Services.
///
/// A deserialized lease still requires verification. UUID comparisons detect
/// stale or mismatching records when observed. Later Directory Services changes
/// address records by name and require the module's exclusive ownership contract.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountLease {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub generated_uid: String,
    pub group_generated_uid: String,
    pub home: PathBuf,
}

/// Select an unused dedicated identity without changing accounts or files.
///
/// The caller persists the returned lease before `create` and serializes lease
/// allocation with account mutation. `retired` includes every historical lease,
/// including failed creates; an account number is never reused.
/// Other directory writers must respect the reserved names and numeric range.
///
/// # Errors
/// An unprotected home root, incomplete directory/process observations, or an
/// exhausted dedicated range prevents selection.
pub fn allocate(
    home_root: &Path,
    operator_uid: u32,
    retired: &BTreeSet<u32>,
) -> Result<AccountLease, Status> {
    require_root()?;
    protected_path(home_root, true)?;
    // Another lease's create or removal must not change the directory while
    // this inventory is read. The caller's UID reservation, not this lock,
    // keeps a concurrent allocation from choosing the same candidate.
    let _directory = System.lock_directory()?;
    let inventory = directory_inventory(&System)?;
    for candidate in MIN_DEDICATED_ID..=MAX_DEDICATED_ID {
        if candidate == operator_uid || retired.contains(&candidate) {
            continue;
        }
        let name = account_name(candidate);
        if inventory.occupied(candidate, &name) {
            continue;
        }
        let home = home_root.join(&name);
        match fs::symlink_metadata(&home) {
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(Status::failed_precondition(
                    "cannot inspect candidate account home",
                ));
            }
        }
        let dedicated = DedicatedUid::new(candidate, operator_uid)
            .map_err(|_| Status::invalid_argument("invalid dedicated account identity"))?;
        if !uid::inspect_uid_processes(dedicated)
            .map_err(|_| {
                Status::failed_precondition("cannot establish complete account process inventory")
            })?
            .is_empty()
        {
            continue;
        }
        return Ok(AccountLease {
            uid: candidate,
            gid: candidate,
            name,
            generated_uid: Uuid::new_v4().hyphenated().to_string().to_ascii_uppercase(),
            group_generated_uid: Uuid::new_v4().hyphenated().to_string().to_ascii_uppercase(),
            home,
        });
    }
    Err(Status::resource_exhausted(format!(
        "dedicated account range {MIN_DEDICATED_ID}-{MAX_DEDICATED_ID} has no free UID: each \
         one is retired, leased, the operator, or still has a directory record, home or process"
    )))
}

/// Create the already persisted lease as a hidden, password-locked account.
///
/// No user ID is assigned until login is disabled and the private home exists.
/// This operation refuses records present during its initial checks and does
/// not resume partial creation. Failure requires quarantine and UID retirement.
///
/// # Preconditions
/// The caller exclusively owns `_osasb*` records and UID/GID 62000..62999 and
/// serializes its operations. Administrators and other provisioning services
/// must not create or replace reserved records between observation and mutation:
/// `dscl -create` can overwrite an existing record's attributes.
///
/// # Errors
/// Rejects changed directory ownership, occupied identities, unsafe paths,
/// account-tool failures, and an incomplete final verification.
pub fn create(lease: &AccountLease) -> Result<(), Status> {
    create_on(&System, lease)
}

fn create_on(host: &impl AccountHost, lease: &AccountLease) -> Result<(), Status> {
    validate_lease(lease)?;
    host.check_home_root(lease)?;
    // Held from the first inventory through the final verification, so no
    // other lease's verification sees these records half-written.
    let held = host.lock_directory()?;
    ensure_unused(host, lease)?;
    host.ensure_no_processes(lease)?;
    let group = format!("/Groups/{}", lease.name);
    let user = format!("/Users/{}", lease.name);

    // Exclusive namespace ownership is required here. dscl writes by pathname;
    // the preceding inventory and final UUID checks do not make these writes a
    // compare-and-swap against concurrent privileged directory changes. A failed
    // operation never triggers rollback deletion of an uncertain record.
    host.set_attribute(&group, "GeneratedUID", &lease.group_generated_uid)?;
    host.set_attribute(&group, "Password", "*")?;
    host.set_attribute(&group, "PrimaryGroupID", &lease.gid.to_string())?;

    host.set_attribute(&user, "GeneratedUID", &lease.generated_uid)?;
    host.set_attribute(&user, "Password", "*")?;
    host.set_attribute(&user, "AuthenticationAuthority", ";DisabledUser;")?;
    host.set_attribute(&user, "UserShell", "/usr/bin/false")?;
    host.set_attribute(&user, "IsHidden", "1")?;
    host.create_home(lease)?;
    let home = lease
        .home
        .to_str()
        .ok_or_else(|| Status::invalid_argument("account home must be UTF-8"))?;
    host.set_attribute(&user, "NFSHomeDirectory", home)?;
    host.set_attribute(&user, "PrimaryGroupID", &lease.gid.to_string())?;
    host.set_attribute(&user, "UniqueID", &lease.uid.to_string())?;
    verify_held(host, &held, lease)
}

/// Verify the exact lease, locked login, private home, and explicit memberships.
///
/// Generated UUID comparisons reject replacements visible during verification.
/// They do not reserve a record for a subsequent mutation. Extra aliases,
/// authentication methods, and explicit group references fail. Directory
/// Services may still resolve implicit memberships such as everyone; the launch
/// worker separately clears and verifies its actual kernel group credentials.
///
/// # Errors
/// Missing or changed fields, duplicate numeric identities, unprotected paths,
/// explicit group grants, and incomplete directory observations fail verification.
pub fn verify(lease: &AccountLease) -> Result<(), Status> {
    verify_on(&System, lease)
}

fn verify_on(host: &impl AccountHost, lease: &AccountLease) -> Result<(), Status> {
    validate_lease(lease)?;
    host.check_home_root(lease)?;
    let held = host.lock_directory()?;
    verify_held(host, &held, lease)
}

fn verify_held(
    host: &impl AccountHost,
    _held: &DirectoryHeld<'_>,
    lease: &AccountLease,
) -> Result<(), Status> {
    host.verify_home(lease)?;
    let user = host.read_record(&format!("/Users/{}", lease.name))?;
    let group = host.read_record(&format!("/Groups/{}", lease.name))?;
    verify_records(lease, &user, &group)?;
    let inventory = directory_inventory(host)?;
    inventory.verify_exclusive(lease)?;
    verify_group_records(lease, &inventory, &read_group_records(host)?)
}

/// Remove only a fully verified account with no remaining processes.
///
/// The helper must first disable launches and finish dedicated-UID cleanup.
/// Home contents are retained, and the helper must permanently retire the UID.
/// A partial deletion is quarantined instead of retried against changed records.
/// If both records are already absent, complete directory and process evidence
/// can establish completion without repeating either directory mutation.
///
/// # Preconditions
/// The helper must retain exclusive control of `_osasb*` records and UID/GID
/// 62000..62999 throughout verification and deletion. Its request lock does not
/// stop a privileged administrator from replacing a record, and the subsequent
/// pathname deletion would remove that replacement. Such concurrent directory
/// administration is outside the supported operating contract.
///
/// # Errors
/// Refuses an incomplete/altered lease, a nonempty process inventory, or any
/// failed directory operation. It never recursively removes a home directory.
pub fn remove(lease: &AccountLease) -> Result<(), Status> {
    remove_on(&System, lease)
}

fn remove_on(host: &impl AccountHost, lease: &AccountLease) -> Result<(), Status> {
    validate_lease(lease)?;
    host.check_home_root(lease)?;
    // One hold covers the completion checks before and after the deletes.
    let held = host.lock_directory()?;
    remove_with_completion_checks(
        || removal_complete_held(host, &held, lease),
        || {
            verify_held(host, &held, lease)?;
            host.ensure_no_processes(lease)?;
            host.delete_record(&format!("/Users/{}", lease.name))?;
            host.delete_record(&format!("/Groups/{}", lease.name))
        },
    )
}

fn remove_with_completion_checks(
    mut complete: impl FnMut() -> Result<bool, Status>,
    delete: impl FnOnce() -> Result<(), Status>,
) -> Result<(), Status> {
    if complete()? {
        return Ok(());
    }
    delete()?;
    // Successful deletion exits do not prove that Directory Services caches
    // stopped exposing the identity. A failed postcondition stays quarantined.
    if complete()? {
        Ok(())
    } else {
        Err(Status::failed_precondition(
            "directory account removal is incomplete",
        ))
    }
}

/// Prove completed removal while retaining the exact private home and UID.
///
/// This observation does not revoke launch sources or authorize retirement by
/// itself. The caller must hold its lease fence and separately prove admission
/// revoked. Existing pairs return false only after normal lease verification;
/// partial or changed pairs fail. No failed record read is treated as absence.
///
/// # Errors
/// Rejects unsafe lease/home metadata, incomplete directory or process queries,
/// reused names, numeric IDs or UUIDs, explicit group grants, and any remaining process.
pub(crate) fn removal_complete(lease: &AccountLease) -> Result<bool, Status> {
    validate_lease(lease)?;
    System.check_home_root(lease)?;
    let held = System.lock_directory()?;
    removal_complete_held(&System, &held, lease)
}

fn removal_complete_held(
    host: &impl AccountHost,
    held: &DirectoryHeld<'_>,
    lease: &AccountLease,
) -> Result<bool, Status> {
    host.verify_home(lease)?;
    let local_users = read_record_names(host, LOCAL_NODE, "/Users")?;
    let local_groups = read_record_names(host, LOCAL_NODE, "/Groups")?;
    let inventory = directory_inventory(host)?;
    if !removal_records_absent(lease, &local_users, &local_groups, &inventory)? {
        verify_held(host, held, lease)?;
        return Ok(false);
    }
    // A principal can keep its UUID after its name and numeric ID change.
    // Complete UUID censuses must agree with the numeric inventories before
    // absence can authorize retirement of the leased identity.
    verify_removed_principals(
        lease,
        &inventory.users,
        &read_identity_records(host, "/Users")?,
    )?;
    verify_removed_principals(
        lease,
        &inventory.groups,
        &read_identity_records(host, "/Groups")?,
    )?;
    verify_group_records(lease, &inventory, &read_group_records(host)?)?;
    host.ensure_no_processes(lease)?;
    Ok(true)
}

fn removal_records_absent(
    lease: &AccountLease,
    local_users: &BTreeSet<String>,
    local_groups: &BTreeSet<String>,
    inventory: &DirectoryInventory,
) -> Result<bool, Status> {
    let contains = |names: &BTreeSet<String>| {
        names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&lease.name))
    };
    match (contains(local_users), contains(local_groups)) {
        (true, true) => Ok(false),
        (false, false) => {
            let reused = [&inventory.users, &inventory.user_groups, &inventory.groups]
                .into_iter()
                .flatten()
                .any(|(name, id)| *id == lease.uid || name.eq_ignore_ascii_case(&lease.name));
            if reused {
                Err(Status::already_exists(
                    "removed account identity was reused",
                ))
            } else {
                Ok(true)
            }
        }
        _ => Err(Status::failed_precondition(
            "directory account removal is partial",
        )),
    }
}

/// Check an existing root-owned path without accepting any symlink component.
///
/// Every ancestor must be a directory owned by root and not writable by group
/// or others. The final object must have the requested kind and the same owner
/// and write restrictions. Root-owned parents prevent an unprivileged rename
/// between this check and the caller's subsequent open.
///
/// # Errors
/// Noncanonical paths, symlinks, missing objects, incorrect ownership or kind,
/// and group/other write access all fail the checks.
pub fn protected_path(path: &Path, directory: bool) -> Result<(), Status> {
    validate_absolute_path(path)?;
    let mut current = PathBuf::new();
    let components: Vec<_> = path.components().collect();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::RootDir => current.push(Path::new("/")),
            Component::Normal(part) => current.push(part),
            _ => return Err(Status::invalid_argument("protected path is not canonical")),
        }
        let metadata = fs::symlink_metadata(&current).map_err(|error| {
            Status::failed_precondition(format!(
                "protected path {} cannot be inspected: {error}",
                current.display()
            ))
        })?;
        let must_be_directory = index + 1 != components.len() || directory;
        validate_path_metadata(
            metadata.uid(),
            metadata.mode(),
            metadata.file_type().is_symlink(),
            metadata.is_dir(),
            metadata.is_file(),
            must_be_directory,
        )
        .map_err(|error| {
            Status::new(
                error.code(),
                format!("{}: {}", current.display(), error.message()),
            )
        })?;
        verify_no_acl_grants(&current)?;
    }
    Ok(())
}

fn account_name(uid: u32) -> String {
    format!("_osasb{uid}")
}

fn validate_lease(lease: &AccountLease) -> Result<(), Status> {
    if !(MIN_DEDICATED_ID..=MAX_DEDICATED_ID).contains(&lease.uid)
        || lease.gid != lease.uid
        || lease.name != account_name(lease.uid)
    {
        return Err(Status::invalid_argument(
            "account lease identity is outside the dedicated range",
        ));
    }
    for value in [&lease.generated_uid, &lease.group_generated_uid] {
        let uuid = Uuid::parse_str(value)
            .map_err(|_| Status::invalid_argument("account lease has an invalid generated UUID"))?;
        if uuid.is_nil() || uuid.hyphenated().to_string().to_ascii_uppercase() != *value {
            return Err(Status::invalid_argument(
                "account lease UUID is not canonical",
            ));
        }
    }
    if lease.generated_uid == lease.group_generated_uid {
        return Err(Status::invalid_argument(
            "user and group must have distinct generated UUIDs",
        ));
    }
    validate_absolute_path(&lease.home)?;
    if lease.home.file_name() != Some(std::ffi::OsStr::new(&lease.name)) {
        return Err(Status::invalid_argument(
            "account home does not match its leased name",
        ));
    }
    Ok(())
}

fn validate_absolute_path(path: &Path) -> Result<(), Status> {
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute() || bytes.iter().any(|byte| byte.is_ascii_control()) {
        return Err(Status::invalid_argument(
            "path must be absolute and contain no control characters",
        ));
    }
    if bytes != b"/"
        && bytes
            .split(|byte| *byte == b'/')
            .skip(1)
            .any(|part| part.is_empty() || part == b"." || part == b"..")
    {
        return Err(Status::invalid_argument(
            "path must not contain empty, dot, or parent components",
        ));
    }
    Ok(())
}

fn validate_path_metadata(
    owner: u32,
    mode: u32,
    symlink: bool,
    directory: bool,
    regular: bool,
    expect_directory: bool,
) -> Result<(), Status> {
    if owner != 0
        || mode & 0o022 != 0
        || symlink
        || (expect_directory && !directory)
        || (!expect_directory && !regular)
    {
        return Err(Status::permission_denied(
            "path is not a protected root-owned object",
        ));
    }
    Ok(())
}

fn require_root() -> Result<(), Status> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: credential queries take no pointers and do not mutate state.
        if unsafe { libc::geteuid() } == 0 {
            return Ok(());
        }
        Err(Status::permission_denied(
            "account management requires the root helper",
        ))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(Status::unimplemented(
            "dedicated account management requires macOS",
        ))
    }
}

fn home_parent(lease: &AccountLease) -> Result<&Path, Status> {
    lease
        .home
        .parent()
        .ok_or_else(|| Status::invalid_argument("account home has no parent"))
}

fn create_home(lease: &AccountLease) -> Result<(), Status> {
    DirBuilder::new()
        .mode(0o700)
        .create(&lease.home)
        .map_err(|_| Status::failed_precondition("cannot create a fresh private account home"))?;
    let home = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lease.home)
        .map_err(|_| Status::failed_precondition("cannot open new private account home"))?;
    // SAFETY: the open directory descriptor stays live; both IDs were validated
    // against the dedicated range. fchown/fchmod act on that opened object.
    if unsafe { libc::fchown(home.as_raw_fd(), lease.uid, lease.gid) } != 0
        || unsafe { libc::fchmod(home.as_raw_fd(), 0o700) } != 0
    {
        return Err(Status::failed_precondition(
            "cannot establish private account home ownership",
        ));
    }
    verify_home(lease)
}

fn verify_home(lease: &AccountLease) -> Result<(), Status> {
    let metadata = fs::symlink_metadata(&lease.home)
        .map_err(|_| Status::failed_precondition("account home cannot be inspected"))?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != lease.uid
        || metadata.gid() != lease.gid
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(Status::permission_denied(
            "account home ownership or private mode changed",
        ));
    }
    verify_no_acl_grants(&lease.home)
}

fn ensure_no_processes(lease: &AccountLease) -> Result<(), Status> {
    let uid = DedicatedUid::new(lease.uid, 0)
        .map_err(|_| Status::invalid_argument("invalid dedicated account identity"))?;
    if uid::inspect_uid_processes(uid)
        .map_err(|_| {
            Status::failed_precondition("cannot establish complete account process inventory")
        })?
        .is_empty()
    {
        Ok(())
    } else {
        Err(Status::failed_precondition(
            "dedicated account still owns processes",
        ))
    }
}

#[derive(Default)]
struct DirectoryInventory {
    users: Vec<(String, u32)>,
    user_groups: Vec<(String, u32)>,
    groups: Vec<(String, u32)>,
}

impl DirectoryInventory {
    fn occupied(&self, candidate: u32, name: &str) -> bool {
        self.users
            .iter()
            .chain(&self.groups)
            .chain(&self.user_groups)
            .any(|(existing, value)| *value == candidate || existing == name)
    }

    fn verify_exclusive(&self, lease: &AccountLease) -> Result<(), Status> {
        for entries in [&self.users, &self.user_groups, &self.groups] {
            let mut matches = entries
                .iter()
                .filter(|(name, value)| name == &lease.name || *value == lease.uid);
            match (matches.next(), matches.next()) {
                (Some((name, value)), None) if name == &lease.name && *value == lease.uid => {}
                _ => {
                    return Err(Status::failed_precondition(
                        "directory account identity is missing or shared",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn directory_inventory(host: &impl AccountHost) -> Result<DirectoryInventory, Status> {
    // `dscl -list RECORDS ATTRIBUTE` omits a record that lacks the attribute;
    // it prints no name-only line. A record another create has only begun has
    // no UniqueID yet, so it is absent here rather than an unparsable line.
    // The directory lock keeps such records out of every inventory anyway.
    Ok(DirectoryInventory {
        users: parse_id_list(&host.list("/Users", "UniqueID")?)?,
        user_groups: parse_id_list(&host.list("/Users", "PrimaryGroupID")?)?,
        groups: parse_id_list(&host.list("/Groups", "PrimaryGroupID")?)?,
    })
}

fn parse_id_list(bytes: &[u8]) -> Result<Vec<(String, u32)>, Status> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Status::data_loss("directory identity list is not UTF-8"))?;
    let mut entries = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        // A multi-valued numeric attribute or whitespace-bearing record name
        // makes the text list ambiguous. Refuse it rather than overlooking an
        // already assigned UID/GID while selecting a supposedly free identity.
        let fields: Vec<_> = line.split_whitespace().collect();
        let [name, raw_id] = fields.as_slice() else {
            return Err(Status::data_loss("directory identity list is incomplete"));
        };
        let raw_id = raw_id
            .parse::<i64>()
            .map_err(|_| Status::data_loss("directory identity list has an invalid numeric ID"))?;
        // Directory Services prints legacy nobody identities as either signed
        // negatives or their unsigned representation. Keep their names in the
        // inventory because a driver-shaped name can still collide with one.
        let id = match u32::try_from(raw_id) {
            Ok(id) => id,
            Err(_) if raw_id == -2 => u32::MAX - 1,
            Err(_) if raw_id == -1 => u32::MAX,
            Err(_) => {
                return Err(Status::data_loss(
                    "directory identity list has an out-of-range ID",
                ));
            }
        };
        if name.is_empty() {
            return Err(Status::data_loss(
                "directory identity list has an empty name",
            ));
        }
        entries.push(((*name).to_owned(), id));
    }
    if entries.is_empty() {
        return Err(Status::data_loss(
            "directory identity list is unexpectedly empty",
        ));
    }
    Ok(entries)
}

fn ensure_unused(host: &impl AccountHost, lease: &AccountLease) -> Result<(), Status> {
    if directory_inventory(host)?.occupied(lease.uid, &lease.name) {
        Err(Status::already_exists(
            "dedicated account identity already exists",
        ))
    } else {
        Ok(())
    }
}

type Record = BTreeMap<String, Vec<String>>;

fn read_record_names(
    host: &impl AccountHost,
    node: &str,
    records: &str,
) -> Result<BTreeSet<String>, Status> {
    record_names(&host.read_all(
        node,
        records,
        &["RecordName"],
        "directory name inventory has an invalid format",
    )?)
}

fn record_names(records: &[Record]) -> Result<BTreeSet<String>, Status> {
    let mut names = BTreeSet::new();
    if records.is_empty() {
        return Err(Status::data_loss("directory name inventory is empty"));
    }
    for record in records {
        let aliases = values(record, "RecordName")
            .filter(|aliases| !aliases.is_empty())
            .ok_or_else(|| Status::data_loss("directory name inventory is incomplete"))?;
        for name in aliases {
            if name.is_empty() || name.chars().any(char::is_control) || !names.insert(name.clone())
            {
                return Err(Status::data_loss("directory name inventory is ambiguous"));
            }
        }
    }
    Ok(names)
}

fn read_identity_records(host: &impl AccountHost, records: &str) -> Result<Vec<Record>, Status> {
    host.read_all(
        SEARCH_NODE,
        records,
        &["RecordName", "GeneratedUID"],
        "directory UUID inventory has an invalid format",
    )
}

/// Every UUID that names the lease's user or group to the membership resolver.
///
/// membership.h synthesizes a UUID from a numeric ID and accepts it even after
/// the record has an explicit UUID: the user prefix with the UID, and the
/// group prefix with the GID. A second group prefix is rejected as well. All
/// of them are identities to reject, so a numeric alias cannot add a grant or
/// outlive a removed account. None substitutes for a missing field.
fn lease_identities(lease: &AccountLease) -> Result<BTreeSet<Uuid>, uuid::Error> {
    [
        lease.generated_uid.clone(),
        lease.group_generated_uid.clone(),
        format!("FFFFEEEE-DDDD-CCCC-BBBB-AAAA{:08X}", lease.uid),
        format!("ABCDEFAB-CDEF-ABCD-EFAB-CDEF{:08X}", lease.gid),
        format!("AAAABBBB-CCCC-DDDD-EEEE-FFFF{:08X}", lease.gid),
    ]
    .iter()
    .map(|value| Uuid::parse_str(value))
    .collect()
}

fn verify_removed_principals(
    lease: &AccountLease,
    numeric_inventory: &[(String, u32)],
    records: &[Record],
) -> Result<(), Status> {
    let expected_names: BTreeSet<_> = numeric_inventory
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    if expected_names.is_empty() || expected_names.len() != numeric_inventory.len() {
        return Err(Status::data_loss(
            "directory UUID inventory has ambiguous numeric records",
        ));
    }
    let names = record_names(records)?;
    if names
        .iter()
        .any(|name| name.eq_ignore_ascii_case(&lease.name))
    {
        return Err(Status::already_exists("removed account name was reused"));
    }
    let leased_ids = lease_identities(lease)
        .map_err(|_| Status::data_loss("leased UUID identity is invalid"))?;
    let mut observed_names = BTreeSet::new();
    for record in records {
        let aliases = values(record, "RecordName")
            .ok_or_else(|| Status::data_loss("directory UUID inventory has no record name"))?;
        let matches: Vec<_> = aliases
            .iter()
            .map(String::as_str)
            .filter(|name| expected_names.contains(name))
            .collect();
        let [name] = matches.as_slice() else {
            return Err(Status::data_loss(
                "directory UUID record is unaccounted for",
            ));
        };
        if !observed_names.insert(*name) {
            return Err(Status::data_loss("duplicate directory UUID record"));
        }
        let Some([raw_uuid]) = values(record, "GeneratedUID") else {
            return Err(Status::data_loss("directory UUID evidence is incomplete"));
        };
        let uuid = Uuid::parse_str(raw_uuid)
            .map_err(|_| Status::data_loss("directory UUID evidence is malformed"))?;
        if uuid.is_nil() {
            return Err(Status::data_loss("directory UUID evidence is nil"));
        }
        if leased_ids.contains(&uuid) {
            return Err(Status::already_exists(
                "removed account UUID remains assigned",
            ));
        }
    }
    if observed_names != expected_names {
        return Err(Status::data_loss("directory UUID inventory is incomplete"));
    }
    Ok(())
}

fn values<'a>(record: &'a Record, attribute: &str) -> Option<&'a [String]> {
    // These local-node properties are native Directory Services attributes;
    // dscl's display without a prefix does not make them standard attributes.
    let namespace = if matches!(attribute, "IsHidden" | "ShadowHashData") {
        "dsAttrTypeNative"
    } else {
        "dsAttrTypeStandard"
    };
    record
        .get(&format!("{namespace}:{attribute}"))
        .map(Vec::as_slice)
}

fn require_value(record: &Record, attribute: &str, expected: &str) -> Result<(), Status> {
    if matches!(values(record, attribute), Some([found]) if found == expected) {
        Ok(())
    } else {
        Err(Status::permission_denied(format!(
            "directory record {attribute} does not match its lease"
        )))
    }
}

fn require_absent(record: &Record, attribute: &str) -> Result<(), Status> {
    if values(record, attribute).is_some_and(|found| !found.is_empty()) {
        Err(Status::permission_denied(format!(
            "directory record has unexpected {attribute}"
        )))
    } else {
        Ok(())
    }
}

fn verify_records(lease: &AccountLease, user: &Record, group: &Record) -> Result<(), Status> {
    let home = lease
        .home
        .to_str()
        .ok_or_else(|| Status::invalid_argument("account home must be UTF-8"))?;
    for (attribute, expected) in [
        ("RecordName", lease.name.as_str()),
        ("GeneratedUID", lease.generated_uid.as_str()),
        ("UniqueID", &lease.uid.to_string()),
        ("PrimaryGroupID", &lease.gid.to_string()),
        ("NFSHomeDirectory", home),
        ("UserShell", "/usr/bin/false"),
        ("Password", "*"),
        ("AuthenticationAuthority", ";DisabledUser;"),
        ("IsHidden", "1"),
    ] {
        require_value(user, attribute, expected)?;
    }
    require_absent(user, "ShadowHashData")?;
    for (attribute, expected) in [
        ("RecordName", lease.name.as_str()),
        ("GeneratedUID", lease.group_generated_uid.as_str()),
        ("PrimaryGroupID", &lease.gid.to_string()),
        ("Password", "*"),
    ] {
        require_value(group, attribute, expected)?;
    }
    for attribute in ["GroupMembership", "GroupMembers", "NestedGroups"] {
        require_absent(group, attribute)?;
    }
    Ok(())
}

fn read_group_records(host: &impl AccountHost) -> Result<Vec<Record>, Status> {
    host.read_all(
        SEARCH_NODE,
        "/Groups",
        &[
            "RecordName",
            "GroupMembership",
            "GroupMembers",
            "NestedGroups",
        ],
        "directory membership inventory has an invalid format",
    )
}

fn verify_group_records(
    lease: &AccountLease,
    inventory: &DirectoryInventory,
    groups: &[Record],
) -> Result<(), Status> {
    // getgrouplist/id resolves everyone and localaccounts, including groups
    // that nest them. Those results are not the worker's kernel credentials.
    // Reject explicit edges into this lease without allowing selected GIDs.
    // The launch worker must use setgroups, not initgroups, and verify its
    // resulting credentials. Userland brokers can still resolve implicit
    // directory memberships and require their own enforcement evidence.
    let expected_names: BTreeSet<_> = inventory
        .groups
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    if expected_names.is_empty() || expected_names.len() != inventory.groups.len() {
        return Err(Status::data_loss("directory group inventory is ambiguous"));
    }
    let mut observed_names = BTreeSet::new();
    let identities = lease_identities(lease)
        .map_err(|_| Status::data_loss("lease membership identity is invalid"))?;
    for group in groups {
        let names = values(group, "RecordName")
            .ok_or_else(|| Status::data_loss("directory group record has no name"))?;
        let matches: Vec<_> = names
            .iter()
            .map(String::as_str)
            .filter(|name| expected_names.contains(name))
            .collect();
        let [name] = matches.as_slice() else {
            return Err(Status::data_loss(
                "directory group record is unaccounted for",
            ));
        };
        if !observed_names.insert(*name) {
            return Err(Status::data_loss("duplicate directory group record"));
        }
        if values(group, "GroupMembership").is_some_and(|members| {
            members
                .iter()
                .any(|name| name.eq_ignore_ascii_case(&lease.name))
        }) {
            return Err(Status::permission_denied(
                "account has an explicit group grant",
            ));
        }
        for attribute in ["GroupMembers", "NestedGroups"] {
            for member in values(group, attribute).unwrap_or_default() {
                let identity = Uuid::parse_str(member)
                    .map_err(|_| Status::data_loss("directory group member UUID is invalid"))?;
                if identities.contains(&identity) {
                    return Err(Status::permission_denied(
                        "account has an explicit group grant",
                    ));
                }
            }
        }
    }
    if observed_names != expected_names {
        return Err(Status::data_loss(
            "directory membership inventory is incomplete",
        ));
    }
    Ok(())
}

struct ToolOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
}

fn successful_tool(program: &str, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>, Status> {
    let output = run_tool(program, args, input)?;
    if !output.status.success() {
        // Directory output can contain authentication attributes. Never include
        // stdout/stderr in an error sent to the unprivileged compute driver.
        return Err(Status::failed_precondition(
            "directory account tool rejected the operation",
        ));
    }
    Ok(output.stdout)
}

fn read_bounded(mut reader: impl Read) -> Result<Vec<u8>, Status> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take((MAX_TOOL_OUTPUT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Status::unavailable("cannot read account tool output"))?;
    if bytes.len() > MAX_TOOL_OUTPUT {
        return Err(Status::resource_exhausted(
            "account tool output exceeds its limit",
        ));
    }
    Ok(bytes)
}

fn run_tool(program: &str, args: &[&str], input: Option<&[u8]>) -> Result<ToolOutput, Status> {
    if ![DSCL, PLUTIL].contains(&program) {
        return Err(Status::invalid_argument("account tool is not allowlisted"));
    }
    protected_path(Path::new(program), false)?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|_| Status::unavailable("cannot start account tool"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdin = child.stdin.take();
    // Concurrent drains prevent a full pipe from blocking a trusted tool. The
    // fixed commands are killed on timeout; bounded readers also reject output
    // growth. The helper never invokes a shell or an operator-selected program.
    thread::scope(|scope| {
        let out = scope.spawn(move || {
            read_bounded(stdout.ok_or_else(|| Status::internal("account tool stdout is missing"))?)
        });
        let err = scope.spawn(move || {
            read_bounded(stderr.ok_or_else(|| Status::internal("account tool stderr is missing"))?)
        });
        let writer = scope.spawn(move || -> Result<(), Status> {
            if let Some(bytes) = input {
                let mut stream =
                    stdin.ok_or_else(|| Status::internal("account tool stdin is missing"))?;
                stream
                    .write_all(bytes)
                    .map_err(|_| Status::unavailable("cannot supply account tool input"))?;
            }
            Ok(())
        });
        let deadline = Instant::now() + TOOL_TIMEOUT;
        // dscl usually exits within milliseconds and a create makes about 20
        // calls, so poll from 1 ms instead of a fixed 10 ms. The timeout and
        // the exit-status check are unchanged.
        let mut backoff = Backoff::new(Duration::from_millis(1), Duration::from_millis(10));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if Instant::now() < deadline => backoff.sleep_until(deadline),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(Status::deadline_exceeded("account tool timed out"));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(Status::unavailable("cannot observe account tool exit"));
                }
            }
        };
        let stdout = out
            .join()
            .map_err(|_| Status::internal("account tool output reader failed"))?;
        let stderr = err
            .join()
            .map_err(|_| Status::internal("account tool error reader failed"))?;
        let input_result = writer
            .join()
            .map_err(|_| Status::internal("account tool input writer failed"))?;
        let status = status?;
        let stdout = stdout?;
        stderr?;
        input_result?;
        Ok(ToolOutput { status, stdout })
    })
}

#[cfg(target_os = "macos")]
fn verify_no_acl_grants(path: &Path) -> Result<(), Status> {
    use std::{ffi::CString, ptr};

    // Public Darwin sys/acl.h types are opaque pointers. Reject all allow ACL
    // entries, including read-only grants, rather than infer their effective
    // write rights through inherited flags or group membership. Deny entries
    // may remain because they cannot widen the POSIX ownership checks.
    unsafe extern "C" {
        fn acl_get_link_np(path: *const libc::c_char, kind: libc::c_int) -> *mut libc::c_void;
        fn acl_valid(acl: *mut libc::c_void) -> libc::c_int;
        fn acl_get_entry(
            acl: *mut libc::c_void,
            index: libc::c_int,
            entry: *mut *mut libc::c_void,
        ) -> libc::c_int;
        fn acl_get_tag_type(entry: *mut libc::c_void, tag: *mut libc::c_int) -> libc::c_int;
        fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
    }
    struct Acl(*mut libc::c_void);
    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: this object uniquely owns the ACL returned by libc.
            unsafe { acl_free(self.0) };
        }
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Status::invalid_argument("ACL path contains a NUL byte"))?;
    // SAFETY: path is NUL-terminated and ACL_TYPE_EXTENDED is 0x100 on Darwin.
    let raw = unsafe { acl_get_link_np(c_path.as_ptr(), 0x100) };
    if raw.is_null() {
        // Darwin returns ENOENT when the existing object has no extended ACL.
        // Recheck existence so a disappeared path is not accepted as no ACL.
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
            && fs::symlink_metadata(path).is_ok()
        {
            return Ok(());
        }
        return Err(Status::failed_precondition("cannot inspect path ACL"));
    }
    let acl = Acl(raw);
    // SAFETY: the ACL is a live libc allocation and remains owned for this call.
    if unsafe { acl_valid(acl.0) } != 0 {
        return Err(Status::failed_precondition("path ACL is invalid"));
    }
    let mut index = 0; // ACL_FIRST_ENTRY; following reads use ACL_NEXT_ENTRY (-1).
    loop {
        let mut entry = ptr::null_mut();
        // SAFETY: both the ACL and writable output pointer are valid.
        let result = unsafe { acl_get_entry(acl.0, index, &mut entry) };
        if result != 0 {
            // Darwin uses EINVAL for exhaustion. The ACL was validated above
            // and only the defined first/next selectors can reach this call.
            return if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                Ok(())
            } else {
                Err(Status::failed_precondition("cannot enumerate path ACL"))
            };
        }
        if entry.is_null() {
            return Err(Status::data_loss("path ACL returned an empty entry"));
        }
        let mut tag = 0;
        // SAFETY: the entry belongs to the live ACL; tag is a writable enum slot.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 || tag != 2 {
            return Err(Status::permission_denied(
                "path ACL contains an access grant",
            ));
        }
        index = -1;
    }
}

#[cfg(not(target_os = "macos"))]
fn verify_no_acl_grants(_path: &Path) -> Result<(), Status> {
    Err(Status::unimplemented(
        "protected account paths require macOS ACL checks",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease() -> AccountLease {
        AccountLease {
            uid: 62_000,
            gid: 62_000,
            name: "_osasb62000".into(),
            generated_uid: "460B52D8-CAB1-4EB0-95F1-F599DDDA3A99".into(),
            group_generated_uid: "972A74DF-7984-4C42-B17E-53798E58A1B8".into(),
            home: PathBuf::from("/private/var/lib/openshell-appsandbox/homes/_osasb62000"),
        }
    }

    fn record(entries: &[(&str, &str)]) -> Record {
        entries
            .iter()
            .map(|(key, value)| {
                let namespace = if *key == "IsHidden" {
                    "dsAttrTypeNative"
                } else {
                    "dsAttrTypeStandard"
                };
                (format!("{namespace}:{key}"), vec![(*value).to_owned()])
            })
            .collect()
    }

    fn records(lease: &AccountLease) -> (Record, Record) {
        let user = record(&[
            ("RecordName", &lease.name),
            ("GeneratedUID", &lease.generated_uid),
            ("UniqueID", "62000"),
            ("PrimaryGroupID", "62000"),
            (
                "NFSHomeDirectory",
                "/private/var/lib/openshell-appsandbox/homes/_osasb62000",
            ),
            ("UserShell", "/usr/bin/false"),
            ("Password", "*"),
            ("AuthenticationAuthority", ";DisabledUser;"),
            ("IsHidden", "1"),
        ]);
        let group = record(&[
            ("RecordName", &lease.name),
            ("GeneratedUID", &lease.group_generated_uid),
            ("PrimaryGroupID", "62000"),
            ("Password", "*"),
        ]);
        (user, group)
    }

    #[test]
    fn lease_rejects_path_aliases_and_unleased_names() {
        let original = lease();
        assert!(validate_lease(&original).is_ok());
        for home in [
            "/private/../etc/_osasb62000",
            "/private//_osasb62000",
            "/private/./_osasb62000",
            "/private/_osasb62000/",
        ] {
            let mut changed = original.clone();
            changed.home = home.into();
            assert!(validate_lease(&changed).is_err(), "{home}");
        }
        let mut changed = original;
        changed.name = "root".into();
        assert!(validate_lease(&changed).is_err());
    }

    #[test]
    fn exact_uuid_and_authentication_fields_bind_records_to_lease() {
        let lease = lease();
        let (user, group) = records(&lease);
        assert!(verify_records(&lease, &user, &group).is_ok());
        for attribute in [
            "GeneratedUID",
            "UniqueID",
            "Password",
            "AuthenticationAuthority",
            "UserShell",
            "IsHidden",
        ] {
            let mut changed = user.clone();
            let namespace = if attribute == "IsHidden" {
                "dsAttrTypeNative"
            } else {
                "dsAttrTypeStandard"
            };
            changed.insert(
                format!("{namespace}:{attribute}"),
                vec!["unexpected".into()],
            );
            assert!(
                verify_records(&lease, &changed, &group).is_err(),
                "{attribute}"
            );
        }
        let mut changed = group;
        changed.insert(
            "dsAttrTypeStandard:NestedGroups".into(),
            vec!["other-group".into()],
        );
        assert!(verify_records(&lease, &user, &changed).is_err());
    }

    #[test]
    fn directory_inventory_rejects_duplicate_ids_and_foreign_primary_members() {
        let lease = lease();
        let entry = (lease.name.clone(), lease.uid);
        let mut inventory = DirectoryInventory {
            users: vec![entry.clone()],
            user_groups: vec![entry.clone()],
            groups: vec![entry],
        };
        assert!(inventory.verify_exclusive(&lease).is_ok());
        inventory.user_groups.push(("unrelated".into(), lease.gid));
        assert!(inventory.verify_exclusive(&lease).is_err());
        assert!(inventory.occupied(lease.uid, "another"));
        assert!(inventory.occupied(62_001, &lease.name));
    }

    #[test]
    fn directory_list_does_not_treat_bad_output_as_free_ids() {
        assert_eq!(
            parse_id_list(b"root       0\n_osasb62000 62000\nnobody -2\n")
                .expect("valid fixture")
                .len(),
            3
        );
        for bytes in [
            b"".as_slice(),
            b"root".as_slice(),
            b"root unknown".as_slice(),
            b"root 4294967296".as_slice(),
            b"ambiguous 62000 62001".as_slice(),
        ] {
            assert!(parse_id_list(bytes).is_err());
        }
    }

    #[test]
    fn completed_removal_replay_does_not_repeat_directory_mutation() {
        let lease = lease();
        // The former unconditional verify rejected these already-absent records.
        assert!(verify_records(&lease, &Record::new(), &Record::new()).is_err());
        let deleted = std::cell::Cell::new(false);
        let result = remove_with_completion_checks(
            || Ok(true),
            || {
                deleted.set(true);
                Err(Status::failed_precondition("records already absent"))
            },
        );
        assert!(result.is_ok());
        assert!(!deleted.get());
    }

    #[test]
    fn removal_requires_complete_precondition_and_postcondition() {
        for code in [
            tonic::Code::Unavailable,
            tonic::Code::DataLoss,
            tonic::Code::PermissionDenied,
        ] {
            let deleted = std::cell::Cell::new(false);
            let result = remove_with_completion_checks(
                || Err(Status::new(code, "incomplete observation")),
                || {
                    deleted.set(true);
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert!(!deleted.get());
        }
        let mut observations = [Ok(false), Ok(true)].into_iter();
        assert!(
            remove_with_completion_checks(
                || observations.next().expect("exact observations"),
                || Ok(()),
            )
            .is_ok()
        );
        assert!(observations.next().is_none());
        for after in [
            Ok(false),
            Err(Status::unavailable("process query incomplete")),
        ] {
            let mut observations = [Ok(false), after].into_iter();
            assert!(
                remove_with_completion_checks(
                    || observations.next().expect("exact observations"),
                    || Ok(()),
                )
                .is_err()
            );
        }
    }

    fn absent_directory_fixture() -> (BTreeSet<String>, BTreeSet<String>, DirectoryInventory) {
        (
            BTreeSet::from(["root".into()]),
            BTreeSet::from(["wheel".into()]),
            DirectoryInventory {
                users: vec![("root".into(), 0)],
                user_groups: vec![("root".into(), 0)],
                groups: vec![("wheel".into(), 0)],
            },
        )
    }

    #[test]
    fn removal_accepts_only_both_absent_and_rejects_partial_pairs() {
        let lease = lease();
        let (mut users, mut groups, inventory) = absent_directory_fixture();
        assert_eq!(
            removal_records_absent(&lease, &users, &groups, &inventory).ok(),
            Some(true)
        );
        users.insert(lease.name.clone());
        assert!(removal_records_absent(&lease, &users, &groups, &inventory).is_err());
        groups.insert(lease.name.clone());
        assert_eq!(
            removal_records_absent(&lease, &users, &groups, &inventory).ok(),
            Some(false)
        );
        users.remove(&lease.name);
        assert!(removal_records_absent(&lease, &users, &groups, &inventory).is_err());
    }

    #[test]
    fn removed_identity_cannot_hide_reused_uid_gid_or_case_alias() {
        let lease = lease();
        for field in 0..3 {
            for entry in [
                ("unrelated".to_owned(), lease.uid),
                (lease.name.clone(), 70_001),
                (lease.name.to_ascii_uppercase(), 70_001),
            ] {
                let (users, groups, mut inventory) = absent_directory_fixture();
                match field {
                    0 => inventory.users.push(entry),
                    1 => inventory.user_groups.push(entry),
                    _ => inventory.groups.push(entry),
                }
                assert!(removal_records_absent(&lease, &users, &groups, &inventory).is_err());
            }
        }
        let (mut users, groups, inventory) = absent_directory_fixture();
        users.insert(lease.name.to_ascii_uppercase());
        assert!(removal_records_absent(&lease, &users, &groups, &inventory).is_err());
    }

    #[test]
    fn removal_name_census_requires_complete_unique_records_and_keeps_aliases() {
        let mut aliased = record(&[("RecordName", "root")]);
        aliased.insert(
            "dsAttrTypeStandard:RecordName".into(),
            vec!["root".into(), "alias".into()],
        );
        let names = record_names(&[aliased]).expect("complete alias fixture");
        assert_eq!(names, BTreeSet::from(["root".into(), "alias".into()]));
        for records in [
            vec![],
            vec![Record::new()],
            vec![record(&[("RecordName", "")])],
            vec![record(&[("RecordName", "root\n_osasb62000")])],
            vec![
                record(&[("RecordName", "root")]),
                record(&[("RecordName", "root")]),
            ],
        ] {
            assert!(record_names(&records).is_err());
        }
    }

    fn removed_principal_fixture() -> (DirectoryInventory, Vec<Record>, Vec<Record>) {
        let (_, _, mut inventory) = absent_directory_fixture();
        inventory.users.push(("renamed-user".into(), 70_001));
        inventory.user_groups.push(("renamed-user".into(), 70_001));
        inventory.groups.push(("renamed-group".into(), 70_001));
        let users = vec![
            record(&[
                ("RecordName", "root"),
                ("GeneratedUID", "FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"),
            ]),
            record(&[
                ("RecordName", "renamed-user"),
                ("GeneratedUID", "18CDD760-DA9F-4B0A-A5D8-A127381EC5DB"),
                ("UniqueID", "70001"),
                ("PrimaryGroupID", "70001"),
            ]),
        ];
        let groups = vec![
            record(&[
                ("RecordName", "wheel"),
                ("GeneratedUID", "AAAABBBB-CCCC-DDDD-EEEE-FFFF00000000"),
            ]),
            record(&[
                ("RecordName", "renamed-group"),
                ("GeneratedUID", "AF621974-2222-4B23-9D17-69454F596266"),
                ("PrimaryGroupID", "70001"),
            ]),
        ];
        (inventory, users, groups)
    }

    #[test]
    fn removed_principal_uuid_census_accepts_complete_unrelated_identities() {
        let lease = lease();
        let (inventory, mut users, groups) = removed_principal_fixture();
        users[0].insert(
            "dsAttrTypeStandard:RecordName".into(),
            vec!["root".into(), "root-alias".into()],
        );
        assert!(verify_removed_principals(&lease, &inventory.users, &users).is_ok());
        assert!(verify_removed_principals(&lease, &inventory.groups, &groups).is_ok());
    }

    #[test]
    fn removed_principal_uuid_census_rejects_renamed_user_and_group() {
        let lease = lease();
        for (user_remains, group_remains) in [(true, false), (false, true), (true, true)] {
            let (inventory, mut users, mut groups) = removed_principal_fixture();
            if user_remains {
                users[1].insert(
                    "dsAttrTypeStandard:GeneratedUID".into(),
                    vec![lease.generated_uid.clone()],
                );
            }
            if group_remains {
                groups[1].insert(
                    "dsAttrTypeStandard:GeneratedUID".into(),
                    vec![lease.group_generated_uid.clone()],
                );
            }
            // The previous absence checks accepted these renamed principals:
            // their names, numbers and group edges no longer identify the lease.
            let user_names = record_names(&users).expect("complete user names");
            let group_names = record_names(&groups).expect("complete group names");
            assert_eq!(
                removal_records_absent(&lease, &user_names, &group_names, &inventory).ok(),
                Some(true)
            );
            assert!(verify_group_records(&lease, &inventory, &groups).is_ok());
            assert_eq!(
                verify_removed_principals(&lease, &inventory.users, &users).is_err(),
                user_remains
            );
            assert_eq!(
                verify_removed_principals(&lease, &inventory.groups, &groups).is_err(),
                group_remains
            );
        }
    }

    #[test]
    fn removed_principal_uuid_census_rejects_lease_and_synthesized_aliases() {
        let lease = lease();
        for retained in [
            lease.generated_uid.to_ascii_lowercase(),
            lease.group_generated_uid.to_ascii_lowercase(),
            format!("FFFFEEEE-DDDD-CCCC-BBBB-AAAA{:08X}", lease.uid),
            format!("ABCDEFAB-CDEF-ABCD-EFAB-CDEF{:08X}", lease.gid),
            format!("AAAABBBB-CCCC-DDDD-EEEE-FFFF{:08X}", lease.gid),
        ] {
            let (inventory, mut users, mut groups) = removed_principal_fixture();
            // Both kinds of principal must reject every leased UUID identity,
            // including explicitly stored numeric aliases and different case.
            for (expected, records) in [
                (&inventory.users, &mut users),
                (&inventory.groups, &mut groups),
            ] {
                records[1].insert(
                    "dsAttrTypeStandard:GeneratedUID".into(),
                    vec![retained.clone()],
                );
                assert_eq!(
                    verify_removed_principals(&lease, expected, records)
                        .expect_err("retained identity")
                        .code(),
                    tonic::Code::AlreadyExists,
                    "{retained}"
                );
            }
        }
    }

    #[test]
    fn removed_principal_uuid_census_rejects_missing_or_invalid_uuid_evidence() {
        let lease = lease();
        for value in [
            None,
            Some(vec![]),
            Some(vec![String::new()]),
            Some(vec!["not-a-uuid".into()]),
            Some(vec!["00000000-0000-0000-0000-000000000000".into()]),
            Some(vec![
                "18CDD760-DA9F-4B0A-A5D8-A127381EC5DB".into(),
                "AF621974-2222-4B23-9D17-69454F596266".into(),
            ]),
        ] {
            let (inventory, mut users, _) = removed_principal_fixture();
            match value {
                Some(values) => users[1].insert("dsAttrTypeStandard:GeneratedUID".into(), values),
                None => users[1].remove("dsAttrTypeStandard:GeneratedUID"),
            };
            assert_eq!(
                verify_removed_principals(&lease, &inventory.users, &users)
                    .expect_err("incomplete or malformed UUID")
                    .code(),
                tonic::Code::DataLoss
            );
        }
    }

    #[test]
    fn removed_principal_uuid_census_requires_complete_record_coverage() {
        let lease = lease();
        let (inventory, users, _) = removed_principal_fixture();
        let unlisted = record(&[
            ("RecordName", "unlisted-user"),
            ("GeneratedUID", "55A9543B-67B9-4155-B956-19B3B37B8DE8"),
        ]);
        for records in [
            vec![],
            vec![users[0].clone()],
            vec![users[0].clone(), users[1].clone(), unlisted.clone()],
            vec![users[0].clone(), users[1].clone(), users[1].clone()],
            vec![users[0].clone(), unlisted],
        ] {
            assert!(verify_removed_principals(&lease, &inventory.users, &records).is_err());
        }
        for names in [
            vec![],
            vec![("root".into(), 0)],
            vec![("root".into(), 0), ("root".into(), 70_001)],
            vec![
                ("root".into(), 0),
                ("renamed-user".into(), 70_001),
                ("unobserved-user".into(), 70_002),
            ],
        ] {
            assert!(verify_removed_principals(&lease, &names, &users).is_err());
        }
    }

    #[test]
    fn removed_principal_uuid_census_rejects_ambiguous_or_leased_name_aliases() {
        let lease = lease();
        for aliases in [
            None,
            Some(vec![]),
            Some(vec![String::new()]),
            Some(vec!["root\n".into()]),
            Some(vec!["root".into(), "root".into()]),
            Some(vec!["root".into(), "renamed-user".into()]),
            Some(vec!["root".into(), lease.name.to_ascii_uppercase()]),
        ] {
            let (inventory, mut users, _) = removed_principal_fixture();
            match aliases {
                Some(names) => users[0].insert("dsAttrTypeStandard:RecordName".into(), names),
                None => users[0].remove("dsAttrTypeStandard:RecordName"),
            };
            assert!(verify_removed_principals(&lease, &inventory.users, &users).is_err());
        }
    }

    fn membership_snapshot() -> (AccountLease, DirectoryInventory, Vec<Record>) {
        let lease = lease();
        let groups = vec![
            records(&lease).1,
            record(&[("RecordName", "everyone")]),
            record(&[("RecordName", "localaccounts")]),
            record(&[
                ("RecordName", "shared-resource"),
                ("NestedGroups", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C"),
            ]),
            record(&[
                ("RecordName", "local-resource"),
                ("NestedGroups", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000003D"),
            ]),
        ];
        let inventory = DirectoryInventory {
            groups: vec![
                (lease.name.clone(), lease.gid),
                ("everyone".into(), 12),
                ("localaccounts".into(), 61),
                ("shared-resource".into(), 70_001),
                ("local-resource".into(), 70_002),
            ],
            ..DirectoryInventory::default()
        };
        (lease, inventory, groups)
    }

    #[test]
    fn group_records_accept_ambient_nesting_without_a_gid_allowlist() {
        let (lease, mut inventory, groups) = membership_snapshot();
        assert!(verify_group_records(&lease, &inventory, &groups).is_ok());
        // Resource groups that include everyone/localaccounts can have any
        // numeric ID. The account check does not turn those IDs into grants.
        inventory.groups[3].1 = 80_001;
        inventory.groups[4].1 = 80_002;
        assert!(verify_group_records(&lease, &inventory, &groups).is_ok());
    }

    #[test]
    fn removed_account_still_rejects_explicit_retained_membership_grants() {
        let (lease, mut inventory, mut groups) = membership_snapshot();
        inventory.groups.remove(0);
        groups.remove(0);
        assert!(verify_group_records(&lease, &inventory, &groups).is_ok());
        for (attribute, value) in [
            ("GroupMembership", lease.name.clone()),
            ("GroupMembers", lease.generated_uid.clone()),
            ("NestedGroups", lease.group_generated_uid.clone()),
        ] {
            let mut changed = groups.clone();
            changed[0].insert(format!("dsAttrTypeStandard:{attribute}"), vec![value]);
            assert!(verify_group_records(&lease, &inventory, &changed).is_err());
        }
    }

    #[test]
    fn group_records_reject_named_uuid_and_numeric_alias_grants() {
        let (lease, inventory, groups) = membership_snapshot();
        for (attribute, member) in [
            ("GroupMembership", lease.name.clone()),
            ("GroupMembership", lease.name.to_ascii_uppercase()),
            ("GroupMembers", lease.generated_uid.to_ascii_lowercase()),
            ("NestedGroups", lease.group_generated_uid.clone()),
            (
                "GroupMembers",
                format!("ffffeeee-dddd-cccc-bbbb-aaaa{:08x}", lease.uid),
            ),
            (
                "NestedGroups",
                format!("abcdefab-cdef-abcd-efab-cdef{:08x}", lease.gid),
            ),
            (
                "NestedGroups",
                format!("aaaabbbb-cccc-dddd-eeee-ffff{:08x}", lease.gid),
            ),
        ] {
            let mut changed = groups.clone();
            changed[3].insert(format!("dsAttrTypeStandard:{attribute}"), vec![member]);
            assert_eq!(
                verify_group_records(&lease, &inventory, &changed)
                    .expect_err("explicit grant must be rejected")
                    .code(),
                tonic::Code::PermissionDenied,
                "{attribute}"
            );
        }
    }

    #[test]
    fn group_records_reject_incomplete_ambiguous_and_malformed_snapshots() {
        let (lease, inventory, groups) = membership_snapshot();
        let mut missing = groups.clone();
        missing.pop();
        let mut duplicate = groups.clone();
        duplicate.push(groups[0].clone());
        let mut unknown = groups.clone();
        unknown.push(record(&[("RecordName", "unaccounted-for")]));
        let mut unnamed = groups.clone();
        unnamed[3].remove("dsAttrTypeStandard:RecordName");
        let mut malformed = groups.clone();
        malformed[3].insert(
            "dsAttrTypeStandard:GroupMembers".into(),
            vec!["invalid-uuid".into()],
        );
        for snapshot in [missing, duplicate, unknown, unnamed, malformed] {
            assert_eq!(
                verify_group_records(&lease, &inventory, &snapshot)
                    .expect_err("incomplete membership evidence must fail")
                    .code(),
                tonic::Code::DataLoss
            );
        }
        let mut duplicate_inventory = inventory;
        duplicate_inventory
            .groups
            .push(duplicate_inventory.groups[0].clone());
        assert!(verify_group_records(&lease, &duplicate_inventory, &groups).is_err());
        assert!(verify_group_records(&lease, &DirectoryInventory::default(), &[]).is_err());
    }

    #[test]
    fn protected_metadata_rejects_symlinks_writable_parents_and_wrong_kind() {
        assert!(validate_path_metadata(0, 0o755, false, true, false, true).is_ok());
        assert!(validate_path_metadata(0, 0o711, false, true, false, true).is_ok());
        assert!(validate_path_metadata(0, 0o775, false, true, false, true).is_err());
        assert!(validate_path_metadata(501, 0o755, false, true, false, true).is_err());
        assert!(validate_path_metadata(0, 0o755, true, true, false, true).is_err());
        assert!(validate_path_metadata(0, 0o755, false, true, false, false).is_err());
    }

    #[test]
    fn protected_path_errors_name_the_path() {
        let error = protected_path(Path::new("/private/tmp"), true)
            .err()
            .map(|error| error.message().to_owned());
        // /private/tmp is world-writable on every macOS install.
        assert_eq!(
            error.as_deref(),
            Some("/private/tmp: path is not a protected root-owned object")
        );
    }

    #[test]
    fn lease_deserialization_rejects_unknown_fields() {
        let mut value = serde_json::to_value(lease()).expect("serialize fixture");
        value["operator_override"] = serde_json::json!(true);
        assert!(serde_json::from_value::<AccountLease>(value).is_err());
    }

    /// Runs after each fake directory call with the thread name and the call.
    type Hook = Box<dyn Fn(&str, &str) + Sync>;

    /// An in-memory Directory Services node that writes one attribute per
    /// call, as `dscl -create` does, and lets a test pause one thread between
    /// two of its directory reads.
    struct FakeDirectory {
        records: Mutex<BTreeMap<String, Record>>,
        // Thread "B" uses the second lock unless the locks are shared, which
        // models a helper without one directory-wide lock.
        locks: [Mutex<()>; 2],
        shared: bool,
        armed: std::sync::atomic::AtomicBool,
        log: Mutex<Vec<(String, String)>>,
        hook: Hook,
    }

    impl FakeDirectory {
        fn new(shared: bool, hook: Hook) -> Self {
            let directory = Self {
                records: Mutex::new(BTreeMap::new()),
                locks: [Mutex::new(()), Mutex::new(())],
                shared,
                armed: std::sync::atomic::AtomicBool::new(false),
                log: Mutex::new(Vec::new()),
                hook,
            };
            // Ordinary host principals, each complete.
            for (path, attributes) in [
                (
                    "/Users/root",
                    [
                        ("GeneratedUID", "FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"),
                        ("UniqueID", "0"),
                        ("PrimaryGroupID", "0"),
                    ]
                    .as_slice(),
                ),
                (
                    "/Users/operator",
                    [
                        ("GeneratedUID", "0C9C1B4E-6A55-4A5B-9F3C-0E7D4D1C2B3A"),
                        ("UniqueID", "501"),
                        ("PrimaryGroupID", "20"),
                    ]
                    .as_slice(),
                ),
                (
                    "/Groups/wheel",
                    [
                        ("GeneratedUID", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000000"),
                        ("PrimaryGroupID", "0"),
                        ("GroupMembership", "root"),
                    ]
                    .as_slice(),
                ),
                (
                    "/Groups/staff",
                    [
                        ("GeneratedUID", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000014"),
                        ("PrimaryGroupID", "20"),
                        ("GroupMembership", "operator"),
                    ]
                    .as_slice(),
                ),
            ] {
                for (attribute, value) in attributes {
                    directory
                        .set_attribute(path, attribute, value)
                        .expect("seed fake directory");
                }
            }
            directory
        }

        fn arm(&self) {
            self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn step(&self, operation: String) {
            let thread = std::thread::current().name().unwrap_or_default().to_owned();
            self.log
                .lock()
                .expect("fake directory log")
                .push((thread.clone(), operation.clone()));
            if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
                (self.hook)(&thread, &operation);
            }
        }

        fn key(attribute: &str) -> String {
            let namespace = if matches!(attribute, "IsHidden" | "ShadowHashData") {
                "dsAttrTypeNative"
            } else {
                "dsAttrTypeStandard"
            };
            format!("{namespace}:{attribute}")
        }

        fn under<'a>(records: &'a BTreeMap<String, Record>, kind: &str) -> Vec<&'a Record> {
            let prefix = format!("{kind}/");
            records
                .iter()
                .filter(|(path, _)| path.starts_with(&prefix))
                .map(|(_, record)| record)
                .collect()
        }
    }

    impl AccountHost for FakeDirectory {
        fn lock_directory(&self) -> Result<DirectoryHeld<'_>, Status> {
            self.step("lock".into());
            let thread = std::thread::current().name().map(str::to_owned);
            let lock = if !self.shared && thread.as_deref() == Some("B") {
                &self.locks[1]
            } else {
                &self.locks[0]
            };
            Ok(DirectoryHeld {
                _guard: lock_mutex(lock),
                _file: None,
            })
        }

        fn check_home_root(&self, _lease: &AccountLease) -> Result<(), Status> {
            Ok(())
        }

        fn create_home(&self, _lease: &AccountLease) -> Result<(), Status> {
            Ok(())
        }

        fn verify_home(&self, _lease: &AccountLease) -> Result<(), Status> {
            Ok(())
        }

        fn ensure_no_processes(&self, _lease: &AccountLease) -> Result<(), Status> {
            Ok(())
        }

        // Each call logs, and runs the hook, after it has completed.
        fn list(&self, records: &str, attribute: &str) -> Result<Vec<u8>, Status> {
            let mut text = String::new();
            // Like dscl, a record without the attribute is left out.
            for record in Self::under(&self.records.lock().expect("fake directory"), records) {
                if let (Some([name]), Some([value])) = (
                    values(record, "RecordName"),
                    record.get(&Self::key(attribute)).map(Vec::as_slice),
                ) {
                    text.push_str(&format!("{name} {value}\n"));
                }
            }
            self.step(format!("list {records} {attribute}"));
            Ok(text.into_bytes())
        }

        fn read_record(&self, path: &str) -> Result<Record, Status> {
            let record = self
                .records
                .lock()
                .expect("fake directory")
                .get(path)
                .cloned();
            self.step(format!("read {path}"));
            record.ok_or_else(|| {
                Status::failed_precondition("directory account tool rejected the operation")
            })
        }

        fn read_all(
            &self,
            _node: &str,
            records: &str,
            _attributes: &[&str],
            _invalid: &'static str,
        ) -> Result<Vec<Record>, Status> {
            let found: Vec<Record> =
                Self::under(&self.records.lock().expect("fake directory"), records)
                    .into_iter()
                    .cloned()
                    .collect();
            self.step(format!("readall {records}"));
            Ok(found)
        }

        fn set_attribute(&self, record: &str, attribute: &str, value: &str) -> Result<(), Status> {
            let name = record.rsplit('/').next().unwrap_or_default().to_owned();
            {
                let mut all = self.records.lock().expect("fake directory");
                let entry = all.entry(record.to_owned()).or_default();
                entry.insert(Self::key("RecordName"), vec![name]);
                entry.insert(Self::key(attribute), vec![value.to_owned()]);
            }
            self.step(format!("create {record} {attribute}"));
            Ok(())
        }

        fn delete_record(&self, record: &str) -> Result<(), Status> {
            let removed = self.records.lock().expect("fake directory").remove(record);
            self.step(format!("delete {record}"));
            removed.map(|_| ()).ok_or_else(|| {
                Status::failed_precondition("directory account tool rejected the operation")
            })
        }
    }

    fn lease_for(uid: u32, generated_uid: &str, group_generated_uid: &str) -> AccountLease {
        AccountLease {
            uid,
            gid: uid,
            name: account_name(uid),
            generated_uid: generated_uid.into(),
            group_generated_uid: group_generated_uid.into(),
            home: PathBuf::from(format!(
                "/private/var/lib/openshell-appsandbox/homes/{}",
                account_name(uid)
            )),
        }
    }

    #[derive(Clone, Copy)]
    enum Writer {
        Create,
        Remove,
    }

    type Interleaving = (
        Result<(), Status>,
        Result<(), Status>,
        Vec<(String, String)>,
    );

    /// Lease A verifies while lease B creates or removes its account. B is let
    /// in right after A listed the groups that have a PrimaryGroupID and before
    /// A reads every group record, as in the PERF-1 review.
    fn interleave(shared: bool, writer: Writer) -> Interleaving {
        let a = lease();
        let b = lease_for(
            62_001,
            "5A1F3C2E-8B4D-4E6F-9A0B-1C2D3E4F5A6B",
            "6B2E4D3F-9C5E-4F70-8B1C-2D3E4F5A6B7C",
        );
        let (go, go_wait) = std::sync::mpsc::channel::<()>();
        let (requested, requested_wait) = std::sync::mpsc::channel::<()>();
        let (wrote, wrote_wait) = std::sync::mpsc::channel::<()>();
        let requested_wait = Mutex::new(requested_wait);
        let wrote_wait = Mutex::new(wrote_wait);
        // With one shared lock, B cannot write inside A's verification; wait a
        // little so a write would have shown up. Without one, B writes at once.
        let window = if shared {
            Duration::from_millis(300)
        } else {
            Duration::from_secs(5)
        };
        let directory = FakeDirectory::new(
            shared,
            Box::new(move |thread, operation| match (thread, operation) {
                ("A", "list /Groups PrimaryGroupID") => {
                    let _ = go.send(());
                    let _ = requested_wait
                        .lock()
                        .expect("hook channel")
                        .recv_timeout(Duration::from_secs(5));
                    let _ = wrote_wait
                        .lock()
                        .expect("hook channel")
                        .recv_timeout(window);
                }
                ("B", "lock") => {
                    let _ = requested.send(());
                }
                ("B", operation)
                    if operation.starts_with("create /Groups/")
                        || operation.starts_with("delete /Groups/") =>
                {
                    let _ = wrote.send(());
                }
                _ => {}
            }),
        );
        create_on(&directory, &a).expect("create lease A");
        if matches!(writer, Writer::Remove) {
            create_on(&directory, &b).expect("create lease B");
        }
        directory.log.lock().expect("fake directory log").clear();
        directory.arm();
        let (a_result, b_result) = std::thread::scope(|scope| {
            let directory = &directory;
            let a_thread = std::thread::Builder::new()
                .name("A".into())
                .spawn_scoped(scope, || verify_on(directory, &a))
                .expect("spawn A");
            let b_thread = std::thread::Builder::new()
                .name("B".into())
                .spawn_scoped(scope, move || {
                    go_wait
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| Status::internal("A never reached its group list"))?;
                    match writer {
                        Writer::Create => create_on(directory, &b),
                        Writer::Remove => remove_on(directory, &b),
                    }
                })
                .expect("spawn B");
            (
                a_thread.join().expect("join A"),
                b_thread.join().expect("join B"),
            )
        });
        let log = directory.log.lock().expect("fake directory log").clone();
        (a_result, b_result, log)
    }

    /// Every write of B happens after A's last directory read.
    fn writes_follow_the_verification(log: &[(String, String)]) -> bool {
        let last_a = log.iter().rposition(|(thread, _)| thread == "A");
        let first_b_write = log.iter().position(|(thread, operation)| {
            thread == "B" && (operation.starts_with("create ") || operation.starts_with("delete "))
        });
        matches!((last_a, first_b_write), (Some(a), Some(b)) if a < b)
    }

    #[test]
    fn concurrent_create_cannot_break_another_lease_verification() {
        // Without one directory lock the review's interleaving reproduces:
        // A sees B's group in -readall but not in its PrimaryGroupID list.
        let (a, b, _) = interleave(false, Writer::Create);
        assert_eq!(
            a.err().map(|error| error.code()),
            Some(tonic::Code::DataLoss)
        );
        assert!(b.is_ok());
        // With it, B waits for A's verification and both succeed.
        let (a, b, log) = interleave(true, Writer::Create);
        assert!(a.is_ok(), "{a:?}");
        assert!(b.is_ok(), "{b:?}");
        assert!(writes_follow_the_verification(&log), "{log:?}");
    }

    #[test]
    fn concurrent_removal_cannot_break_another_lease_verification() {
        // Without one directory lock A's group list still names B's group,
        // which is gone by the time A reads every group record.
        let (a, b, _) = interleave(false, Writer::Remove);
        assert_eq!(
            a.err().map(|error| error.code()),
            Some(tonic::Code::DataLoss)
        );
        assert!(b.is_ok());
        let (a, b, log) = interleave(true, Writer::Remove);
        assert!(a.is_ok(), "{a:?}");
        assert!(b.is_ok(), "{b:?}");
        assert!(writes_follow_the_verification(&log), "{log:?}");
    }

    #[test]
    fn directory_flock_excludes_another_open_of_the_lock_file() {
        // The daemon and a root worker each open the lock file themselves.
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("directory.lock");
        let open = || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .expect("open lock file")
        };
        let (first, second) = (open(), open());
        flock_exclusive(&first).expect("first lock");
        // SAFETY: flock on a live descriptor; LOCK_NB reports contention.
        let contended =
            unsafe { libc::flock(second.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0;
        assert!(contended);
        drop(first);
        flock_exclusive(&second).expect("lock after release");
    }

    #[test]
    fn removal_holds_one_directory_lock_across_its_checks() {
        // remove runs its completion checks and its own verification under
        // the single hold it took; a nested lock would deadlock here.
        let directory = FakeDirectory::new(true, Box::new(|_, _| {}));
        let lease = lease();
        create_on(&directory, &lease).expect("create lease");
        assert!(remove_on(&directory, &lease).is_ok());
        let held = directory.lock_directory().expect("lock fake directory");
        assert_eq!(
            removal_complete_held(&directory, &held, &lease).ok(),
            Some(true)
        );
        drop(held);
        // A replay finds the completed removal and changes nothing.
        assert!(remove_on(&directory, &lease).is_ok());
    }
}
