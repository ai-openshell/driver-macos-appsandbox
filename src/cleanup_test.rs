// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Exercise account cleanup by killing disposable supervision processes.
//!
//! A fresh installed helper re-reads the protected testing lease, adopts its UID
//! permanently, and creates a descendant that double-forks into a new session
//! before the outer root observer permits failure injection. The observer checks
//! kernel process identities and complete UID inventories itself. Children report
//! process locations, never a confirmation flag. The real supervisor shares its
//! liveness implementation with the helper-loss canary.
//!
//! The measurement covers permanent-UID cleanup and bootstrap-domain revocation.
//! It runs once per host qualification, on the qualification lease; every
//! sandbox launch names the resulting receipt. Production verifies the separate
//! `launchctl asuser` launch path independently.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tonic::Status;

use crate::account::AccountLease;
use crate::descriptor::NativeDescriptor;
use crate::helper::{
    self, CleanupAuthority, CleanupCase, CleanupCaseKind, CleanupReceipt, HelperConfig, LeaseFence,
    ProcessIdentity,
};
use crate::uid::{self, DedicatedUid};

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_EVENT_BYTES: usize = 2_048;
const INJECT: u8 = b'I';

/// Measure supervisor and helper death for a host qualification.
///
/// Keep the protected lease in its testing phase throughout this call. A receipt
/// combines actual controller exits with independently observed descendants and
/// a final empty account inventory; later rescue cleanup cannot repair a failed
/// measurement for admission purposes.
///
/// # Errors
/// Any stale testing lease, uncertain process record, unexpected exit, timeout,
/// or residual process rejects the receipt. Quarantine on error.
pub(crate) fn run(
    config: &HelperConfig,
    account: &AccountLease,
    descriptor: &NativeDescriptor,
    nonce: &str,
    fence: &LeaseFence,
) -> Result<CleanupReceipt, Status> {
    let (retained, retained_descriptor) =
        helper::validate_cleanup_test_context(config, &descriptor.sandbox_id, nonce, fence)?;
    if account != &retained
        || descriptor_digest(descriptor)? != descriptor_digest(&retained_descriptor)?
    {
        return Err(Status::permission_denied(
            "cleanup test differs from its protected lease",
        ));
    }
    let authority = test_authority(descriptor, nonce);
    let uid = dedicated_uid(config, &retained)?;
    let mut cases = Vec::with_capacity(2);
    for kind in [CleanupCaseKind::SupervisorLoss, CleanupCaseKind::HelperLoss] {
        require_empty(uid)?;
        // The exact production cleanup function must revoke an existing domain;
        // accepting an absent domain would skip part of the measured operation.
        helper::fixed_command_with_fence(
            "/bin/launchctl",
            &["bootstrap".into(), format!("user/{}", uid.get()).into()],
            Some(fence),
        )?;
        let result = run_case(config, &retained, descriptor, nonce, kind, fence);
        match result {
            Ok(case) => cases.push(case),
            Err(error) => {
                // The ownership guard requests termination and retains the
                // child's reaper. A later sweep cannot turn this failed
                // measurement into successful evidence.
                let rescue = helper::cleanup_lease_processes(config, &retained, &authority, fence);
                if let Err(rescue) = rescue {
                    return Err(Status::failed_precondition(format!(
                        "cleanup test failed ({}) and rescue cleanup is incomplete ({})",
                        error.message(),
                        rescue.message()
                    )));
                }
                return Err(error);
            }
        }
    }
    let mut receipt = CleanupReceipt {
        version: 1,
        descriptor_sha256: descriptor_digest(descriptor)?,
        test_nonce: nonce.to_owned(),
        uid: account.uid,
        gid: account.gid,
        generation: descriptor.generation.as_str().to_owned(),
        session_id: descriptor.session_id,
        cases,
        transcript_sha256: String::new(),
    };
    receipt.transcript_sha256 = receipt.digest()?;
    receipt.validate(descriptor)?;
    Ok(receipt)
}

/// Dispatch a fixed canary mode before the helper starts any async runtime.
///
/// # Errors
/// Rejects an unknown mode or stale nonce before creating children. Pipe metadata
/// and process evidence must also validate against the protected lease, which is
/// the sole source of account identities and installed executable paths.
pub fn run_mode(mode: &str, sandbox_id: &str, nonce: &str) -> Result<(), Status> {
    let kind = match mode {
        "supervisor-watch" => Some(CleanupCaseKind::SupervisorLoss),
        "helper-watch" => Some(CleanupCaseKind::HelperLoss),
        "canary" => None,
        _ => return Err(Status::invalid_argument("unknown cleanup self-test mode")),
    };
    let (config, account, descriptor, fence) = helper::cleanup_test_context(sandbox_id, nonce)?;
    let input = inherited_pipe(3, false)?;
    let liveness = inherited_pipe(4, false)?;
    let output = inherited_pipe(5, true)?;
    match kind {
        Some(kind) => {
            let authority = test_authority(&descriptor, nonce);
            let result = watch_case(
                &config, &account, &authority, &fence, kind, input, &liveness, output,
            );
            // A vanished daemon revokes the controller's request. watch_case
            // has already released its canary, which ran its own liveness
            // sweep; the old worker must not begin an independent root sweep
            // after losing its parent.
            if result.is_err() && require_parent_alive(&liveness).is_ok() {
                let _ = helper::cleanup_lease_processes(&config, &account, &authority, &fence);
            }
            result
        }
        None => canary(&config, &account, fence, input, liveness, output),
    }
}

fn test_authority(descriptor: &NativeDescriptor, nonce: &str) -> CleanupAuthority {
    CleanupAuthority {
        sandbox_id: descriptor.sandbox_id.clone(),
        generation: descriptor.generation.as_str().to_owned(),
        test_nonce: Some(nonce.to_owned()),
    }
}

/// Terminate the permanently adopted account when its root helper disappears.
///
/// The helper owns the sole writer. EOF or an unreadable pipe triggers the same
/// kernel-authorized UID broadcast in production and in the failure test. The
/// caller exits after signalling; an independent root observer proves emptiness.
///
/// # Errors
/// Refuses the wrong pipe type or access mode, incomplete permanent credentials,
/// or a failed thread launch. Callers must first authenticate the launch from
/// its protected document or lease. Run this after the final trusted fork.
pub fn arm_parent_liveness(mut pipe: File, uid: DedicatedUid) -> Result<(), Status> {
    validate_pipe(&pipe, false)?;
    uid::verify_current_credentials(uid, uid.get()).map_err(|_| {
        Status::permission_denied("liveness watcher lacks permanent dedicated credentials")
    })?;
    // The process owns this worker until exit; dropping its handle detaches it.
    let _watcher = std::thread::Builder::new()
        .name("appsandbox-helper-liveness".to_owned())
        .spawn(move || {
            let mut byte = [0; 1];
            loop {
                match pipe.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if uid::kill_own_uid_peers(uid).is_err() {
                eprintln!("dedicated account liveness cleanup failed");
            }
            std::process::exit(1);
        })
        .map_err(|_| Status::internal("start dedicated account liveness watcher"))?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    helper_pid: u32,
    supervisor_pid: u32,
    descendant_pid: i32,
    detached_session: i32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "event",
    content = "observation",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Event {
    Ready(Ready),
    Exited {
        code: Option<i32>,
        signal: Option<i32>,
    },
}

/// Only an unreaped child object authorizes a privileged signal in this module.
struct OwnedController {
    pid: u32,
    child: Option<Child>,
}

impl OwnedController {
    fn child(&mut self) -> Result<&mut Child, Status> {
        self.child
            .as_mut()
            .ok_or_else(|| Status::internal("cleanup controller ownership was released"))
    }

    fn kill_and_wait(&mut self, deadline: Instant) -> Result<ExitStatus, Status> {
        if self
            .child()?
            .try_wait()
            .map_err(|_| Status::internal("inspect owned cleanup controller"))?
            .is_some()
        {
            return Err(Status::failed_precondition(
                "cleanup controller exited before failure injection",
            ));
        }
        self.child()?
            .kill()
            .map_err(|_| Status::failed_precondition("inject owned cleanup controller death"))?;
        let exit = self.wait_until(deadline)?;
        if exit.signal() != Some(libc::SIGKILL) {
            return Err(Status::failed_precondition(
                "cleanup controller lacks the injected signal exit",
            ));
        }
        Ok(exit)
    }

    fn wait_until(&mut self, deadline: Instant) -> Result<ExitStatus, Status> {
        loop {
            if let Some(exit) = self
                .child()?
                .try_wait()
                .map_err(|_| Status::internal("reap cleanup controller"))?
            {
                return Ok(exit);
            }
            remaining(deadline)?;
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for OwnedController {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(_) => {
                // An uncertain wait handle is not authorization for a root
                // signal. Keep the lease failed rather than target a stale PID.
                eprintln!("cannot inspect owned cleanup controller during disposal");
                return;
            }
        }
        let _ = child.kill();
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        // An uninterruptible child must not block the root service past its
        // measurement deadline. Retain its owned wait handle in a reaper while
        // the caller records failure and quarantines the account.
        if std::thread::Builder::new()
            .name("appsandbox-canary-reaper".to_owned())
            .spawn(move || {
                let _ = child.wait();
            })
            .is_err()
        {
            eprintln!("could not retain cleanup controller reaper");
        }
    }
}

/// A watch controller's canary and the sole writer of the canary's liveness pipe.
///
/// The canary's detached descendant ignores SIGTERM and SIGHUP and leaves only
/// through a UID sweep. A canary that is killed before its liveness watcher
/// runs therefore leaves that descendant in the account with no owner, so
/// disposal never starts with a kill. It closes the writer, which makes a live
/// canary run its own liveness sweep and exit. The controller's disposal then
/// kills only a canary that did not exit in time.
struct WatchedCanary {
    controller: OwnedController,
    liveness: Option<File>,
    release_timeout: Duration,
}

impl WatchedCanary {
    fn controller(&mut self) -> &mut OwnedController {
        &mut self.controller
    }

    /// Close the liveness writer and wait for the canary's own exit.
    fn release(&mut self) -> Result<ExitStatus, Status> {
        drop(self.liveness.take());
        self.controller
            .wait_until(Instant::now() + self.release_timeout)
    }
}

impl Drop for WatchedCanary {
    fn drop(&mut self) {
        // An expired or uncertain wait leaves the kill to OwnedController,
        // which drops after this body.
        let _ = self.release();
    }
}

fn run_case(
    config: &HelperConfig,
    account: &AccountLease,
    descriptor: &NativeDescriptor,
    nonce: &str,
    kind: CleanupCaseKind,
    fence: &LeaseFence,
) -> Result<CleanupCase, Status> {
    let mode = match kind {
        CleanupCaseKind::SupervisorLoss => "supervisor-watch",
        CleanupCaseKind::HelperLoss => "helper-watch",
    };
    let (input, mut command) = helper::pipe()?;
    let (life, _life_writer) = helper::pipe()?;
    let (mut output, report) = helper::pipe()?;
    let mut controller = spawn_mode(
        config,
        mode,
        &descriptor.sandbox_id,
        nonce,
        &input,
        &life,
        &report,
        fence,
    )?;
    // These duplicate endpoints must not keep an EOF-sensitive channel alive.
    drop((input, life, report));
    let ready = read_ready(&mut output, Instant::now() + SETUP_TIMEOUT)?;
    if ready.helper_pid != controller.pid {
        return Err(Status::permission_denied(
            "cleanup report names another root controller",
        ));
    }
    let helper_identity = observe(ready.helper_pid)?;
    if helper_identity.uid != 0 {
        return Err(Status::permission_denied("cleanup controller is not root"));
    }
    let (supervisor, descendant) = verify_canary(&ready, account)?;
    // The outer root observer, not a child-provided success flag, determines
    // which live identities exist before the controller is terminated.
    let observed = uid_inventory(dedicated_uid(config, account)?)?;
    for identity in [&supervisor, &descendant] {
        if !observed.iter().any(|value| same_identity(value, identity)) {
            return Err(Status::failed_precondition(
                "cleanup canary is absent from complete UID inventory",
            ));
        }
    }
    let started = Instant::now();
    let deadline = started + CLEANUP_TIMEOUT;
    command
        .write_all(&[INJECT])
        .map_err(|_| Status::internal("authorize cleanup failure injection"))?;
    let (controller_identity, descendants, exit_code, exit_signal) = match kind {
        CleanupCaseKind::SupervisorLoss => {
            let (code, signal) = match read_event(&mut output, deadline)? {
                Event::Exited { code, signal }
                    if code.is_none() && signal == Some(libc::SIGKILL) =>
                {
                    (code, signal)
                }
                _ => {
                    return Err(Status::failed_precondition(
                        "cleanup watcher omitted the supervisor death record",
                    ));
                }
            };
            if !controller.wait_until(deadline)?.success() {
                return Err(Status::failed_precondition("root cleanup watcher failed"));
            }
            (supervisor, vec![descendant], code, signal)
        }
        CleanupCaseKind::HelperLoss => {
            let exit = controller.kill_and_wait(deadline)?;
            (
                helper_identity,
                vec![supervisor, descendant],
                exit.code(),
                exit.signal(),
            )
        }
    };
    let uid = dedicated_uid(config, account)?;
    wait_empty(uid, deadline)?;
    if kind == CleanupCaseKind::HelperLoss {
        // EOF-driven UID cleanup is measured before this independent revocation.
        // Rescue cleanup must never hide a broken liveness watcher in the receipt.
        helper::fixed_command_with_fence(
            "/bin/launchctl",
            &["bootout".into(), format!("user/{}", uid.get()).into()],
            Some(fence),
        )?;
    }
    let residual = uid_inventory(uid)?;
    if !residual.is_empty() {
        return Err(Status::failed_precondition(
            "cleanup left a process retaining the leased UID",
        ));
    }
    let elapsed_millis = u64::try_from(started.elapsed().as_millis())
        .map_err(|_| Status::internal("cleanup duration overflow"))?;
    if elapsed_millis > 10_000 {
        return Err(Status::deadline_exceeded(
            "cleanup exceeded the controller-loss deadline",
        ));
    }
    Ok(CleanupCase {
        kind,
        controller: controller_identity,
        controller_exit_code: exit_code,
        controller_exit_signal: exit_signal,
        descendants,
        elapsed_millis,
        remaining_uid_processes: residual,
    })
}

#[allow(clippy::too_many_arguments)] // Fixed inherited endpoints have distinct ownership.
fn watch_case(
    config: &HelperConfig,
    account: &AccountLease,
    authority: &CleanupAuthority,
    fence: &LeaseFence,
    kind: CleanupCaseKind,
    mut input: File,
    parent_liveness: &File,
    mut output: File,
) -> Result<(), Status> {
    require_parent_alive(parent_liveness)?;
    let nonce = authority
        .test_nonce
        .as_deref()
        .ok_or_else(|| Status::permission_denied("cleanup test has no generation nonce"))?;
    let (commands, _command_writer) = helper::pipe()?;
    let (liveness, sole_liveness_writer) = helper::pipe()?;
    let (mut observations, report) = helper::pipe()?;
    // Every return below, including a lost parent, releases the canary
    // through WatchedCanary rather than killing it first.
    let mut supervisor = WatchedCanary {
        controller: spawn_mode(
            config,
            "canary",
            &authority.sandbox_id,
            nonce,
            &commands,
            &liveness,
            &report,
            fence,
        )?,
        liveness: Some(sole_liveness_writer),
        release_timeout: CLEANUP_TIMEOUT,
    };
    drop((commands, liveness, report));
    let setup_deadline = Instant::now() + SETUP_TIMEOUT;
    let ready = match read_event_live(&mut observations, setup_deadline, Some(parent_liveness))? {
        Event::Ready(ready) => ready,
        Event::Exited { .. } => {
            return Err(Status::failed_precondition(
                "cleanup canary exited before observation",
            ));
        }
    };
    if ready.supervisor_pid != supervisor.controller().pid || ready.helper_pid != std::process::id()
    {
        return Err(Status::permission_denied(
            "canary report does not identify the owned supervisor",
        ));
    }
    verify_canary(&ready, account)?;
    write_event(&mut output, &Event::Ready(ready))?;
    let mut injection = [0; 1];
    read_exact_until_live(
        &mut input,
        &mut injection,
        setup_deadline,
        Some(parent_liveness),
    )?;
    if injection != [INJECT] {
        return Err(Status::permission_denied(
            "invalid cleanup failure injection request",
        ));
    }
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    match kind {
        CleanupCaseKind::SupervisorLoss => {
            require_parent_alive(parent_liveness)?;
            let exit = supervisor.controller().kill_and_wait(deadline)?;
            require_parent_alive(parent_liveness)?;
            helper::cleanup_lease_processes(config, account, authority, fence)?;
            remaining(deadline)?;
            write_event(
                &mut output,
                &Event::Exited {
                    code: exit.code(),
                    signal: exit.signal(),
                },
            )?;
            Ok(())
        }
        CleanupCaseKind::HelperLoss => {
            // The outer owner kills this root process while it holds the sole
            // liveness writer. No graceful path closes it to simulate a death.
            read_exact_until_live(&mut input, &mut injection, deadline, Some(parent_liveness))?;
            Err(Status::failed_precondition(
                "root cleanup controller was not terminated",
            ))
        }
    }
}

fn canary(
    config: &HelperConfig,
    account: &AccountLease,
    fence: LeaseFence,
    _input: File,
    liveness: File,
    output: File,
) -> Result<(), Status> {
    let uid = dedicated_uid(config, account)?;
    // This helper mode is freshly exec'd and single-threaded. No fork occurs
    // after arm_parent_liveness starts its worker thread.
    helper::drop_credentials(uid, account.gid)?;
    uid::verify_current_credentials(uid, account.gid)
        .map_err(|_| Status::permission_denied("cleanup canary retained privileged credentials"))?;
    // The root controller retains the generation fence. The dedicated process
    // must neither extend that privileged lifetime nor pass it to descendants.
    // Release only after permanent credential drop, before any fork or thread.
    drop(fence);
    let Err(error) = armed_canary(uid, liveness, output);
    // Returning ends the liveness watcher with this process, and a detached
    // descendant may already exist. Sweep the account before reporting failure.
    Err(sweep_before_exit(error, || {
        uid::kill_own_uid_peers(uid).map(|_| ())
    }))
}

/// Sweep a failed canary's account, then return the original failure.
fn sweep_before_exit<E>(error: Status, sweep: impl FnOnce() -> Result<(), E>) -> Status {
    if sweep().is_err() {
        eprintln!("cleanup canary failure sweep failed");
    }
    error
}

/// Run the dedicated canary. It returns only on failure.
fn armed_canary(
    uid: DedicatedUid,
    liveness: File,
    mut output: File,
) -> Result<std::convert::Infallible, Status> {
    let (descendant_pid, detached_session) = escaped_descendant()?;
    arm_parent_liveness(liveness, uid)?;
    // SAFETY: getppid reads the identity of this directly spawned helper parent.
    let parent = unsafe { libc::getppid() };
    let helper_pid =
        u32::try_from(parent).map_err(|_| Status::internal("invalid canary parent PID"))?;
    write_event(
        &mut output,
        &Event::Ready(Ready {
            helper_pid,
            supervisor_pid: std::process::id(),
            descendant_pid,
            detached_session,
        }),
    )?;
    loop {
        std::thread::park();
    }
}

fn escaped_descendant() -> Result<(i32, i32), Status> {
    let (mut read, write) = helper::pipe()?;
    // SAFETY: the fresh canary has one thread and verified permanent credentials.
    // Child branches use only async-signal-safe syscalls and terminate with _exit.
    let intermediate = unsafe { libc::fork() };
    if intermediate < 0 {
        return Err(Status::internal("fork cleanup canary"));
    }
    if intermediate == 0 {
        fork_escape_child(read.as_raw_fd(), write.as_raw_fd());
    }
    drop(write);
    let mut bytes = [0; 8];
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let observed = read_exact_until(&mut read, &mut bytes, deadline);
    let mut status = 0;
    loop {
        // SAFETY: intermediate is this process's own unreaped fork child and
        // status points to valid storage. It is never a recovered process PID.
        let waited = unsafe { libc::waitpid(intermediate, &mut status, libc::WNOHANG) };
        if waited == intermediate {
            break;
        }
        if waited == 0 {
            remaining(deadline)?;
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        if waited < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(Status::internal("reap intermediate cleanup canary"));
    }
    observed?;
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err(Status::failed_precondition(
            "intermediate cleanup canary failed",
        ));
    }
    let (pid_bytes, session_bytes) = bytes.split_at(4);
    let pid = i32::from_ne_bytes(
        pid_bytes
            .try_into()
            .map_err(|_| Status::internal("invalid canary PID record"))?,
    );
    let session = i32::from_ne_bytes(
        session_bytes
            .try_into()
            .map_err(|_| Status::internal("invalid canary session record"))?,
    );
    if pid <= 0 || session != intermediate || pid == session {
        return Err(Status::failed_precondition(
            "canary did not complete double-fork session escape",
        ));
    }
    Ok((pid, session))
}

fn fork_escape_child(read_fd: RawFd, write_fd: RawFd) -> ! {
    // SAFETY: this function is reached only in the freshly forked, dedicated
    // child. All FDs are inherited owned pipe endpoints; no Rust destructor runs.
    unsafe {
        libc::close(read_fd);
        let session = libc::setsid();
        if session < 0 {
            libc::_exit(120);
        }
        let grandchild = libc::fork();
        if grandchild < 0 {
            libc::_exit(121);
        }
        if grandchild != 0 {
            libc::close(write_fd);
            libc::_exit(0);
        }
        // The canary must outlive its parent, resist graceful termination, and
        // retain neither report writers nor a helper liveness endpoint.
        if libc::signal(libc::SIGTERM, libc::SIG_IGN) == libc::SIG_ERR
            || libc::signal(libc::SIGHUP, libc::SIG_IGN) == libc::SIG_ERR
        {
            libc::_exit(122);
        }
        let record = [libc::getpid(), session];
        let count = libc::write(
            write_fd,
            record.as_ptr().cast(),
            std::mem::size_of_val(&record),
        );
        libc::close(write_fd);
        for fd in [3, 4, 5] {
            libc::close(fd);
        }
        if count != std::mem::size_of_val(&record) as isize {
            libc::_exit(123);
        }
        loop {
            libc::pause();
        }
    }
}

fn verify_canary(
    ready: &Ready,
    account: &AccountLease,
) -> Result<(ProcessIdentity, ProcessIdentity), Status> {
    let supervisor = observe(ready.supervisor_pid)?;
    let descendant_pid = u32::try_from(ready.descendant_pid)
        .map_err(|_| Status::data_loss("invalid detached canary PID"))?;
    let descendant = observe(descendant_pid)?;
    for process in [&supervisor, &descendant] {
        if process.uid != account.uid || process.gid != account.gid {
            return Err(Status::permission_denied(
                "cleanup canary has foreign credentials",
            ));
        }
    }
    if supervisor.pid == descendant.pid
        || ready.detached_session <= 0
        || ready.detached_session == ready.descendant_pid
    {
        return Err(Status::failed_precondition(
            "cleanup canary is not a double-fork descendant",
        ));
    }
    let supervisor_pid =
        i32::try_from(supervisor.pid).map_err(|_| Status::data_loss("invalid supervisor PID"))?;
    // SAFETY: these getters observe process sessions and confer no signal authority.
    let (session, parent_session) = unsafe {
        (
            libc::getsid(ready.descendant_pid),
            libc::getsid(supervisor_pid),
        )
    };
    if session != ready.detached_session || parent_session <= 0 || session == parent_session {
        return Err(Status::failed_precondition(
            "cleanup canary did not escape its supervisor session",
        ));
    }
    Ok((supervisor, descendant))
}

#[allow(clippy::too_many_arguments)] // Three fixed FDs carry unrelated one-way channels.
fn spawn_mode(
    config: &HelperConfig,
    mode: &str,
    sandbox_id: &str,
    nonce: &str,
    input: &File,
    life: &File,
    output: &File,
    fence: &LeaseFence,
) -> Result<OwnedController, Status> {
    let mut command = Command::new(&config.helper.path);
    command
        .args(self_test_arguments(mode, sandbox_id, nonce))
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    place_in_process_group(&mut command, mode);
    helper::inherit_fds(&mut command, input, life, output)?;
    helper::inherit_lease_fence(&mut command, fence)?;
    let child = helper::spawn_launch_command(command)?;
    Ok(OwnedController {
        pid: child.id(),
        child: Some(child),
    })
}

/// Make a canary lead its own process group.
///
/// When the helper's LaunchDaemon job exits, launchd kills the processes left
/// in the job's process group, unless the job sets `AbandonProcessGroup`. A
/// canary killed that way never runs its liveness sweep. In its own group it
/// outlives the job's root processes and sweeps its account when their
/// liveness writer closes, as in the measured helper-loss case. Root watch
/// controllers stay in the job's group.
fn place_in_process_group(command: &mut Command, mode: &str) {
    if mode == "canary" {
        command.process_group(0);
    }
}

/// Build the fixed hidden helper invocation used by cleanup controllers.
///
/// The helper binary tests these exact arguments against its Clap parser so a
/// parser change cannot silently prevent the canary from reaching its mode.
#[doc(hidden)]
pub fn self_test_arguments<'a>(mode: &'a str, sandbox_id: &'a str, nonce: &'a str) -> [&'a str; 7] {
    [
        "cleanup-self-test",
        "--mode",
        mode,
        "--sandbox-id",
        sandbox_id,
        "--nonce",
        nonce,
    ]
}

fn inherited_pipe(fd: RawFd, writable: bool) -> Result<File, Status> {
    if !(3..=5).contains(&fd) {
        return Err(Status::invalid_argument(
            "invalid cleanup inherited descriptor",
        ));
    }
    // SAFETY: F_GETFD checks existence without taking ownership. Hidden CLI
    // invocation without a parent-provided endpoint must not create an invalid
    // OwnedFd. This fresh mode has no other thread which could close the FD.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(Status::permission_denied(
            "cleanup inherited descriptor is absent",
        ));
    }
    // SAFETY: each fixed descriptor is taken once by the fresh helper mode.
    // No unrelated File owner exists in that process for descriptors 3 through 5.
    let file = unsafe { File::from_raw_fd(fd) };
    validate_pipe(&file, writable)?;
    Ok(file)
}

fn validate_pipe(file: &File, writable: bool) -> Result<(), Status> {
    let metadata = file
        .metadata()
        .map_err(|_| Status::permission_denied("inspect cleanup inherited pipe"))?;
    // SAFETY: fcntl observes access flags on this live owned descriptor.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let access = if writable {
        libc::O_WRONLY
    } else {
        libc::O_RDONLY
    };
    // Darwin reports the inspecting UID for an anonymous pipe. Creator trust
    // comes from the protected launch document or lease, never pipe ownership.
    // This check only establishes the transport type and direction.
    if !metadata.file_type().is_fifo() || flags < 0 || flags & libc::O_ACCMODE != access {
        return Err(Status::permission_denied(
            "cleanup descriptor is not a directional pipe",
        ));
    }
    Ok(())
}

fn read_ready(file: &mut File, deadline: Instant) -> Result<Ready, Status> {
    match read_event(file, deadline)? {
        Event::Ready(ready) => Ok(ready),
        Event::Exited { .. } => Err(Status::failed_precondition(
            "cleanup controller exited before its canary was observed",
        )),
    }
}

fn read_event(file: &mut File, deadline: Instant) -> Result<Event, Status> {
    read_event_live(file, deadline, None)
}

fn read_event_live(
    file: &mut File,
    deadline: Instant,
    parent_liveness: Option<&File>,
) -> Result<Event, Status> {
    let mut length = [0; 4];
    read_exact_until_live(file, &mut length, deadline, parent_liveness)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_EVENT_BYTES {
        return Err(Status::resource_exhausted(
            "cleanup event exceeds its size limit",
        ));
    }
    let mut bytes = vec![0; length];
    read_exact_until_live(file, &mut bytes, deadline, parent_liveness)?;
    serde_json::from_slice(&bytes).map_err(|_| Status::data_loss("invalid cleanup event"))
}

fn write_event(file: &mut File, event: &Event) -> Result<(), Status> {
    let bytes = encode(event)?;
    if bytes.is_empty() || bytes.len() > MAX_EVENT_BYTES {
        return Err(Status::resource_exhausted(
            "cleanup event exceeds its size limit",
        ));
    }
    file.write_all(&(bytes.len() as u32).to_be_bytes())
        .and_then(|()| file.write_all(&bytes))
        .map_err(|_| Status::internal("write cleanup observation"))
}

fn read_exact_until(file: &mut File, bytes: &mut [u8], deadline: Instant) -> Result<(), Status> {
    read_exact_until_live(file, bytes, deadline, None)
}

/// The liveness pipe carries no payload. Readability, EOF, and errors all revoke
/// the root controller. Check it before consuming even a buffered canary event.
fn require_parent_alive(pipe: &File) -> Result<(), Status> {
    let mut descriptor = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN | libc::POLLHUP,
        revents: 0,
    };
    loop {
        // SAFETY: poll receives one initialized record for a borrowed live FD.
        let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if result != 0 || descriptor.revents != 0 {
            return Err(Status::cancelled("cleanup controller lost its root parent"));
        }
        return Ok(());
    }
}

fn read_exact_until_live(
    file: &mut File,
    mut bytes: &mut [u8],
    deadline: Instant,
    parent_liveness: Option<&File>,
) -> Result<(), Status> {
    while !bytes.is_empty() {
        let left = remaining(deadline)?;
        let mut descriptors = [
            libc::pollfd {
                fd: file.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            },
            libc::pollfd {
                // poll ignores a negative FD when this caller has no parent
                // cancellation channel (for example, the outer root observer).
                fd: parent_liveness.map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            },
        ];
        let timeout = left.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: poll receives the two initialized borrowed descriptor records.
        let result = unsafe { libc::poll(descriptors.as_mut_ptr(), 2, timeout) };
        if result < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Status::internal("poll cleanup observation"));
        }
        if result == 0 {
            continue;
        }
        if descriptors[1].revents != 0 {
            return Err(Status::cancelled("cleanup controller lost its root parent"));
        }
        if descriptors[0].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(Status::failed_precondition(
                "cleanup observation pipe failed",
            ));
        }
        match file.read(bytes) {
            Ok(0) => {
                return Err(Status::failed_precondition(
                    "cleanup controller closed its observation pipe",
                ));
            }
            Ok(count) => {
                bytes = bytes
                    .get_mut(count..)
                    .ok_or_else(|| Status::internal("cleanup read length overflow"))?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Status::internal("read cleanup observation")),
        }
    }
    Ok(())
}

fn observe(pid: u32) -> Result<ProcessIdentity, Status> {
    let pid = i32::try_from(pid).map_err(|_| Status::data_loss("invalid cleanup process PID"))?;
    let record = uid::inspect_process(pid)
        .map_err(|_| Status::failed_precondition("cannot inspect cleanup process identity"))?;
    helper::process_identity(&record)
}

fn uid_inventory(uid: DedicatedUid) -> Result<Vec<ProcessIdentity>, Status> {
    uid::inspect_uid_processes(uid)
        .map_err(|_| Status::failed_precondition("cannot obtain complete cleanup UID inventory"))?
        .iter()
        .map(helper::process_identity)
        .collect()
}

fn require_empty(uid: DedicatedUid) -> Result<(), Status> {
    if !uid_inventory(uid)?.is_empty() {
        return Err(Status::failed_precondition(
            "cleanup test requires an unused leased account",
        ));
    }
    Ok(())
}

fn wait_empty(uid: DedicatedUid, deadline: Instant) -> Result<(), Status> {
    loop {
        remaining(deadline)?;
        if uid_inventory(uid)?.is_empty() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn same_identity(left: &ProcessIdentity, right: &ProcessIdentity) -> bool {
    left.pid == right.pid
        && left.start_time_micros == right.start_time_micros
        && left.uid == right.uid
        && left.gid == right.gid
}

fn dedicated_uid(config: &HelperConfig, account: &AccountLease) -> Result<DedicatedUid, Status> {
    DedicatedUid::new(account.uid, config.operator_uid)
        .map_err(|_| Status::permission_denied("invalid cleanup lease UID"))
}

fn remaining(deadline: Instant) -> Result<Duration, Status> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Status::deadline_exceeded(
            "cleanup observation deadline expired",
        ));
    }
    Ok(left)
}

fn descriptor_digest(descriptor: &NativeDescriptor) -> Result<String, Status> {
    let encoded = descriptor
        .encode()
        .map_err(|_| Status::invalid_argument("invalid cleanup native descriptor"))?;
    Ok(format!("{:x}", Sha256::digest(&encoded.payload)))
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, Status> {
    serde_json::to_vec(value).map_err(|_| Status::internal("encode cleanup test evidence"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_validation_checks_direction_and_type_without_creator_uid() -> Result<(), Status> {
        let (read, write) = helper::pipe()?;
        validate_pipe(&read, false)?;
        validate_pipe(&write, true)?;
        assert!(validate_pipe(&read, true).is_err());
        assert!(validate_pipe(&write, false).is_err());
        let regular = tempfile::tempfile().map_err(|_| Status::internal("create pipe impostor"))?;
        assert!(validate_pipe(&regular, false).is_err());
        assert!(validate_pipe(&regular, true).is_err());
        let (socket, _peer) = std::os::unix::net::UnixStream::pair()
            .map_err(|_| Status::internal("create socket impostor"))?;
        let socket = File::from(std::os::fd::OwnedFd::from(socket));
        assert!(validate_pipe(&socket, false).is_err());
        assert!(validate_pipe(&socket, true).is_err());
        Ok(())
    }

    #[test]
    fn parent_loss_interrupts_a_stalled_canary_observation() -> Result<(), Status> {
        let (mut read, _write) = helper::pipe()?;
        let (life, life_writer) = helper::pipe()?;
        require_parent_alive(&life)?;
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            drop(life_writer);
        });
        let result = read_event_live(
            &mut read,
            Instant::now() + Duration::from_secs(2),
            Some(&life),
        );
        closer
            .join()
            .map_err(|_| Status::internal("join liveness fixture"))?;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(tonic::Code::Cancelled)
        );
        Ok(())
    }

    #[test]
    fn parent_loss_rejects_an_already_buffered_canary_event() -> Result<(), Status> {
        let (mut read, mut write) = helper::pipe()?;
        let (life, life_writer) = helper::pipe()?;
        write_event(
            &mut write,
            &Event::Exited {
                code: Some(0),
                signal: None,
            },
        )?;
        drop(life_writer);
        let result = read_event_live(
            &mut read,
            Instant::now() + Duration::from_secs(1),
            Some(&life),
        );
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(tonic::Code::Cancelled)
        );
        Ok(())
    }

    #[test]
    fn framing_rejects_oversized_claim_before_reading_a_body() -> Result<(), Status> {
        let (mut read, mut write) = helper::pipe()?;
        write
            .write_all(&((MAX_EVENT_BYTES + 1) as u32).to_be_bytes())
            .map_err(|_| Status::internal("write oversized frame fixture"))?;
        assert_eq!(
            read_event(&mut read, Instant::now() + Duration::from_millis(100))
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::ResourceExhausted)
        );
        Ok(())
    }

    #[test]
    fn framing_rejects_closed_or_stalled_observation() -> Result<(), Status> {
        let (mut read, write) = helper::pipe()?;
        assert_eq!(
            read_event(&mut read, Instant::now() + Duration::from_millis(5))
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::DeadlineExceeded)
        );
        drop(write);
        assert_eq!(
            read_event(&mut read, Instant::now() + Duration::from_millis(100))
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        Ok(())
    }

    #[test]
    fn event_parser_does_not_accept_forged_confirmation_flags() {
        let bytes = br#"{"event":"exited","observation":{"code":0,"signal":null,"cleanup_confirmed":true}}"#;
        assert!(serde_json::from_slice::<Event>(bytes).is_err());
    }

    #[test]
    fn process_birth_time_distinguishes_a_reused_pid() {
        let first = ProcessIdentity {
            pid: 42,
            start_time_micros: 1,
            uid: 62_000,
            gid: 62_000,
        };
        let reused = ProcessIdentity {
            start_time_micros: 2,
            ..first.clone()
        };
        assert!(!same_identity(&first, &reused));
    }

    #[test]
    fn owned_controller_records_the_actual_injected_signal() -> Result<(), Status> {
        let child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Status::internal("spawn owned signal fixture"))?;
        let mut controller = OwnedController {
            pid: child.id(),
            child: Some(child),
        };
        let result = controller.kill_and_wait(Instant::now() + Duration::from_secs(2))?;
        assert_eq!(result.signal(), Some(libc::SIGKILL));
        assert!(result.code().is_none());
        assert_eq!(
            controller
                .kill_and_wait(Instant::now() + Duration::from_secs(1))
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        Ok(())
    }

    fn spawn_fixture(program: &str, args: &[&str], stdin: File) -> Result<OwnedController, Status> {
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Status::internal("spawn canary fixture"))?;
        Ok(OwnedController {
            pid: child.id(),
            child: Some(child),
        })
    }

    #[test]
    fn only_the_canary_leaves_the_helper_process_group() -> Result<(), Status> {
        // SAFETY: getpgrp has no arguments and only reads this process's group.
        let helper_group = unsafe { libc::getpgrp() };
        for (mode, own_group) in [
            ("canary", true),
            ("supervisor-watch", false),
            ("helper-watch", false),
        ] {
            let mut command = Command::new("/bin/cat");
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            place_in_process_group(&mut command, mode);
            let mut child = command
                .spawn()
                .map_err(|_| Status::internal("spawn process group fixture"))?;
            let pid = i32::try_from(child.id())
                .map_err(|_| Status::internal("process group fixture PID"))?;
            // SAFETY: getpgid only reads the group of this unreaped child.
            let group = unsafe { libc::getpgid(pid) };
            drop(child.stdin.take());
            child
                .wait()
                .map_err(|_| Status::internal("reap process group fixture"))?;
            let expected = if own_group { pid } else { helper_group };
            assert_eq!(group, expected, "{mode} process group");
        }
        Ok(())
    }

    #[test]
    fn released_canary_exits_on_its_own_liveness_eof() -> Result<(), Status> {
        let (read, write) = helper::pipe()?;
        let mut canary = WatchedCanary {
            controller: spawn_fixture("/bin/cat", &[], read)?,
            liveness: Some(write),
            release_timeout: Duration::from_secs(5),
        };
        let exit = canary.release()?;
        // No kill reached the canary: it saw EOF and exited by itself.
        assert_eq!(exit.signal(), None);
        assert_eq!(exit.code(), Some(0));
        Ok(())
    }

    #[test]
    fn unresponsive_canary_is_killed_after_its_release_timeout() -> Result<(), Status> {
        let (read, write) = helper::pipe()?;
        let controller = spawn_fixture("/bin/sleep", &["30"], read)?;
        let pid =
            i32::try_from(controller.pid).map_err(|_| Status::internal("release fixture PID"))?;
        let mut canary = WatchedCanary {
            controller,
            liveness: Some(write),
            release_timeout: Duration::from_millis(50),
        };
        assert_eq!(
            canary.release().err().map(|error| error.code()),
            Some(tonic::Code::DeadlineExceeded)
        );
        let started = Instant::now();
        drop(canary);
        assert!(started.elapsed() < Duration::from_secs(2));
        let deadline = Instant::now() + Duration::from_secs(5);
        // SAFETY: signal 0 only probes whether the fixture PID still exists.
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(
                Instant::now() < deadline,
                "release fallback left the canary alive"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    #[test]
    fn failed_canary_sweeps_its_account_before_returning() {
        let mut swept = false;
        let error = sweep_before_exit(Status::internal("fixture failure"), || {
            swept = true;
            Ok::<(), ()>(())
        });
        assert!(swept);
        assert_eq!(error.code(), tonic::Code::Internal);
        let error = sweep_before_exit(Status::cancelled("fixture failure"), || Err(()));
        assert_eq!(error.code(), tonic::Code::Cancelled);
    }

    #[test]
    fn liveness_rejects_a_regular_file_without_starting_a_thread() -> Result<(), Status> {
        let file = tempfile::tempfile().map_err(|_| Status::internal("create liveness fixture"))?;
        let uid = DedicatedUid::new(62_000, 502)
            .map_err(|_| Status::internal("admit liveness fixture UID"))?;
        assert_eq!(
            arm_parent_liveness(file, uid)
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::PermissionDenied)
        );
        Ok(())
    }
}
