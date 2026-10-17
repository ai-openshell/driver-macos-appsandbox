// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Process ownership for commands launched through the signed App Sandbox app.
//!
//! The backend verifies the app signature and reserves a dedicated UID before
//! constructing this executor. Every launch checks that UID again and clears
//! the supervisor environment before starting the signed entry point. Pipes
//! carry output directly, so a slow reader applies kernel backpressure.

use std::collections::BTreeMap;
use std::io;
#[cfg(target_os = "macos")]
use std::mem::size_of;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use openshell_core::SandboxSessionId;
use openshell_core::provider_credentials::ProviderCredentialState;
use openshell_isolation_interface::contract::{
    BackendError, BoundaryExec, BoundaryExitStatus, BoundaryProcess, BoundarySignal, ExecSession,
    ExecSpec, ProcessAttachment, ProviderEnvironmentInstallation,
};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::launch_proof::AuthenticatedNativeLaunchProof;

const MAX_PROCESSES: usize = 128;
const WAIT_INTERVAL: Duration = Duration::from_millis(10);
const TERMINATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Immutable launch inputs supplied by the confirmed native backend.
#[derive(Debug, Clone)]
pub struct NativeLaunchConfig {
    /// Root-authenticated authority for this exact supervisor and generation.
    pub launch_proof: AuthenticatedNativeLaunchProof,
    /// Verified main executable of the signed app bundle, never its helper.
    pub runner: PathBuf,
    /// Dedicated non-root user reserved for this boundary.
    pub expected_uid: u32,
    /// Dedicated non-root primary group of the reserved user.
    pub expected_gid: u32,
    /// Writable Data directory of this user's app container.
    pub container_dir: PathBuf,
    /// Explicit workload environment; the supervisor environment is discarded.
    pub environment: BTreeMap<String, String>,
}

impl NativeLaunchConfig {
    fn validate(&self) -> Result<(), BackendError> {
        if self.expected_uid == 0 || self.expected_gid == 0 {
            return Err(BackendError::Denied(
                "native workloads require a non-root UID and GID".into(),
            ));
        }
        if self.launch_proof.uid() != self.expected_uid
            || self.launch_proof.gid() != self.expected_gid
        {
            return Err(BackendError::Denied(
                "native launch proof account differs from executor".into(),
            ));
        }
        validate_absolute_path(&self.runner, "signed runner")?;
        validate_absolute_path(&self.container_dir, "app container")?;
        for (name, value) in &self.environment {
            validate_environment_entry(name, value)?;
            if !baseline_name_allowed(name) {
                return Err(BackendError::Denied(format!(
                    "baseline environment key {name} is not an allowed platform key"
                )));
            }
        }
        let home = self.environment.get("HOME").map(Path::new);
        if home != Some(self.container_dir.as_path()) {
            return Err(BackendError::Denied(
                "baseline HOME must name the app container Data directory".into(),
            ));
        }
        if !crate::toolchain::baseline_consistent(&self.environment) {
            return Err(BackendError::Denied(
                "baseline PATH must contain only the system and protected toolchain directories"
                    .into(),
            ));
        }
        Ok(())
    }

    fn check_identity(&self) -> Result<(), BackendError> {
        // SAFETY: these libc calls have no pointers, side effects, or failure
        // sentinel; they read the calling process's current POSIX identities.
        let identity = unsafe {
            (
                libc::getuid(),
                libc::geteuid(),
                libc::getgid(),
                libc::getegid(),
            )
        };
        if identity
            != (
                self.expected_uid,
                self.expected_uid,
                self.expected_gid,
                self.expected_gid,
            )
        {
            return Err(BackendError::Denied(
                "native launcher no longer runs as the reserved UID and GID".into(),
            ));
        }
        Ok(())
    }

    fn prepare(&self, spec: &ExecSpec) -> Result<PreparedExec, BackendError> {
        if spec.pty {
            return Err(BackendError::Unsupported(
                "App Sandbox terminal sessions are not implemented".into(),
            ));
        }
        if spec.runtime_helper.is_some() {
            return Err(BackendError::Unsupported(
                "App Sandbox runtime helpers are not implemented".into(),
            ));
        }
        for (name, value) in &spec.env {
            validate_environment_entry(name, value)?;
            if reserved_environment_name(name) {
                return Err(BackendError::Denied(format!(
                    "exec cannot replace platform environment key {name}"
                )));
            }
        }
        let (program, args) = if let Some(shell) = &spec.shell {
            // A login request runs as a non-login shell. App Sandbox denies
            // reading /private/etc/profile, so `sh -l` printed an error on every
            // exec, and the path_helper it runs would reorder the baseline PATH.
            // The baseline environment is this platform's login environment.
            let mut args = Vec::new();
            if let Some(command) = &shell.command {
                args.push("-c".to_owned());
                args.push(command.clone());
            }
            ("/bin/sh".to_owned(), args)
        } else {
            (spec.program.clone(), spec.args.clone())
        };
        if program.is_empty()
            || program.as_bytes().contains(&0)
            || args.iter().any(|argument| argument.as_bytes().contains(&0))
        {
            return Err(BackendError::Process(
                "exec requires a nonempty program and arguments without NUL bytes".into(),
            ));
        }
        let workdir = match spec.workdir.as_deref() {
            None | Some("") => self.container_dir.clone(),
            Some(directory) => {
                let directory = Path::new(directory);
                if directory.as_os_str().as_bytes().contains(&0)
                    || directory
                        .components()
                        .any(|component| matches!(component, Component::ParentDir))
                {
                    return Err(BackendError::Denied(
                        "exec workdir cannot contain NUL bytes or parent traversal".into(),
                    ));
                }
                let resolved = if directory.is_absolute() {
                    directory.to_path_buf()
                } else {
                    self.container_dir.join(directory)
                };
                if !resolved.starts_with(&self.container_dir) {
                    return Err(BackendError::Denied(
                        "exec workdir must be within the app container".into(),
                    ));
                }
                resolved
            }
        };
        Ok(PreparedExec {
            program,
            args,
            workdir,
        })
    }
}

#[derive(Debug)]
struct PreparedExec {
    program: String,
    args: Vec<String>,
    workdir: PathBuf,
}

/// Launches processes after the backend confirms their native boundary.
pub struct NativeExecutor {
    config: NativeLaunchConfig,
    provider_credentials: ProviderCredentialState,
    session_id: SandboxSessionId,
    // Admission, provider acknowledgment, and termination share this lock.
    // Once closing is set, neither a new child nor a new ack can be produced.
    launches: Mutex<LaunchState>,
}

#[derive(Default)]
struct LaunchState {
    closing: bool,
    processes: Vec<Arc<NativeProcess>>,
}

impl NativeExecutor {
    /// Construct an executor using inputs from an already confirmed boundary.
    ///
    /// # Errors
    ///
    /// Rejects root identities, relative paths, and baseline environment keys
    /// that might carry supervisor credentials or alter trusted program loading.
    pub fn new(
        config: NativeLaunchConfig,
        provider_credentials: ProviderCredentialState,
        session_id: SandboxSessionId,
    ) -> Result<Self, BackendError> {
        config.validate()?;
        Ok(Self {
            config,
            provider_credentials,
            session_id,
            launches: Mutex::new(LaunchState::default()),
        })
    }

    /// Start the admitted agent while retaining its first stdio attachment.
    ///
    /// # Errors
    ///
    /// Rejects inactive boundaries, identity changes, unsupported exec options,
    /// nonempty provider environments, and process creation failures.
    pub async fn spawn_agent(
        &self,
        spec: ExecSpec,
    ) -> Result<Arc<dyn BoundaryProcess>, BackendError> {
        let process = self.spawn(spec).await?;
        Ok(process)
    }

    async fn spawn(&self, spec: ExecSpec) -> Result<Arc<NativeProcess>, BackendError> {
        let prepared = self.config.prepare(&spec)?;
        let mut launches = self.launches.lock().await;
        ensure_active(&launches)?;

        // An exited leader may still own running background children. Retain
        // its zombie until the group is killed; pruning must never discard the
        // only safe reference to that group's original identity.
        prune_finished_processes(&mut launches.processes).await?;
        if launches.processes.len() >= MAX_PROCESSES {
            return Err(BackendError::Unavailable(
                "native boundary process limit reached".into(),
            ));
        }

        let mut command = Command::new(&self.config.runner);
        command
            .arg("exec")
            .arg("--workdir")
            .arg(&prepared.workdir)
            .arg("--")
            .arg(&prepared.program)
            .args(&prepared.args)
            .env_clear()
            .envs(&self.config.environment)
            .envs(spec.env.iter().map(|(name, value)| (name, value)))
            .current_dir(&self.config.container_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command.as_std_mut().process_group(0);

        // No await separates this final identity check from spawn. The runner
        // applies App Sandbox before resolving the user program or its workdir.
        self.empty_provider_installation()?;
        self.config.check_identity()?;
        self.config
            .launch_proof
            .attach_to_command(command.as_std_mut())?;
        let child = command
            .spawn()
            .map_err(|error| BackendError::Process(format!("start signed app runner: {error}")))?;
        let process = Arc::new(NativeProcess::from_child(child)?);
        launches.processes.push(process.clone());
        Ok(process)
    }

    fn empty_provider_installation(&self) -> Result<ProviderEnvironmentInstallation, BackendError> {
        let snapshot = self
            .provider_credentials
            .child_environment_snapshot()
            .map_err(|error| {
                BackendError::Process(format!("snapshot provider environment: {error}"))
            })?;
        if !snapshot.environment.is_empty() {
            return Err(BackendError::Unsupported(
                "offline App Sandbox boundaries cannot install provider environments".into(),
            ));
        }
        // There is no remote process to acknowledge an environment update:
        // this local executor is the launch authority and env_clear installs
        // exactly this empty provider map for every future signed-app launch.
        Ok(ProviderEnvironmentInstallation {
            installation_id: snapshot.installation_id,
            revision: snapshot.revision,
            session_id: self.session_id,
        })
    }

    /// Close admission and kill every retained process group.
    ///
    /// The backend must additionally terminate the reserved UID's processes:
    /// a hostile descendant can leave its original POSIX process group. Success
    /// here therefore does not confirm termination of the entire boundary.
    ///
    /// # Errors
    ///
    /// Reports the first group termination or wait failure after attempting
    /// every retained process. Admission remains closed when cleanup fails.
    pub async fn terminate_all(&self) -> Result<(), BackendError> {
        let processes = {
            let mut launches = self.launches.lock().await;
            launches.closing = true;
            launches.processes.clone()
        };
        let mut first_error = None;
        // Signal every group before waiting for any one of them. This also
        // avoids one child's blocked cleanup delaying signals to the others.
        for process in &processes {
            if let Err(error) = process.signal(BoundarySignal::Kill).await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        let deadline = tokio::time::Instant::now() + TERMINATION_TIMEOUT;
        for process in &processes {
            let result = tokio::time::timeout_at(deadline, process.wait())
                .await
                .map_err(|_| {
                    BackendError::Unavailable(
                        "native process groups did not exit before cleanup deadline".into(),
                    )
                })
                .and_then(|result| result);
            if let Err(error) = result
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl BoundaryExec for NativeExecutor {
    async fn exec(&self, spec: ExecSpec) -> Result<ExecSession, BackendError> {
        let process = self.spawn(spec).await?;
        let attachment = process.attach().await?;
        Ok(ExecSession {
            process,
            stdin: Some(attachment.stdin),
            stdout: attachment.stdout,
            stderr: attachment.stderr,
            terminal: attachment.terminal,
            output_status: None,
        })
    }

    async fn synchronize_provider_environment(
        &self,
    ) -> Result<ProviderEnvironmentInstallation, BackendError> {
        let launches = self.launches.lock().await;
        ensure_active(&launches)?;
        self.config.check_identity()?;
        self.empty_provider_installation()
    }
}

fn ensure_active(launches: &LaunchState) -> Result<(), BackendError> {
    if launches.closing {
        Err(BackendError::Terminated(
            "native boundary is terminating".into(),
        ))
    } else {
        Ok(())
    }
}

struct NativeProcess {
    state: Mutex<ProcessState>,
    attachment: Mutex<Option<ProcessAttachment>>,
}

struct ProcessState {
    child: Child,
    // waitid(WNOWAIT) records exit without releasing the leader's PID. A shell
    // can exit while background children still occupy its original group.
    // Reaping occurs only after SIGKILL has cleaned that group, under this lock.
    status: Option<BoundaryExitStatus>,
    group_cleaned: bool,
    reaped: bool,
}

impl NativeProcess {
    fn from_child(mut child: Child) -> Result<Self, BackendError> {
        let stdin = child.stdin.take().ok_or_else(|| {
            BackendError::Process("signed runner did not retain its stdin pipe".into())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            BackendError::Process("signed runner did not retain its stdout pipe".into())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            BackendError::Process("signed runner did not retain its stderr pipe".into())
        })?;
        Ok(Self {
            state: Mutex::new(ProcessState {
                child,
                status: None,
                group_cleaned: false,
                reaped: false,
            }),
            attachment: Mutex::new(Some(ProcessAttachment {
                stdin: Box::new(stdin),
                stdout: Box::new(stdout),
                stderr: Some(Box::new(stderr)),
                terminal: None,
            })),
        })
    }

    async fn poll_exit(&self) -> Result<Option<BoundaryExitStatus>, BackendError> {
        let mut state = self.state.lock().await;
        if state.status.is_none() {
            let pid = state.child.id().ok_or_else(|| {
                BackendError::Process("native child lost its retained process identity".into())
            })?;
            state.status = observe_exit(pid)?;
        }
        if state.status.is_some() && state.group_cleaned && !state.reaped {
            let reaped = state.child.try_wait().map_err(|error| {
                BackendError::Process(format!("reap native child after group cleanup: {error}"))
            })?;
            let Some(reaped) = reaped else {
                return Err(BackendError::Process(
                    "observed terminal native child was no longer waitable".into(),
                ));
            };
            if Some(boundary_status(reaped)?) != state.status {
                return Err(BackendError::Process(
                    "native child changed terminal status during group cleanup".into(),
                ));
            }
            state.reaped = true;
        }
        Ok(state.status)
    }
}

#[async_trait]
impl BoundaryProcess for NativeProcess {
    async fn attach(&self) -> Result<ProcessAttachment, BackendError> {
        self.attachment.lock().await.take().ok_or_else(|| {
            BackendError::Process("native process standard I/O was already attached".into())
        })
    }

    async fn wait(&self) -> Result<BoundaryExitStatus, BackendError> {
        loop {
            if let Some(status) = self.poll_exit().await? {
                return Ok(status);
            }
            // Do not retain the process mutex across this await. A concurrent
            // signal must remain available while wait observes a live child.
            tokio::time::sleep(WAIT_INTERVAL).await;
        }
    }

    async fn signal(&self, signal: BoundarySignal) -> Result<(), BackendError> {
        let mut state = self.state.lock().await;
        if state.reaped {
            return Ok(());
        }
        let Some(pid) = state.child.id() else {
            return Err(BackendError::Process(
                "native child lost its process handle before status was recorded".into(),
            ));
        };
        let pid = i32::try_from(pid)
            .map_err(|_| BackendError::Process("native child PID is out of range".into()))?;
        let signal = match signal {
            BoundarySignal::Term => libc::SIGTERM,
            BoundarySignal::Kill => libc::SIGKILL,
            BoundarySignal::Int => libc::SIGINT,
            BoundarySignal::Hup => libc::SIGHUP,
        };
        // SAFETY: spawn created a distinct process group with this retained
        // child's PID. The mutex excludes all reaping while kill addresses
        // that group; a zombie leader still reserves its PID until try_wait.
        let result = unsafe { libc::kill(-pid, signal) };
        let group_error = (result != 0).then(io::Error::last_os_error);
        // A running child can change groups after launch. SIGKILL additionally
        // targets the retained child handle so moving groups cannot keep the
        // admitted process alive. The external UID cleanup owns descendants
        // which escape both this group and this direct-child handle.
        if signal == libc::SIGKILL {
            state.child.start_kill().map_err(|error| {
                BackendError::Process(format!("kill retained native child: {error}"))
            })?;
        }
        let Some(error) = group_error else {
            if signal == libc::SIGKILL {
                state.group_cleaned = true;
            }
            return Ok(());
        };
        if error.raw_os_error() == Some(libc::ESRCH) && signal == libc::SIGKILL {
            state.group_cleaned = true;
            return Ok(());
        }
        if signal == libc::SIGKILL && error.raw_os_error() == Some(libc::EPERM) {
            if state.status.is_none() {
                state.status = observe_exit(pid as u32)?;
            }
            // Darwin can reject a group signal when its only member is an
            // exited leader. EPERM itself is never proof of emptiness. While
            // WNOWAIT still pins that leader, require two complete group lists
            // containing no other process before acknowledging cleanup.
            if state.status.is_some() && group_contains_only_retained_leader(pid)? {
                state.group_cleaned = true;
                return Ok(());
            }
        }
        Err(BackendError::Process(format!(
            "signal native process group: {error}"
        )))
    }

    async fn terminate(&self) -> Result<(), BackendError> {
        self.signal(BoundarySignal::Kill).await?;
        tokio::time::timeout(TERMINATION_TIMEOUT, self.wait())
            .await
            .map_err(|_| {
                BackendError::Unavailable(
                    "native process did not exit before cleanup deadline".into(),
                )
            })??;
        Ok(())
    }
}

impl Drop for NativeProcess {
    fn drop(&mut self) {
        let state = self.state.get_mut();
        if !state.reaped
            && let Some(pid) = state.child.id().and_then(|pid| i32::try_from(pid).ok())
        {
            // SAFETY: exclusive ownership prevents concurrent reaping,
            // and an unreaped child retains this process-group identity.
            // Drop is best effort; terminate_all reports cleanup errors.
            let _ = unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    }
}

async fn prune_finished_processes(
    processes: &mut Vec<Arc<NativeProcess>>,
) -> Result<(), BackendError> {
    let mut index = 0;
    while index < processes.len() {
        let process = &processes[index];
        let exited = process.poll_exit().await?.is_some();
        let cleaned = process.state.lock().await.group_cleaned;
        // A live attachment may still be streaming a background child's output.
        // Leave its group pinned until explicit termination; when no consumer
        // retains the process, cleanup precedes removal from the registry.
        if exited && (cleaned || Arc::strong_count(process) == 1) {
            process.terminate().await?;
            processes.swap_remove(index);
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn observe_exit(pid: u32) -> Result<Option<BoundaryExitStatus>, BackendError> {
    // SAFETY: zero is a valid initial representation for siginfo_t. waitid
    // writes only within that object and WNOWAIT leaves the child unreaped.
    let mut information: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid,
            &mut information,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(BackendError::Process(format!(
            "observe native child without reaping: {error}"
        )));
    }
    // SAFETY: waitid initialized the SIGCHLD fields when it reported a child;
    // the zero-initialized si_pid remains zero when WNOHANG reports no exit.
    let observed_pid = unsafe { information.si_pid() };
    if observed_pid == 0 {
        return Ok(None);
    }
    if observed_pid as u32 != pid {
        return Err(BackendError::Process(
            "native exit observation returned a different process identity".into(),
        ));
    }
    let status = unsafe { information.si_status() };
    match information.si_code {
        libc::CLD_EXITED => Ok(Some(BoundaryExitStatus::Exited(status))),
        libc::CLD_KILLED | libc::CLD_DUMPED => Ok(Some(BoundaryExitStatus::Signaled(status))),
        _ => Err(BackendError::Process(
            "native exit observation returned a nonterminal status".into(),
        )),
    }
}

#[cfg(target_os = "macos")]
fn group_contains_only_retained_leader(leader: i32) -> Result<bool, BackendError> {
    const PROC_PGRP_ONLY: u32 = 2;
    const MAX_GROUP_MEMBERS: usize = 1_048_576;

    let snapshot = || -> Result<Vec<i32>, BackendError> {
        // SAFETY: __error addresses this thread's errno, and a null output
        // buffer requests only the kernel's required list capacity.
        let estimate = unsafe {
            *libc::__error() = 0;
            libc::proc_listpids(PROC_PGRP_ONLY, leader as u32, std::ptr::null_mut(), 0)
        };
        let error = io::Error::last_os_error();
        if estimate < 0 || (estimate == 0 && error.raw_os_error() != Some(0)) {
            return Err(BackendError::Process(format!(
                "size retained native process group: {error}"
            )));
        }
        let capacity = (estimate as usize / size_of::<i32>()).saturating_add(64);
        if capacity > MAX_GROUP_MEMBERS {
            return Err(BackendError::Process(
                "native process group exceeds inspection capacity".into(),
            ));
        }
        let mut members = vec![0_i32; capacity];
        let bytes = i32::try_from(capacity * size_of::<i32>())
            .map_err(|_| BackendError::Process("native process group list size overflow".into()))?;
        // SAFETY: the vector is initialized and has bytes writable capacity.
        // This call observes a group whose unreaped leader cannot be reused.
        let received = unsafe {
            *libc::__error() = 0;
            libc::proc_listpids(
                PROC_PGRP_ONLY,
                leader as u32,
                members.as_mut_ptr().cast(),
                bytes,
            )
        };
        let error = io::Error::last_os_error();
        if received < 0 || (received == 0 && error.raw_os_error() != Some(0)) {
            return Err(BackendError::Process(format!(
                "inspect retained native process group: {error}"
            )));
        }
        if received >= bytes || !(received as usize).is_multiple_of(size_of::<i32>()) {
            return Err(BackendError::Process(
                "retained native process group list was incomplete".into(),
            ));
        }
        members.truncate(received as usize / size_of::<i32>());
        members.retain(|pid| *pid != 0);
        if members.iter().any(|pid| *pid < 0) {
            return Err(BackendError::Process(
                "retained native process group returned an invalid PID".into(),
            ));
        }
        members.sort_unstable();
        members.dedup();
        Ok(members)
    };
    let before = snapshot()?;
    if before.iter().any(|pid| *pid != leader) {
        return Ok(false);
    }
    let after = snapshot()?;
    Ok(before == after && after.iter().all(|pid| *pid == leader))
}

#[cfg(not(target_os = "macos"))]
fn group_contains_only_retained_leader(_leader: i32) -> Result<bool, BackendError> {
    Err(BackendError::Unsupported(
        "native process group inspection requires macOS".into(),
    ))
}

fn boundary_status(status: ExitStatus) -> Result<BoundaryExitStatus, BackendError> {
    if let Some(code) = status.code() {
        Ok(BoundaryExitStatus::Exited(code))
    } else if let Some(signal) = status.signal() {
        Ok(BoundaryExitStatus::Signaled(signal))
    } else {
        Err(BackendError::Process(
            "native wait returned neither exit code nor terminating signal".into(),
        ))
    }
}

fn validate_absolute_path(path: &Path, field: &str) -> Result<(), BackendError> {
    if !path.is_absolute()
        || path == Path::new("/")
        || path.as_os_str().as_bytes().contains(&0)
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(BackendError::Denied(format!(
            "{field} must be an absolute non-root path without parent traversal"
        )));
    }
    Ok(())
}

fn validate_environment_entry(name: &str, value: &str) -> Result<(), BackendError> {
    if name.is_empty()
        || name.as_bytes().contains(&0)
        || name.contains('=')
        || value.as_bytes().contains(&0)
    {
        return Err(BackendError::Denied(
            "environment keys and values must be valid process environment entries".into(),
        ));
    }
    Ok(())
}

fn baseline_name_allowed(name: &str) -> bool {
    matches!(
        name,
        "HOME" | "PATH" | "TMPDIR" | "USER" | "LOGNAME" | "SHELL" | "LANG" | "TERM" | "TZ"
    ) || name.starts_with("LC_")
        || crate::toolchain::toolchain_key(name)
}

fn reserved_environment_name(name: &str) -> bool {
    matches!(
        name,
        "HOME" | "PATH" | "TMPDIR" | "USER" | "LOGNAME" | "SHELL" | "SECURITYSESSIONID"
    ) || [
        "LD_",
        "DYLD_",
        "OPENSHELL_",
        "SUPERVISOR_",
        "GATEWAY_",
        "SSH_",
        "XPC_",
        "__XPC_",
        "__CF_",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
        || crate::toolchain::toolchain_key(name)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use openshell_isolation_interface::contract::{RuntimeHelper, ShellSpec};
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::toolchain::SYSTEM_PATH;

    fn launch_config() -> NativeLaunchConfig {
        NativeLaunchConfig {
            launch_proof: AuthenticatedNativeLaunchProof::test_fixture(1001, 1001),
            runner: PathBuf::from("/Applications/NativeRunner.app/Contents/MacOS/NativeRunner"),
            expected_uid: 1001,
            expected_gid: 1001,
            container_dir: PathBuf::from("/Users/native/Library/Containers/example.native/Data"),
            environment: BTreeMap::from([
                (
                    "HOME".into(),
                    "/Users/native/Library/Containers/example.native/Data".into(),
                ),
                ("PATH".into(), SYSTEM_PATH.into()),
            ]),
        }
    }

    fn exec_spec() -> ExecSpec {
        ExecSpec {
            program: "/usr/bin/true".into(),
            args: vec![],
            shell: None,
            runtime_helper: None,
            env: vec![],
            workdir: None,
            pty: false,
        }
    }

    fn child(program: &str, args: &[&str]) -> Result<NativeProcess, BackendError> {
        let mut command = Command::new(program);
        command
            .args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command.as_std_mut().process_group(0);
        NativeProcess::from_child(command.spawn().map_err(|error| {
            BackendError::Process(format!("spawn trusted process test helper: {error}"))
        })?)
    }

    #[test]
    fn rejects_credentials_and_loader_controls_in_both_environments() {
        for name in ["OPENSHELL_API_TOKEN", "DYLD_INSERT_LIBRARIES", "LD_PRELOAD"] {
            let mut config = launch_config();
            config.environment.insert(name.into(), "value".into());
            assert!(config.validate().is_err(), "baseline accepted {name}");
            let mut spec = exec_spec();
            spec.env.push((name.into(), "value".into()));
            assert!(
                launch_config().prepare(&spec).is_err(),
                "exec accepted {name}"
            );
        }
        for name in ["HOME", "PATH", "SSH_AUTH_SOCK", "GATEWAY_TOKEN"] {
            let mut spec = exec_spec();
            spec.env.push((name.into(), "value".into()));
            assert!(
                launch_config().prepare(&spec).is_err(),
                "exec accepted {name}"
            );
        }
    }

    #[test]
    fn rejects_root_ids_and_wrong_platform_paths() {
        let mut config = launch_config();
        assert!(config.validate().is_ok());
        config.expected_uid = 0;
        assert!(config.validate().is_err());
        config = launch_config();
        config.expected_gid = 0;
        assert!(config.validate().is_err());
        config = launch_config();
        config.environment.insert("PATH".into(), "/tmp:/bin".into());
        assert!(config.validate().is_err());
        config = launch_config();
        crate::toolchain::add_to(&mut config.environment);
        assert!(config.validate().is_ok());
        config.environment.remove("SDKROOT");
        assert!(config.validate().is_err());
        config = launch_config();
        config
            .environment
            .insert("HOME".into(), "/Users/operator".into());
        assert!(config.validate().is_err());
    }

    #[test]
    fn shell_request_never_uses_supplied_program() -> Result<(), BackendError> {
        let mut spec = exec_spec();
        spec.program = "/tmp/untrusted-shell".into();
        spec.args = vec!["ignored".into()];
        spec.shell = Some(ShellSpec {
            command: Some("printf '%s' 'a; b'".into()),
            login: true,
        });
        let prepared = launch_config().prepare(&spec)?;
        assert_eq!(prepared.program, "/bin/sh");
        assert_eq!(prepared.args, ["-c", "printf '%s' 'a; b'"]);
        Ok(())
    }

    #[test]
    fn login_request_runs_without_the_system_profile() -> Result<(), BackendError> {
        for (login, command) in [(true, Some("true")), (false, Some("true")), (true, None)] {
            let mut spec = exec_spec();
            spec.shell = Some(ShellSpec {
                command: command.map(str::to_owned),
                login,
            });
            let prepared = launch_config().prepare(&spec)?;
            assert_eq!(prepared.program, "/bin/sh");
            assert!(
                !prepared.args.iter().any(|argument| argument == "-l"),
                "login={login} command={command:?} passed -l"
            );
            let expected: Vec<String> = command
                .map(|command| vec!["-c".to_owned(), command.to_owned()])
                .unwrap_or_default();
            assert_eq!(prepared.args, expected);
        }
        Ok(())
    }

    #[test]
    fn confines_workdir_and_rejects_unsupported_options() -> Result<(), BackendError> {
        let config = launch_config();
        let mut spec = exec_spec();
        spec.workdir = Some("project".into());
        assert_eq!(
            config.prepare(&spec)?.workdir,
            config.container_dir.join("project")
        );
        for workdir in ["../escape", "/Users/operator", "subdir/../../escape"] {
            spec.workdir = Some(workdir.into());
            assert!(config.prepare(&spec).is_err());
        }
        spec = exec_spec();
        spec.pty = true;
        assert!(matches!(
            config.prepare(&spec),
            Err(BackendError::Unsupported(_))
        ));
        spec = exec_spec();
        spec.runtime_helper = Some(RuntimeHelper::Sftp);
        assert!(matches!(
            config.prepare(&spec),
            Err(BackendError::Unsupported(_))
        ));
        Ok(())
    }

    #[test]
    fn only_empty_provider_snapshot_is_acknowledged() -> Result<(), BackendError> {
        let session_id = SandboxSessionId::new();
        let state = ProviderCredentialState::from_child_env_snapshot(7, HashMap::new());
        let expected = state.child_environment_snapshot().map_err(|error| {
            BackendError::Process(format!("snapshot test provider state: {error}"))
        })?;
        let executor = NativeExecutor::new(launch_config(), state.clone(), session_id)?;
        assert_eq!(
            executor.empty_provider_installation()?,
            ProviderEnvironmentInstallation {
                installation_id: expected.installation_id,
                revision: 7,
                session_id,
            }
        );
        state.install_child_env_snapshot(
            8,
            HashMap::from([("PROVIDER_TOKEN".into(), "placeholder".into())]),
        );
        assert!(matches!(
            executor.empty_provider_installation(),
            Err(BackendError::Unsupported(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_waiters_share_status_and_reaped_signal_is_noop() -> Result<(), BackendError>
    {
        // Wait now observes without reaping. Keep a live group member until
        // explicit cleanup, then verify signals are no-ops after final reap.
        let process = child("/bin/sh", &["-c", "/bin/sleep 30 & exit 0"])?;
        let (first, second) = tokio::join!(process.wait(), process.wait());
        assert_eq!(first?, BoundaryExitStatus::Exited(0));
        assert_eq!(second?, BoundaryExitStatus::Exited(0));
        process.terminate().await?;
        assert!(process.state.lock().await.reaped);
        process.signal(BoundarySignal::Kill).await?;
        assert_eq!(process.wait().await?, BoundaryExitStatus::Exited(0));
        Ok(())
    }

    #[tokio::test]
    async fn attachment_is_unique_and_wait_does_not_block_termination() -> Result<(), BackendError>
    {
        let process = child("/bin/sleep", &["30"])?;
        let attachment = process.attach().await?;
        assert!(process.attach().await.is_err());
        let (status, stopped) = tokio::join!(process.wait(), process.terminate());
        stopped?;
        assert_eq!(status?, BoundaryExitStatus::Signaled(libc::SIGKILL));
        drop(attachment);
        Ok(())
    }

    async fn exited_shell_with_background_child()
    -> Result<(Arc<NativeProcess>, ProcessAttachment), BackendError> {
        // The shell exits first while sleep retains its inherited stdout pipe.
        // EOF within the test deadline proves group cleanup without signaling
        // a numeric PID after the process object has relinquished ownership.
        let process = Arc::new(child(
            "/bin/sh",
            &["-c", "/bin/sleep 30 & echo background-ready; exit 0"],
        )?);
        let mut attachment = process.attach().await?;
        let mut marker = [0; 17];
        tokio::time::timeout(
            Duration::from_secs(3),
            attachment.stdout.read_exact(&mut marker),
        )
        .await
        .map_err(|error| BackendError::Process(format!("read background marker: {error}")))?
        .map_err(|error| BackendError::Process(format!("read background marker: {error}")))?;
        assert_eq!(&marker, b"background-ready\n");
        assert_eq!(process.wait().await?, BoundaryExitStatus::Exited(0));
        assert!(!process.state.lock().await.reaped);
        Ok((process, attachment))
    }

    async fn assert_background_pipe_closed(
        attachment: &mut ProcessAttachment,
    ) -> Result<(), BackendError> {
        let mut byte = [0; 1];
        let count = tokio::time::timeout(Duration::from_secs(3), attachment.stdout.read(&mut byte))
            .await
            .map_err(|error| {
                BackendError::Process(format!("background child retained stdout: {error}"))
            })?
            .map_err(|error| BackendError::Process(format!("read background stdout: {error}")))?;
        assert_eq!(
            count, 0,
            "background child must exit before the pipe closes"
        );
        Ok(())
    }

    #[tokio::test]
    async fn terminate_cleans_group_after_wait_observed_leader_exit() -> Result<(), BackendError> {
        let (process, mut attachment) = exited_shell_with_background_child().await?;
        process.terminate().await?;
        assert!(process.state.lock().await.reaped);
        assert_background_pipe_closed(&mut attachment).await?;
        assert_eq!(process.wait().await?, BoundaryExitStatus::Exited(0));
        Ok(())
    }

    #[tokio::test]
    async fn registry_pruning_retains_or_cleans_exited_leaders_group() -> Result<(), BackendError> {
        let (process, mut attachment) = exited_shell_with_background_child().await?;
        let mut processes = vec![process.clone()];
        prune_finished_processes(&mut processes).await?;
        assert_eq!(
            processes.len(),
            1,
            "a consumer still owns this process group"
        );
        assert!(!process.state.lock().await.reaped);
        drop(process);
        prune_finished_processes(&mut processes).await?;
        assert!(processes.is_empty());
        assert_background_pipe_closed(&mut attachment).await?;
        Ok(())
    }

    #[tokio::test]
    async fn terminate_after_noop_exit() -> Result<(), BackendError> {
        let process = child("/usr/bin/true", &[])?;
        assert_eq!(process.wait().await?, BoundaryExitStatus::Exited(0));
        process.terminate().await?;
        assert!(process.state.lock().await.reaped);
        assert_eq!(process.wait().await?, BoundaryExitStatus::Exited(0));
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn group_inspection_rejects_a_live_background_member() -> Result<(), BackendError> {
        let (process, mut attachment) = exited_shell_with_background_child().await?;
        let leader =
            process.state.lock().await.child.id().ok_or_else(|| {
                BackendError::Process("test lost its unreaped group leader".into())
            })?;
        assert!(!group_contains_only_retained_leader(leader as i32)?);
        process.terminate().await?;
        assert_background_pipe_closed(&mut attachment).await?;
        Ok(())
    }
}
