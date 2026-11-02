// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Process ownership for commands launched through the signed App Sandbox app.
//!
//! The backend verifies the app signature and reserves a dedicated UID before
//! constructing this executor. Every launch checks that UID again and clears
//! the supervisor environment before starting the signed entry point. Pipes
//! carry output directly, so a slow reader applies kernel backpressure.
//!
//! A terminal exec instead gets a fresh pseudo-terminal allocated here,
//! outside App Sandbox. The runner leads a new session whose controlling
//! terminal is that pty, and this executor keeps the master: resize and every
//! byte of I/O pass through it. Output is merged and post-processed by the line
//! discipline; a full output queue still blocks the writer.

use std::collections::BTreeMap;
use std::io;
#[cfg(target_os = "macos")]
use std::mem::size_of;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use openshell_isolation_interface::contract::{
    BackendError, BoundaryExitStatus, BoundaryInput, BoundaryOutput, BoundarySignal, ExecSpec,
    RuntimeHelper,
};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::launch_proof::AuthenticatedNativeLaunchProof;

const MAX_PROCESSES: usize = 128;
const WAIT_INTERVAL: Duration = Duration::from_millis(10);
const TERMINATION_TIMEOUT: Duration = Duration::from_secs(5);
/// Host pseudo-terminals are a shared, bounded resource (`kern.tty.ptmx_max`).
/// One sandbox must not be able to exhaust them for the operator's terminals.
const MAX_TERMINALS: usize = 16;
const DEFAULT_TERMINAL_COLUMNS: u16 = 80;
const DEFAULT_TERMINAL_ROWS: u16 = 24;
const DEFAULT_TERMINAL_TYPE: &str = "xterm-256color";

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
    /// Admitted create-time settings, applied only to workload processes.
    pub workload_environment: BTreeMap<String, String>,
    /// Supervisor-prepared proxy routing, trust and provider placeholders.
    pub managed_environment: BTreeMap<String, String>,
    pub limits: crate::resources::NativeLimits,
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
        crate::environment::validate_workload_environment(
            self.workload_environment
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )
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
        crate::environment::validate_workload_environment(
            spec.env
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )?;
        let (program, args) = if let Some(RuntimeHelper::Sftp) = spec.runtime_helper {
            if spec.pty || spec.shell.is_some() || !spec.program.is_empty() || !spec.args.is_empty()
            {
                return Err(BackendError::Unsupported(
                    "native SFTP requires a pipe session without a caller command or shell".into(),
                ));
            }
            let helper = self
                .runner
                .parent()
                .ok_or_else(|| BackendError::Descriptor("runner has no bundle directory".into()))?
                .join("appsandbox-sftp");
            (helper.to_string_lossy().into_owned(), Vec::new())
        } else if let Some(shell) = &spec.shell {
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
            terminal: spec.pty,
        })
    }
}

#[derive(Debug)]
struct PreparedExec {
    program: String,
    args: Vec<String>,
    workdir: PathBuf,
    terminal: bool,
}

impl PreparedExec {
    /// The runner verb selects its stdio contract explicitly; the runner never
    /// infers terminal mode from the descriptors it happens to receive.
    fn runner_verb(&self) -> &'static str {
        if self.terminal { "exec-tty" } else { "exec" }
    }
}

/// Standard I/O of one process, handed out once.
pub struct ProcessAttachment {
    pub stdin: BoundaryInput,
    pub stdout: BoundaryOutput,
    /// Absent for a terminal, whose line discipline merges stderr into stdout.
    pub stderr: Option<BoundaryOutput>,
    /// Resize control of a terminal exec.
    pub terminal: Option<Arc<NativeTerminal>>,
}

/// Launches processes after the backend confirms their native boundary.
pub struct NativeExecutor {
    config: NativeLaunchConfig,
    // Admission and termination share this lock. Once closing is set, no new
    // child can be produced.
    launches: Mutex<LaunchState>,
}

#[derive(Default)]
struct LaunchState {
    closing: bool,
    processes: Vec<Arc<NativeProcess>>,
    provider_environment: BTreeMap<String, String>,
}

impl NativeExecutor {
    /// Construct an executor using inputs from an already confirmed boundary.
    ///
    /// Prepared provider placeholders are published atomically for later execs.
    ///
    /// # Errors
    ///
    /// Rejects root identities, relative paths, and baseline environment keys
    /// that might carry supervisor credentials or alter trusted program loading.
    pub fn new(config: NativeLaunchConfig) -> Result<Self, BackendError> {
        config.validate()?;
        Ok(Self {
            config,
            launches: Mutex::new(LaunchState::default()),
        })
    }

    pub async fn update_provider_environment(
        &self,
        environment: BTreeMap<String, String>,
    ) -> Result<(), BackendError> {
        crate::environment::validate_workload_environment(
            environment.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        )?;
        let mut launches = self.launches.lock().await;
        ensure_active(&launches)?;
        launches.provider_environment = environment;
        Ok(())
    }

    /// Start a process through the signed runner, retaining its standard I/O
    /// for one [`NativeProcess::attach`].
    ///
    /// # Errors
    ///
    /// Rejects inactive boundaries, identity changes, unsupported exec options
    /// and process creation failures.
    pub async fn spawn(&self, spec: ExecSpec) -> Result<Arc<NativeProcess>, BackendError> {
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
        if prepared.terminal
            && launches
                .processes
                .iter()
                .filter(|process| process.is_terminal())
                .count()
                >= MAX_TERMINALS
        {
            return Err(BackendError::Unavailable(
                "native boundary terminal limit reached".into(),
            ));
        }

        let mut command = Command::new(&self.config.runner);
        command
            .arg(prepared.runner_verb())
            .arg("--workdir")
            .arg(&prepared.workdir)
            .arg("--")
            .arg(&prepared.program)
            .args(&prepared.args)
            .env_clear()
            .envs(&self.config.environment)
            .envs(&self.config.workload_environment)
            .envs(&launches.provider_environment);
        if prepared.terminal
            && !self.config.workload_environment.contains_key("TERM")
            && !self.config.environment.contains_key("TERM")
        {
            // The request's TERM (from the SSH pty-req) replaces this default.
            command.env("TERM", DEFAULT_TERMINAL_TYPE);
        }
        command
            .envs(spec.env.iter().map(|(name, value)| (name, value)))
            .envs(&self.config.managed_environment)
            .current_dir(&self.config.container_dir)
            .kill_on_drop(true);
        let master = if prepared.terminal {
            // setsid in the child replaces process_group(0): std applies a
            // process group before pre_exec, and a group leader cannot setsid.
            // The session leader's PID is still its group ID, so group signals
            // and group inspection address the same identity as in pipe mode.
            let terminal = NativePty::open()?;
            Some(terminal.attach_to_command(command.as_std_mut())?)
        } else {
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            command.as_std_mut().process_group(0);
            None
        };

        #[cfg(target_os = "macos")]
        crate::resources::configure(command.as_std_mut(), &self.config.limits);

        // No await separates this final identity check from spawn. The runner
        // applies App Sandbox before resolving the user program or its workdir.
        self.config.check_identity()?;
        self.config
            .launch_proof
            .attach_to_command(command.as_std_mut())?;
        let child = command
            .spawn()
            .map_err(|error| BackendError::Process(format!("start signed app runner: {error}")))?;
        // Close this supervisor's slave copies now. Otherwise the master never
        // reports end of file after the workload's session ends.
        drop(command);
        let process = Arc::new(match master {
            Some(master) => NativeProcess::from_terminal_child(child, master)?,
            None => NativeProcess::from_child(child)?,
        });
        launches.processes.push(process.clone());
        Ok(process)
    }

    /// Check that the executor still admits launches as the reserved account.
    ///
    /// # Errors
    ///
    /// Rejects a terminating boundary or a changed process identity.
    pub async fn check_active(&self) -> Result<(), BackendError> {
        let launches = self.launches.lock().await;
        ensure_active(&launches)?;
        self.config.check_identity()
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

fn ensure_active(launches: &LaunchState) -> Result<(), BackendError> {
    if launches.closing {
        Err(BackendError::Terminated(
            "native boundary is terminating".into(),
        ))
    } else {
        Ok(())
    }
}

/// One process started through the signed runner.
pub struct NativeProcess {
    state: Mutex<ProcessState>,
    attachment: Mutex<Option<ProcessAttachment>>,
    // Present when the child leads its own session with a fresh terminal.
    // Group cleanup then also kills every session member, including ones
    // that left the group.
    terminal: Option<Arc<NativeTerminal>>,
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
            terminal: None,
        })
    }

    /// Retain a session leader started on a terminal from [`NativePty`].
    ///
    /// The master is the only control-side handle: one duplicate reads merged
    /// output, one writes input, and the terminal handle resizes.
    fn from_terminal_child(child: Child, master: OwnedFd) -> Result<Self, BackendError> {
        let duplicate = |master: &OwnedFd| {
            master.try_clone().map_err(|error| {
                BackendError::Process(format!("duplicate terminal master: {error}"))
            })
        };
        let output = PtyStream::new(duplicate(&master)?)?;
        let input = PtyStream::new(duplicate(&master)?)?;
        let terminal = Arc::new(NativeTerminal { master });
        Ok(Self {
            state: Mutex::new(ProcessState {
                child,
                status: None,
                group_cleaned: false,
                reaped: false,
            }),
            attachment: Mutex::new(Some(ProcessAttachment {
                stdin: Box::new(input),
                stdout: Box::new(output),
                stderr: None,
                terminal: Some(terminal.clone()),
            })),
            terminal: Some(terminal),
        })
    }

    /// Record that SIGKILL reached the whole group. A terminal session's
    /// members can leave the group with setpgid, so they are killed by session
    /// before the leader may be reaped and its session ID released.
    async fn finish_group_kill(
        &self,
        state: &mut ProcessState,
        leader: i32,
    ) -> Result<(), BackendError> {
        if self.terminal.is_some() {
            kill_terminal_session(leader).await?;
        }
        state.group_cleaned = true;
        Ok(())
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

impl NativeProcess {
    /// Whether this process runs on a terminal allocated for it.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.terminal.is_some()
    }

    /// Resize this process's terminal.
    ///
    /// # Errors
    ///
    /// Rejects a process without a terminal, or a failed resize.
    pub async fn resize(&self, columns: u16, rows: u16) -> Result<(), BackendError> {
        let terminal = self.terminal.as_ref().ok_or_else(|| {
            BackendError::Process("native process has no terminal to resize".into())
        })?;
        terminal.resize(columns, rows).await
    }

    /// The leader's exit status, if it has exited, without waiting.
    ///
    /// # Errors
    ///
    /// Reports a failed exit observation.
    pub async fn exit_status(&self) -> Result<Option<BoundaryExitStatus>, BackendError> {
        self.poll_exit().await
    }

    /// Whether the leader has been reaped after its group was cleaned.
    pub async fn is_reaped(&self) -> bool {
        self.state.lock().await.reaped
    }

    /// Take this process's standard I/O. It can be taken only once.
    ///
    /// # Errors
    ///
    /// Rejects a second attachment.
    pub async fn attach(&self) -> Result<ProcessAttachment, BackendError> {
        self.attachment.lock().await.take().ok_or_else(|| {
            BackendError::Process("native process standard I/O was already attached".into())
        })
    }

    /// Wait for the leader to exit without reaping it.
    ///
    /// # Errors
    ///
    /// Reports a failed exit observation.
    pub async fn wait(&self) -> Result<BoundaryExitStatus, BackendError> {
        loop {
            if let Some(status) = self.poll_exit().await? {
                return Ok(status);
            }
            // Do not retain the process mutex across this await. A concurrent
            // signal must remain available while wait observes a live child.
            tokio::time::sleep(WAIT_INTERVAL).await;
        }
    }

    /// Signal the process group; SIGKILL also cleans the group or session.
    ///
    /// # Errors
    ///
    /// Reports a signal that could not be delivered or confirmed.
    pub async fn signal(&self, signal: BoundarySignal) -> Result<(), BackendError> {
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
        // SAFETY: spawn created a distinct process group (terminal mode: a
        // session and its first group) with this retained child's PID. The
        // mutex excludes all reaping while kill addresses that group; a
        // zombie leader still reserves its PID until try_wait.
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
                self.finish_group_kill(&mut state, pid).await?;
            }
            return Ok(());
        };
        if error.raw_os_error() == Some(libc::ESRCH) && signal == libc::SIGKILL {
            self.finish_group_kill(&mut state, pid).await?;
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
                self.finish_group_kill(&mut state, pid).await?;
                return Ok(());
            }
        }
        Err(BackendError::Process(format!(
            "signal native process group: {error}"
        )))
    }

    /// Kill the process group and wait for the leader's exit.
    ///
    /// # Errors
    ///
    /// Reports a failed kill or a leader that outlives the cleanup deadline.
    pub async fn terminate(&self) -> Result<(), BackendError> {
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
            if self.terminal.is_some() {
                let _ = signal_session_members(pid);
            }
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
const PROC_PGRP_ONLY: u32 = 2;
#[cfg(target_os = "macos")]
const PROC_UID_ONLY: u32 = 4;

/// List the PIDs one `proc_listpids` filter reports, sorted and deduplicated.
/// `subject` names the list in errors.
#[cfg(target_os = "macos")]
fn list_pids(kind: u32, typeinfo: u32, subject: &str) -> Result<Vec<i32>, BackendError> {
    const MAX_LISTED_PIDS: usize = 1_048_576;

    // SAFETY: __error addresses this thread's errno, and a null output
    // buffer requests only the kernel's required list capacity.
    let estimate = unsafe {
        *libc::__error() = 0;
        libc::proc_listpids(kind, typeinfo, std::ptr::null_mut(), 0)
    };
    let error = io::Error::last_os_error();
    if estimate < 0 || (estimate == 0 && error.raw_os_error() != Some(0)) {
        return Err(BackendError::Process(format!("size {subject}: {error}")));
    }
    let capacity = (estimate as usize / size_of::<i32>()).saturating_add(64);
    if capacity > MAX_LISTED_PIDS {
        return Err(BackendError::Process(format!(
            "{subject} exceeds inspection capacity"
        )));
    }
    let mut members = vec![0_i32; capacity];
    let bytes = i32::try_from(capacity * size_of::<i32>())
        .map_err(|_| BackendError::Process(format!("{subject} list size overflow")))?;
    // SAFETY: the vector is initialized and has bytes writable capacity.
    let received = unsafe {
        *libc::__error() = 0;
        libc::proc_listpids(kind, typeinfo, members.as_mut_ptr().cast(), bytes)
    };
    let error = io::Error::last_os_error();
    if received < 0 || (received == 0 && error.raw_os_error() != Some(0)) {
        return Err(BackendError::Process(format!("inspect {subject}: {error}")));
    }
    if received >= bytes || !(received as usize).is_multiple_of(size_of::<i32>()) {
        return Err(BackendError::Process(format!(
            "{subject} list was incomplete"
        )));
    }
    members.truncate(received as usize / size_of::<i32>());
    members.retain(|pid| *pid != 0);
    if members.iter().any(|pid| *pid < 0) {
        return Err(BackendError::Process(format!(
            "{subject} returned an invalid PID"
        )));
    }
    members.sort_unstable();
    members.dedup();
    Ok(members)
}

#[cfg(target_os = "macos")]
fn group_contains_only_retained_leader(leader: i32) -> Result<bool, BackendError> {
    // Each list observes a group whose unreaped leader cannot be reused.
    let snapshot = || {
        list_pids(
            PROC_PGRP_ONLY,
            leader as u32,
            "retained native process group",
        )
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

/// SIGKILL every live process, other than the leader and this supervisor,
/// whose session is the retained terminal leader's session. Returns how many
/// were signaled; zero means no other live member remains.
///
/// The unreaped leader pins its PID and therefore its session ID: no process
/// can create a session with that ID until the leader is reaped. Members are
/// found among this account's processes because every workload runs as this
/// supervisor's UID. A listed PID can exit and be reused before the signal;
/// such a reuse can reach only this sandbox's own account. Whole-UID cleanup
/// at stop stays the final boundary for descendants that call setsid.
#[cfg(target_os = "macos")]
fn signal_session_members(leader: i32) -> Result<usize, BackendError> {
    const SZOMB: u32 = 5;

    // SAFETY: these calls take no pointers and read this process's identity.
    let (uid, supervisor) = unsafe { (libc::geteuid(), libc::getpid()) };
    let mut signaled = 0;
    for pid in list_pids(PROC_UID_ONLY, uid, "terminal session account processes")? {
        // SAFETY: getsid reads another process's session ID without side effects.
        if pid <= 1 || pid == leader || pid == supervisor || unsafe { libc::getsid(pid) } != leader
        {
            continue;
        }
        // SAFETY: zero is a valid proc_bsdinfo and proc_pidinfo writes at most
        // its size. A zombie member has already released everything it held.
        let mut information: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = size_of::<libc::proc_bsdinfo>() as i32;
        let received = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut information).cast(),
                size,
            )
        };
        if received != size || information.pbi_status == SZOMB {
            continue;
        }
        // SAFETY: the target was just observed in this exec's own session.
        if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
            signaled += 1;
            continue;
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(BackendError::Process(format!(
                "kill terminal session member: {error}"
            )));
        }
    }
    Ok(signaled)
}

#[cfg(not(target_os = "macos"))]
fn signal_session_members(_leader: i32) -> Result<usize, BackendError> {
    Err(BackendError::Unsupported(
        "terminal session inspection requires macOS".into(),
    ))
}

/// Kill a terminal session's other members until none remains alive.
async fn kill_terminal_session(leader: i32) -> Result<(), BackendError> {
    let deadline = tokio::time::Instant::now() + TERMINATION_TIMEOUT;
    while signal_session_members(leader)? != 0 {
        if tokio::time::Instant::now() >= deadline {
            return Err(BackendError::Unavailable(
                "terminal session members survived cleanup".into(),
            ));
        }
        tokio::time::sleep(WAIT_INTERVAL).await;
    }
    Ok(())
}

/// A freshly allocated pseudo-terminal, before its slave reaches a child.
struct NativePty {
    master: OwnedFd,
    slave: OwnedFd,
}

impl NativePty {
    /// Allocate a pty owned by this supervisor's UID. Both descriptors are
    /// close-on-exec from creation, so a concurrent spawn cannot inherit them;
    /// only the explicit stdio duplication gives the slave to one child.
    #[cfg(target_os = "macos")]
    fn open() -> Result<Self, BackendError> {
        use std::os::fd::FromRawFd;

        let failure = |operation: &str| {
            BackendError::Process(format!("{operation}: {}", io::Error::last_os_error()))
        };
        // SAFETY: the path is a static C string. The master never becomes a
        // controlling terminal here and stays nonblocking for the reactor.
        let raw = unsafe {
            libc::open(
                c"/dev/ptmx".as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw < 0 {
            return Err(failure("allocate terminal master"));
        }
        // SAFETY: open returned a new descriptor that nothing else owns.
        let master = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: grantpt and unlockpt only issue ioctls on this master.
        if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
            return Err(failure("grant terminal slave"));
        }
        if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
            return Err(failure("unlock terminal slave"));
        }
        let mut name = [0 as libc::c_char; 128];
        // SAFETY: TIOCPTYGNAME writes at most 128 bytes, this buffer's size.
        // Unlike ptsname, it keeps no shared static buffer.
        if unsafe {
            libc::ioctl(
                master.as_raw_fd(),
                libc::c_ulong::from(libc::TIOCPTYGNAME),
                name.as_mut_ptr(),
            )
        } != 0
        {
            return Err(failure("name terminal slave"));
        }
        name[name.len() - 1] = 0;
        // SAFETY: the buffer holds a NUL-terminated device path.
        let raw = unsafe {
            libc::open(
                name.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(failure("open terminal slave"));
        }
        // SAFETY: open returned a new descriptor that nothing else owns.
        let slave = unsafe { OwnedFd::from_raw_fd(raw) };
        configure_terminal(&slave)?;
        set_window_size(&master, DEFAULT_TERMINAL_COLUMNS, DEFAULT_TERMINAL_ROWS)?;
        Ok(Self { master, slave })
    }

    #[cfg(not(target_os = "macos"))]
    fn open() -> Result<Self, BackendError> {
        Err(BackendError::Unsupported(
            "native terminal allocation requires macOS".into(),
        ))
    }

    /// Give the slave to the child as fds 0-2 and make it the controlling
    /// terminal of a new session the child leads. Returns the master.
    ///
    /// TIOCSCTTY runs before the signed runner executes, so before App Sandbox
    /// applies to it; the sandbox never needs to grant terminal acquisition.
    fn attach_to_command(
        self,
        command: &mut std::process::Command,
    ) -> Result<OwnedFd, BackendError> {
        let Self { master, slave } = self;
        let duplicate = |slave: &OwnedFd| {
            slave.try_clone().map_err(|error| {
                BackendError::Process(format!("duplicate terminal slave: {error}"))
            })
        };
        command
            .stdin(Stdio::from(duplicate(&slave)?))
            .stdout(Stdio::from(duplicate(&slave)?))
            .stderr(Stdio::from(slave));
        // SAFETY: the callback only invokes async-signal-safe setsid and ioctl
        // after std has installed the slave on fds 0-2. It allocates nothing
        // and takes no locks.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::c_ulong::from(libc::TIOCSCTTY), 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(master)
    }
}

/// Start in canonical mode with UTF-8 erase. The measured profile permits
/// termios and foreground-group changes; preserve the PTY's suspend keys so
/// shells can implement job control and programs can switch to raw mode.
#[cfg(target_os = "macos")]
fn configure_terminal(slave: &OwnedFd) -> Result<(), BackendError> {
    // SAFETY: zero is a valid termios; tcgetattr overwrites it entirely.
    let mut attributes: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: both calls access only this initialized termios value.
    if unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut attributes) } != 0 {
        return Err(BackendError::Process(format!(
            "read terminal attributes: {}",
            io::Error::last_os_error()
        )));
    }
    attributes.c_iflag |= libc::IUTF8;
    if unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &attributes) } != 0 {
        return Err(BackendError::Process(format!(
            "set terminal attributes: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn set_window_size(master: &OwnedFd, columns: u16, rows: u16) -> Result<(), BackendError> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: columns,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads one initialized winsize. The kernel signals
    // SIGWINCH to the terminal's foreground group. This unsandboxed supervisor
    // issues it on the master, so App Sandbox does not mediate it.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) } != 0 {
        return Err(BackendError::Process(format!(
            "resize terminal: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Resize control over the master of an exec's terminal.
pub struct NativeTerminal {
    master: OwnedFd,
}

impl NativeTerminal {
    /// Set the window size; the kernel signals SIGWINCH to the foreground.
    ///
    /// # Errors
    ///
    /// Reports a failed resize ioctl.
    pub async fn resize(&self, columns: u16, rows: u16) -> Result<(), BackendError> {
        set_window_size(&self.master, columns, rows)
    }
}

/// One nonblocking duplicate of a terminal master driven by the reactor.
/// Darwin reports pty master readiness through kqueue, so no thread blocks.
struct PtyStream {
    fd: AsyncFd<OwnedFd>,
}

impl PtyStream {
    fn new(fd: OwnedFd) -> Result<Self, BackendError> {
        // SAFETY: `fd` owns the descriptor and never closes or replaces it while registered.
        unsafe { AsyncFd::register(fd) }
            .map(|fd| Self { fd })
            .map_err(|error| BackendError::Process(format!("register terminal master: {error}")))
    }
}

impl AsyncRead for PtyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            let mut guard = ready!(this.fd.poll_read_ready(context))?;
            let unfilled = buffer.initialize_unfilled();
            let result = guard.try_io(|fd| {
                // SAFETY: the slice is initialized writable memory of this length.
                let count = unsafe {
                    libc::read(fd.as_raw_fd(), unfilled.as_mut_ptr().cast(), unfilled.len())
                };
                usize::try_from(count).map_err(|_| io::Error::last_os_error())
            });
            match result {
                Ok(Ok(count)) => {
                    buffer.advance(count);
                    return Poll::Ready(Ok(()));
                }
                // The last slave descriptor closed, or the session leader's
                // exit revoked the terminal. Both mean end of output.
                Ok(Err(error)) if error.raw_os_error() == Some(libc::EIO) => {
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(_would_block) => {}
            }
        }
    }
}

impl AsyncWrite for PtyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            let mut guard = ready!(this.fd.poll_write_ready(context))?;
            let result = guard.try_io(|fd| {
                // SAFETY: the slice is initialized memory of this length.
                let count =
                    unsafe { libc::write(fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
                usize::try_from(count).map_err(|_| io::Error::last_os_error())
            });
            if let Ok(result) = result {
                return Poll::Ready(result);
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    // Terminal input ends with the VEOF character, which the client sends
    // itself. Shutting down this writer leaves the master open for output.
    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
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
    crate::environment::validate_entry(name, value)
}

fn baseline_name_allowed(name: &str) -> bool {
    matches!(
        name,
        "HOME" | "PATH" | "TMPDIR" | "USER" | "LOGNAME" | "SHELL" | "LANG" | "TERM" | "TZ"
    ) || name.starts_with("LC_")
        || crate::toolchain::toolchain_key(name)
}

/// A piped child in its own process group, without the signed runner.
#[cfg(test)]
pub(crate) fn test_child(program: &str, args: &[&str]) -> Result<NativeProcess, BackendError> {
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

#[cfg(test)]
mod tests {
    use openshell_isolation_interface::contract::{RuntimeHelper, ShellSpec};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::toolchain::SYSTEM_PATH;

    fn launch_config() -> NativeLaunchConfig {
        NativeLaunchConfig {
            launch_proof: AuthenticatedNativeLaunchProof::test_fixture(1001, 1001),
            runner: PathBuf::from("/Applications/NativeRunner.app/Contents/MacOS/NativeRunner"),
            expected_uid: 1001,
            expected_gid: 1001,
            container_dir: PathBuf::from("/Users/native/Library/Containers/example.native/Data"),
            workload_environment: BTreeMap::new(),
            managed_environment: BTreeMap::new(),
            limits: Default::default(),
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
        test_child(program, args)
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
        for pty in [false, true] {
            spec = exec_spec();
            spec.pty = pty;
            spec.runtime_helper = Some(RuntimeHelper::Sftp);
            assert!(matches!(
                config.prepare(&spec),
                Err(BackendError::Unsupported(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn sftp_resolves_to_the_bundled_server_and_rejects_other_launch_modes()
    -> Result<(), BackendError> {
        let config = launch_config();
        let mut spec = exec_spec();
        spec.program.clear();
        spec.runtime_helper = Some(RuntimeHelper::Sftp);
        let prepared = config.prepare(&spec)?;
        assert_eq!(
            Path::new(&prepared.program),
            config.runner.with_file_name("appsandbox-sftp")
        );
        assert!(prepared.args.is_empty());
        assert!(!prepared.terminal);
        assert_eq!(prepared.workdir, config.container_dir);
        spec.pty = true;
        assert!(config.prepare(&spec).is_err());
        spec.pty = false;
        spec.shell = Some(ShellSpec {
            command: None,
            login: false,
        });
        assert!(config.prepare(&spec).is_err());
        spec.shell = None;
        spec.args.push("-d /Users/operator".into());
        assert!(config.prepare(&spec).is_err());
        Ok(())
    }

    #[test]
    fn terminal_request_selects_the_runner_terminal_verb() -> Result<(), BackendError> {
        let config = launch_config();
        let mut spec = exec_spec();
        let prepared = config.prepare(&spec)?;
        assert!(!prepared.terminal);
        assert_eq!(prepared.runner_verb(), "exec");
        spec.pty = true;
        spec.shell = Some(ShellSpec {
            command: None,
            login: true,
        });
        spec.env.push(("TERM".into(), "vt100".into()));
        let prepared = config.prepare(&spec)?;
        assert!(prepared.terminal);
        assert_eq!(prepared.runner_verb(), "exec-tty");
        assert_eq!(prepared.program, "/bin/sh");
        assert!(prepared.args.is_empty());
        // Terminal mode keeps every environment and workdir restriction.
        spec.env
            .push(("DYLD_INSERT_LIBRARIES".into(), "value".into()));
        assert!(config.prepare(&spec).is_err());
        spec.env.pop();
        spec.workdir = Some("../escape".into());
        assert!(config.prepare(&spec).is_err());
        Ok(())
    }

    /// Start a trusted shell through the production terminal plumbing.
    fn terminal_child(script: &str) -> Result<NativeProcess, BackendError> {
        let terminal = NativePty::open()?;
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script])
            .env_clear()
            .env("PATH", SYSTEM_PATH)
            .kill_on_drop(true);
        let master = terminal.attach_to_command(command.as_std_mut())?;
        let child = command.spawn().map_err(|error| {
            BackendError::Process(format!("spawn trusted terminal test helper: {error}"))
        })?;
        drop(command);
        NativeProcess::from_terminal_child(child, master)
    }

    /// Read terminal output until it contains `needle`, returning all output.
    async fn read_until(
        attachment: &mut ProcessAttachment,
        output: &mut Vec<u8>,
        needle: &str,
    ) -> Result<(), BackendError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !String::from_utf8_lossy(output).contains(needle) {
            let mut buffer = [0; 256];
            let count = tokio::time::timeout_at(deadline, attachment.stdout.read(&mut buffer))
                .await
                .map_err(|_| {
                    BackendError::Process(format!(
                        "terminal output lacked {needle:?}: {:?}",
                        String::from_utf8_lossy(output)
                    ))
                })?
                .map_err(|error| BackendError::Process(format!("read terminal: {error}")))?;
            if count == 0 {
                return Err(BackendError::Process(format!(
                    "terminal closed before {needle:?}: {:?}",
                    String::from_utf8_lossy(output)
                )));
            }
            output.extend_from_slice(&buffer[..count]);
        }
        Ok(())
    }

    async fn read_to_end_within(
        attachment: &mut ProcessAttachment,
        output: &mut Vec<u8>,
    ) -> Result<(), BackendError> {
        tokio::time::timeout(
            Duration::from_secs(5),
            attachment.stdout.read_to_end(output),
        )
        .await
        .map_err(|_| BackendError::Process("terminal output never reached end of file".into()))?
        .map_err(|error| BackendError::Process(format!("read terminal: {error}")))?;
        Ok(())
    }

    fn background_pid(output: &[u8]) -> Result<i32, BackendError> {
        let text = String::from_utf8_lossy(output);
        text.split("bg=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|pid| pid.parse().ok())
            .ok_or_else(|| BackendError::Process(format!("no background PID in {text:?}")))
    }

    async fn assert_process_gone(pid: i32) -> Result<(), BackendError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        // SAFETY: signal 0 only probes for existence. A killed orphan is
        // reaped by launchd, after which the PID no longer exists.
        while unsafe { libc::kill(pid, 0) } == 0 {
            if tokio::time::Instant::now() >= deadline {
                return Err(BackendError::Process(format!(
                    "terminal session member {pid} survived cleanup"
                )));
            }
            tokio::time::sleep(WAIT_INTERVAL).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn terminal_child_leads_a_session_on_a_resizable_controlling_terminal()
    -> Result<(), BackendError> {
        let process = terminal_child(
            "test -t 0 && test -t 1 && test -t 2 && : </dev/tty && echo controlling-tty; \
             stty -a | grep -q iutf8 && echo utf8-erase; \
             stty size; read line; stty size; echo \"line=$line\"; exit 7",
        )?;
        let mut attachment = process.attach().await?;
        assert!(attachment.stderr.is_none(), "a terminal merges stderr");
        let terminal = attachment
            .terminal
            .clone()
            .ok_or_else(|| BackendError::Process("terminal exec lacks resize control".into()))?;
        let mut output = Vec::new();
        read_until(&mut attachment, &mut output, "24 80").await?;
        let text = String::from_utf8_lossy(&output).into_owned();
        assert!(text.contains("controlling-tty"), "{text:?}");
        assert!(text.contains("utf8-erase"), "{text:?}");
        terminal.resize(100, 30).await?;
        attachment
            .stdin
            .write_all(b"typed\n")
            .await
            .map_err(|error| BackendError::Process(format!("write terminal: {error}")))?;
        read_until(&mut attachment, &mut output, "line=typed").await?;
        let text = String::from_utf8_lossy(&output).into_owned();
        assert!(text.contains("30 100"), "{text:?}");
        // The line discipline echoes input and maps output newlines to CRLF.
        assert!(text.contains("typed\r\n"), "{text:?}");
        assert_eq!(process.wait().await?, BoundaryExitStatus::Exited(7));
        read_to_end_within(&mut attachment, &mut output).await?;
        process.terminate().await?;
        assert!(process.state.lock().await.reaped);
        Ok(())
    }

    #[tokio::test]
    async fn terminal_eof_follows_leader_exit_despite_a_background_holder()
    -> Result<(), BackendError> {
        // The background child ignores SIGHUP and keeps the slave open. The
        // session leader's exit still revokes the terminal, so output ends.
        let process = terminal_child("trap '' HUP; /bin/sleep 30 & echo \"bg=$!\"; exit 0")?;
        let mut attachment = process.attach().await?;
        let mut output = Vec::new();
        read_until(&mut attachment, &mut output, "bg=").await?;
        assert_eq!(process.wait().await?, BoundaryExitStatus::Exited(0));
        read_to_end_within(&mut attachment, &mut output).await?;
        let background = background_pid(&output)?;
        process.terminate().await?;
        assert_process_gone(background).await?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn terminal_cleanup_kills_session_members_that_left_the_group() -> Result<(), BackendError>
    {
        // Job control moves the background job into its own process group,
        // so the group kill cannot reach it; the session sweep must.
        let process = Arc::new(terminal_child(
            "trap '' HUP; set -m; /bin/sleep 30 & echo \"bg=$!\"; wait",
        )?);
        let mut attachment = process.attach().await?;
        let mut output = Vec::new();
        read_until(&mut attachment, &mut output, "bg=").await?;
        let background = background_pid(&output)?;
        let leader = process
            .state
            .lock()
            .await
            .child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .ok_or_else(|| BackendError::Process("test lost its session leader".into()))?;
        // The shell moves the job just after reporting it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        // SAFETY: these calls only read process identities.
        while unsafe { libc::getpgid(background) } == leader {
            if tokio::time::Instant::now() >= deadline {
                return Err(BackendError::Process(
                    "job control never moved the background job".into(),
                ));
            }
            tokio::time::sleep(WAIT_INTERVAL).await;
        }
        assert_eq!(unsafe { libc::getsid(background) }, leader);
        let mut processes = vec![process.clone()];
        prune_finished_processes(&mut processes).await?;
        assert_eq!(processes.len(), 1, "a live terminal leader stays retained");
        process.terminate().await?;
        assert_process_gone(background).await?;
        read_to_end_within(&mut attachment, &mut output).await?;
        assert!(process.state.lock().await.reaped);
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
