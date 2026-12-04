// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Durable lifecycle state for native OpenShell sandboxes.
//!
//! The manager records a launch intent before asking the privileged helper to
//! create processes. Reconciliation can therefore recover an interrupted RPC
//! without launching a second generation. Credentials travel only to the helper
//! and are removed before any sandbox specification reaches persistent storage.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    future::Future,
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use openshell_core::{
    jwt::SandboxLaunchAuthentication,
    proto::compute::v1::{
        DeleteSandboxRequest, DriverCondition, DriverPlatformEvent, DriverSandbox,
        DriverSandboxStatus, GetSandboxRequest, StartSandboxRequest, StopSandboxRequest,
        WatchSandboxesDeletedEvent, WatchSandboxesEvent, WatchSandboxesPlatformEvent,
        WatchSandboxesSandboxEvent, watch_sandboxes_event,
    },
    resource_admission::{
        CONFIG_USED_LABEL, DriverAdmissionConfig, check_config_provenance,
        check_sandbox_driver_config,
    },
};
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard, broadcast, mpsc};
use tonic::Status;
use uuid::Uuid;

use crate::{
    compute::{RuntimeControl, RuntimeLaunch, RuntimeWatch, WATCH_CAPACITY},
    helper::{HostInstance, HostLaunchRequest, HostRuntime, HostTarget},
};

// Version 2 added `launch_epoch`. Version 1 records still load, defaulting
// the epoch to zero, and are rewritten as version 2 on their next change.
const RECORD_VERSION: u32 = 2;
const MIN_RECORD_VERSION: u32 = 1;
const MAX_RECORD_BYTES: u64 = 1024 * 1024;
const MAX_RETAINED_SANDBOXES: usize = 1024;
const MAX_GENERATIONS: usize = 4096;
const POLL_INTERVAL: Duration = Duration::from_secs(2);
// A failed background cleanup is retried after 2 s, then 4 s, 8 s and so on,
// at most this far apart.
const CLEANUP_RETRY_MAX: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Lifecycle {
    Provisioning,
    Starting,
    Running,
    Stopping,
    Stopped,
    Deleting,
    Failed,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    sandbox_id: String,
    runtime_identity: String,
    create_generation: String,
    generation: String,
    // Last helper generation actually observed, distinct from a pending intent.
    observed_generation: Option<String>,
    used_generations: BTreeSet<String>,
    // Credential epoch of the launch transition that produced `generation`.
    // The gateway keeps the runtime generation across stop and start and
    // orders each start by a higher epoch instead. Zero in older records.
    #[serde(default)]
    launch_epoch: u64,
    lifecycle: Lifecycle,
    // Encoded DriverSandbox with no input status, token, or launch credentials.
    specification: Vec<u8>,
    // Encoded DriverSandboxStatus populated only from helper observations.
    status: Vec<u8>,
}

/// Format probe that reads only `version`, so a newer record fails with its
/// version rather than with an unknown-field error.
#[derive(Deserialize)]
struct RecordVersion {
    version: u32,
}

impl Record {
    fn target(&self) -> HostTarget {
        HostTarget {
            sandbox_id: self.sandbox_id.clone(),
            runtime_identity: self.runtime_identity.clone(),
        }
    }

    fn specification(&self) -> Result<DriverSandbox, Status> {
        DriverSandbox::decode(self.specification.as_slice())
            .map_err(|_| Status::data_loss("stored sandbox specification is invalid"))
    }

    fn snapshot(&self) -> Result<DriverSandbox, Status> {
        let mut sandbox = self.specification()?;
        sandbox.status = Some(
            DriverSandboxStatus::decode(self.status.as_slice())
                .map_err(|_| Status::data_loss("stored sandbox status is invalid"))?,
        );
        Ok(sandbox)
    }

    fn launch_result(&self) -> Result<RuntimeLaunch, Status> {
        Ok(RuntimeLaunch {
            runtime_identity: self.runtime_identity.clone(),
            sandbox: self.snapshot()?,
        })
    }
}

struct State {
    records: BTreeMap<String, Record>,
    workspaces: BTreeSet<String>,
    // A retained error stops automatic Delete mutations without hiding failure.
    // This shares the lifecycle lock across manager clones. Only successful
    // removal clears it; reopening the durable store permits one new attempt.
    paused_deletions: BTreeMap<String, Status>,
    // One operation lock per retained sandbox. An entry exists only while its
    // record does; removing the record removes the entry, so a waiter holding
    // the old lock sees the change and resolves the sandbox again.
    operations: BTreeMap<String, Arc<Mutex<()>>>,
    // Background cleanups that failed after Delete returned. The poll retries
    // each one with backoff, and its sandbox reports the failure, until a
    // retry succeeds. Kept in memory only: a restarted driver makes its usual
    // single attempt on every Deleting record.
    cleanup_failures: BTreeMap<String, CleanupFailure>,
    // Publication number of each sandbox's last event, from `publications`.
    // `watch` compares it to tell whether a sandbox changed after it
    // subscribed. An entry is removed with its record.
    published: BTreeMap<String, u64>,
    publications: u64,
    // New creates whose record holds the name but is not durable yet. Reads
    // (`get`, `list`, `watch`) skip them; a conflicting create or workspace
    // deletion waits until the reservation is persisted or dropped.
    reserved: BTreeSet<String>,
}

#[derive(Clone)]
struct CleanupFailure {
    error: Status,
    attempts: u32,
    retry_at: Instant,
}

impl CleanupFailure {
    /// Report the failure on a snapshot of its Deleting sandbox.
    fn describe(&self, sandbox: &mut DriverSandbox) {
        let retry = self.retry_at.saturating_duration_since(Instant::now());
        if let Some(status) = sandbox.status.as_mut() {
            status.conditions.push(DriverCondition {
                r#type: "CleanupFailed".into(),
                status: "True".into(),
                reason: "CleanupRetrying".into(),
                message: self.message(retry),
                transition_time: None,
            });
        }
    }

    fn message(&self, retry: Duration) -> String {
        format!(
            "background cleanup failed {} time(s), last with {:?}: {}; the driver retries in {} s",
            self.attempts,
            self.error.code(),
            self.error.message(),
            retry.as_secs().max(1)
        )
    }
}

/// The exclusive right to change one sandbox's record and call the helper
/// for it. Only the holder persists that record, so the durable file and the
/// shared map change in the order the holder commits them.
struct Operation {
    id: String,
    kind: &'static str,
    _guard: OwnedMutexGuard<()>,
}

impl Operation {
    /// Time one helper call for this sandbox and log it as a manager step.
    async fn host<T>(
        &self,
        step: &'static str,
        call: impl Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        let started = Instant::now();
        let result = call.await;
        tracing::info!(
            operation = self.kind,
            sandbox_id = %self.id,
            step,
            ok = result.is_ok(),
            elapsed_ms = elapsed_ms(started),
            "manager step"
        );
        result
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn log_wait(operation: &'static str, sandbox_id: &str, step: &'static str, waited: Duration) {
    tracing::info!(
        operation,
        sandbox_id,
        step,
        elapsed_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
        "manager step"
    );
}

fn log_total<T>(
    operation: &'static str,
    sandbox_id: &str,
    started: Instant,
    result: &Result<T, Status>,
) {
    tracing::info!(
        operation,
        sandbox_id,
        step = "total",
        ok = result.is_ok(),
        elapsed_ms = elapsed_ms(started),
        "manager step"
    );
}

/// Runtime manager backed by a privileged host helper and private state files.
///
/// The `state` lock covers the shared record map, name and capacity checks,
/// and event publication. It is never held across a helper call. Each sandbox
/// also has its own operation lock, held across its durable writes and helper
/// calls, so one sandbox's slow launch or cleanup does not stall another's
/// lifecycle calls or `get`/`list`. The helper separately serializes account
/// ownership and process creation per lease.
///
/// Lock order: an operation lock may be awaited only without the `state`
/// lock; the `state` lock may be taken while holding an operation lock. Under
/// the `state` lock an operation lock is only ever *tried*, never awaited.
pub struct RuntimeManager<H> {
    host: Arc<H>,
    admission: DriverAdmissionConfig,
    directory: PathBuf,
    state: Arc<Mutex<State>>,
    events: broadcast::Sender<Result<WatchSandboxesEvent, Status>>,
    // Finish account and domain removal after Delete returns. Tests that
    // exercise synchronous delete error handling turn this off.
    background_delete: bool,
    // First retry delay of a failed background cleanup; doubles per failure.
    cleanup_retry: Duration,
    // Woken whenever a create's reservation is persisted or dropped.
    reservations: Arc<Notify>,
    // Keeping this descriptor open excludes a second manager using this state.
    _ownership: Arc<File>,
    #[cfg(test)]
    persistence_faults: Arc<PersistenceFaults>,
}

impl<H> Clone for RuntimeManager<H> {
    fn clone(&self) -> Self {
        Self {
            host: Arc::clone(&self.host),
            admission: self.admission.clone(),
            directory: self.directory.clone(),
            state: Arc::clone(&self.state),
            events: self.events.clone(),
            background_delete: self.background_delete,
            cleanup_retry: self.cleanup_retry,
            reservations: Arc::clone(&self.reservations),
            _ownership: Arc::clone(&self._ownership),
            #[cfg(test)]
            persistence_faults: Arc::clone(&self.persistence_faults),
        }
    }
}

impl<H: HostRuntime + 'static> RuntimeManager<H> {
    /// Open durable state and begin observing resources owned by this manager.
    ///
    /// # Errors
    /// Rejects an unsafe state directory, another manager holding its lock,
    /// malformed persisted records, or incompatible operator admission policy.
    pub async fn open(
        directory: PathBuf,
        host: Arc<H>,
        admission: DriverAdmissionConfig,
    ) -> Result<Arc<Self>, Status> {
        Self::open_with(
            directory,
            host,
            admission,
            true,
            POLL_INTERVAL,
            POLL_INTERVAL,
        )
        .await
    }

    async fn open_with(
        directory: PathBuf,
        host: Arc<H>,
        admission: DriverAdmissionConfig,
        background_delete: bool,
        cleanup_retry: Duration,
        poll_interval: Duration,
    ) -> Result<Arc<Self>, Status> {
        admission.validate().map_err(Status::invalid_argument)?;
        let path = directory.clone();
        let (ownership, records, workspaces) =
            tokio::task::spawn_blocking(move || open_store(&path))
                .await
                .map_err(|_| Status::internal("state loader task failed"))??;
        let (events, _) = broadcast::channel(WATCH_CAPACITY);
        let manager = Arc::new(Self {
            host,
            admission,
            directory,
            state: Arc::new(Mutex::new(State {
                records,
                workspaces,
                paused_deletions: BTreeMap::new(),
                operations: BTreeMap::new(),
                cleanup_failures: BTreeMap::new(),
                published: BTreeMap::new(),
                publications: 0,
                reserved: BTreeSet::new(),
            })),
            events,
            background_delete,
            cleanup_retry,
            reservations: Arc::new(Notify::new()),
            _ownership: Arc::new(ownership),
            #[cfg(test)]
            persistence_faults: Arc::new(PersistenceFaults::default()),
        });
        {
            let state = manager.state.lock().await;
            for record in state.records.values() {
                manager.validate_record(record).map_err(|error| {
                    Status::new(
                        error.code(),
                        format!(
                            "sandbox record {}: {}",
                            manager.record_path(&record.sandbox_id).display(),
                            error.message()
                        ),
                    )
                })?;
            }
        }
        let weak = Arc::downgrade(&manager);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(poll_interval);
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(manager) = weak.upgrade() else { break };
                if let Err(error) = manager.refresh_all().await {
                    // A watch must fail visibly when observation is incomplete.
                    // The next subscription rechecks the helper before snapshot.
                    let _ = manager.events.send(Err(error));
                }
            }
        });
        Ok(manager)
    }

    fn validate_record(&self, record: &Record) -> Result<(), Status> {
        if record.version != RECORD_VERSION
            || record.runtime_identity.is_empty()
            || record.generation.is_empty()
            || record.create_generation.is_empty()
            || !record.used_generations.contains(&record.generation)
            || !record.used_generations.contains(&record.create_generation)
            || record
                .observed_generation
                .as_ref()
                .is_some_and(|generation| !record.used_generations.contains(generation))
            || record.used_generations.len() > MAX_GENERATIONS
        {
            return Err(Status::data_loss(
                "stored sandbox lifecycle record is invalid",
            ));
        }
        let sandbox = record.specification()?;
        if sandbox.id != record.sandbox_id || sanitize(sandbox.clone()) != sandbox {
            return Err(Status::data_loss(
                "stored sandbox contains invalid identity or credentials",
            ));
        }
        validate_specification(&sandbox)?;
        self.check_provenance(&sandbox)?;
        record.snapshot()?;
        Ok(())
    }

    fn check_host_resource_admission(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        if !self.admission.resource_admission.enabled {
            return Ok(());
        }
        let spec = sandbox
            .spec
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("sandbox spec is required"))?;
        let options = native_options_for_spec(spec)?;
        if !options.mounts.is_empty() {
            self.admission
                .resource_admission
                .reject_unlabelable("native host mounts")?;
        }
        let fs = spec
            .policy
            .as_ref()
            .and_then(|p| p.filesystem.as_ref())
            .ok_or_else(|| Status::invalid_argument("native filesystem policy is required"))?;
        let baseline = crate::compute::filesystem_baseline();
        let legacy = crate::profile::legacy_filesystem(
            &fs.read_only.iter().map(PathBuf::from).collect::<Vec<_>>(),
            &fs.read_write.iter().map(PathBuf::from).collect::<Vec<_>>(),
        );
        let virtual_path = |value: &str| Path::new(value).starts_with("/sandbox");
        if fs.read_only.iter().any(|path| {
            path != "/"
                // The historical grant is inert under the mandatory supervisor deny.
                && path != crate::profile::ALPHA8_SUPERVISOR_READ
                && !baseline.read_only.contains(path)
                && !virtual_path(path)
        }) || fs
            .read_write
            .iter()
            .any(|path| path != "/dev" && !(legacy && path == "/private") && !virtual_path(path))
        {
            self.admission
                .resource_admission
                .reject_unlabelable("native host filesystem grants")?;
        }
        Ok(())
    }

    fn check_provenance(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        check_sandbox_driver_config(self.admission.allow_driver_config, sandbox)?;
        let provenance = sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .and_then(|template| template.labels.get(CONFIG_USED_LABEL))
            .map(String::as_str);
        check_config_provenance(self.admission.allow_driver_config, provenance)
    }

    fn record_path(&self, sandbox_id: &str) -> PathBuf {
        self.directory.join(format!("sandbox-{sandbox_id}.json"))
    }

    async fn persist(&self, record: &Record) -> Result<(), Status> {
        let path = self.record_path(&record.sandbox_id);
        let bytes =
            serde_json::to_vec(record).map_err(|_| Status::internal("serialize sandbox state"))?;
        // The operation task owns the sandbox's operation lock and cannot be
        // cancelled by the RPC caller. Retain the file lock in the writer too,
        // so manager teardown cannot admit another process before this rename
        // completes.
        let ownership = Arc::clone(&self._ownership);
        #[cfg(test)]
        let faults = Arc::clone(&self.persistence_faults);
        #[cfg(test)]
        let running = record.lifecycle == Lifecycle::Running;
        tokio::task::spawn_blocking(move || {
            let _ownership = ownership;
            atomic_write_with_hook(&path, &bytes, || {
                #[cfg(test)]
                faults.before_rename(running)?;
                Ok(())
            })
        })
        .await
        .map_err(|_| Status::internal("state writer task failed"))?
    }

    async fn owned<T, F, O>(&self, operation: F) -> Result<T, Status>
    where
        T: Send + 'static,
        F: FnOnce(Self) -> O + Send + 'static,
        O: Future<Output = Result<T, Status>> + Send + 'static,
    {
        let manager = self.clone();
        // Dropping a Tokio JoinHandle detaches its task. That is intentional:
        // the operation must retain serialization through durable writes and
        // the helper transition even if its requesting RPC is cancelled.
        tokio::spawn(async move { operation(manager).await })
            .await
            .map_err(|_| Status::internal("runtime operation task failed"))?
    }

    /// Wait for the operation lock of the sandbox `select` names and return it
    /// with a copy of the record as it stands under that lock.
    ///
    /// `select` runs under the `state` lock. The operation lock is awaited
    /// without it. A record removed or replaced while this waited is resolved
    /// afresh, so the caller sees exactly what a caller serialized behind the
    /// previous operation would have seen.
    async fn lock_sandbox(
        &self,
        kind: &'static str,
        select: impl Fn(&mut State) -> Result<String, Status>,
    ) -> Result<(Operation, Record), Status> {
        loop {
            let waiting = Instant::now();
            let (id, lock) = {
                let mut state = self.state.lock().await;
                let id = select(&mut state)?;
                let lock = Arc::clone(state.operations.entry(id.clone()).or_default());
                (id, lock)
            };
            log_wait(kind, &id, "state lock wait", waiting.elapsed());
            let waiting = Instant::now();
            let guard = Arc::clone(&lock).lock_owned().await;
            let state = self.state.lock().await;
            if let (Some(record), Some(current)) =
                (state.records.get(&id), state.operations.get(&id))
                && Arc::ptr_eq(current, &lock)
            {
                log_wait(kind, &id, "sandbox lock wait", waiting.elapsed());
                return Ok((
                    Operation {
                        id,
                        kind,
                        _guard: guard,
                    },
                    record.clone(),
                ));
            }
            // Removed, or removed and created again, while this waited.
        }
    }

    /// Take a sandbox's operation lock only if it is free. A busy sandbox has
    /// an operation in flight that publishes its own result.
    fn try_lock_sandbox(
        state: &mut State,
        kind: &'static str,
        id: &str,
    ) -> Result<Option<Operation>, Status> {
        if !state.records.contains_key(id) {
            return Ok(None);
        }
        let lock = Arc::clone(state.operations.entry(id.to_owned()).or_default());
        Ok(lock.try_lock_owned().ok().map(|guard| Operation {
            id: id.to_owned(),
            kind,
            _guard: guard,
        }))
    }

    /// Send a snapshot event for `record` and number it. Called under the
    /// `state` lock, by the sandbox's operation holder or for a new record.
    fn publish(&self, state: &mut State, record: &Record) -> Result<(), Status> {
        let sandbox = Self::reported(state, record)?;
        state.publications += 1;
        let number = state.publications;
        state.published.insert(record.sandbox_id.clone(), number);
        let _ = self.events.send(Ok(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Sandbox(
                WatchSandboxesSandboxEvent {
                    sandbox: Some(sandbox),
                },
            )),
        }));
        Ok(())
    }

    /// The snapshot `get`, `list` and `watch` report for `record`, with any
    /// failed background cleanup added as a `CleanupFailed` condition.
    fn reported(state: &State, record: &Record) -> Result<DriverSandbox, Status> {
        let mut sandbox = record.snapshot()?;
        if let Some(failure) = state.cleanup_failures.get(&record.sandbox_id) {
            failure.describe(&mut sandbox);
        }
        Ok(sandbox)
    }

    /// Install a record its operation has already persisted, and publish it.
    /// Publishing under the `state` lock keeps events in installation order
    /// relative to a watch subscription's initial snapshot.
    async fn install(&self, operation: &Operation, record: &Record) -> Result<(), Status> {
        let mut state = self.state.lock().await;
        let slot = state
            .records
            .get_mut(&operation.id)
            .ok_or_else(|| Status::internal("locked sandbox record missing"))?;
        *slot = record.clone();
        self.publish(&mut state, record)
    }

    async fn update_observation(
        &self,
        operation: &Operation,
        record: &mut Record,
    ) -> Result<(), Status> {
        let instance = self.host.inspect(record.target()).await?;
        let mut candidate = record.clone();
        if let Some(instance) = instance {
            if self.known_stopped_generation(record, &instance)? {
                // A failed start may leave the prior stopped helper lease. Keep
                // its unapplied intent so the adapter's provenance read permits
                // the authenticated retry to reach start again.
                return Ok(());
            }
            validate_instance(record, &instance)?;
            if !matches!(
                candidate.lifecycle,
                Lifecycle::Deleting | Lifecycle::Failed | Lifecycle::Stopping
            ) {
                candidate.lifecycle = match (candidate.lifecycle, instance.running) {
                    (_, true) => Lifecycle::Running,
                    // Every requested stop passes through Stopping. A
                    // supervisor that exits on its own before it attaches is a
                    // startup failure, also after an interrupted Provision call;
                    // after attaching (for example when the helper restarts) it
                    // is a stop that `start` recovers.
                    (Lifecycle::Running | Lifecycle::Provisioning, false) if !instance.attached => {
                        Lifecycle::Failed
                    }
                    // Starting may still show the previous run, which this
                    // record has observed before. A generation it has not
                    // observed, not running and never attached, is a start the
                    // helper consumed and then failed, after the launch epoch
                    // was committed here. Reporting it as stopped lets the
                    // gateway restore the identity from before the start, whose
                    // next epoch this record already holds, and every later
                    // start is then refused.
                    (Lifecycle::Starting, false)
                        if !instance.attached
                            && record.observed_generation.as_deref()
                                != Some(instance.generation_id.as_str()) =>
                    {
                        Lifecycle::Failed
                    }
                    (_, false) => Lifecycle::Stopped,
                };
            }
            if candidate.lifecycle == Lifecycle::Stopping && !instance.running {
                candidate.lifecycle = Lifecycle::Stopped;
            }
            candidate.observed_generation = Some(instance.generation_id.clone());
            candidate.status = status(&candidate, Some(&instance)).encode_to_vec();
        } else if candidate.lifecycle == Lifecycle::Running {
            candidate.lifecycle = Lifecycle::Failed;
            candidate.status = status(&candidate, None).encode_to_vec();
        }
        // Missing resources do not disprove pending launch intents. Only a
        // previously observed running resource becomes failed when it vanishes.
        if candidate != *record {
            self.commit(operation, record, candidate).await?;
        }
        Ok(())
    }

    fn known_stopped_generation(
        &self,
        record: &Record,
        instance: &HostInstance,
    ) -> Result<bool, Status> {
        if instance.generation_id == record.generation
            || !matches!(
                record.lifecycle,
                Lifecycle::Starting | Lifecycle::Stopping | Lifecycle::Stopped
            )
            || instance.running
            || record.observed_generation.as_deref() != Some(instance.generation_id.as_str())
        {
            return Ok(false);
        }
        let mut previous = record.clone();
        previous.generation = instance.generation_id.clone();
        validate_instance(&previous, instance)?;
        Ok(true)
    }

    async fn commit(
        &self,
        operation: &Operation,
        record: &mut Record,
        candidate: Record,
    ) -> Result<(), Status> {
        self.persist(&candidate).await?;
        *record = candidate;
        self.install(operation, record).await
    }

    async fn refresh_all(&self) -> Result<(), Status> {
        let ids: Vec<_> = self.state.lock().await.records.keys().cloned().collect();
        let mut first_error = None;
        for id in ids {
            let locked = {
                let mut state = self.state.lock().await;
                Self::try_lock_sandbox(&mut state, "reconcile", &id)?
                    .and_then(|operation| Some((operation, state.records.get(&id)?.clone())))
            };
            // A busy sandbox's operation publishes its own result; a missing
            // one was removed since the list was taken.
            let Some((operation, record)) = locked else {
                continue;
            };
            if let Err(error) = self.refresh_one(&operation, record).await {
                tracing::warn!(
                    sandbox_id = %id,
                    code = ?error.code(),
                    message = %error.message(),
                    "sandbox reconciliation failed"
                );
                let _ = self.events.send(Err(error.clone()));
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn refresh_one(&self, operation: &Operation, mut record: Record) -> Result<(), Status> {
        if record.lifecycle == Lifecycle::Deleting {
            let (paused, failed) = {
                let state = self.state.lock().await;
                (
                    state.paused_deletions.get(&operation.id).cloned(),
                    state
                        .cleanup_failures
                        .get(&operation.id)
                        .map(|failure| failure.retry_at),
                )
            };
            if let Some(error) = paused {
                return Err(error);
            }
            if let Some(retry_at) = failed {
                // A background cleanup that failed after Delete returned is
                // retried with backoff and reported on the sandbox, never
                // paused: no request is left to report it to.
                if Instant::now() < retry_at {
                    return Ok(());
                }
                let result = match self.persist(&record).await {
                    Ok(()) => self.complete_delete(operation, &record).await,
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    self.record_cleanup_failure(operation, error).await;
                }
                return Ok(());
            }
            // A failed automatic attempt may already have mutated the host.
            // Retain its error so polling cannot repeat those mutations, even
            // when cleanup succeeded but durable record removal failed.
            let target = record.target();
            let result = match self.persist(&record).await {
                Ok(()) => self.complete_delete(operation, &record).await,
                Err(error) => Err(error),
            };
            if let Err(error) = &result
                && !self.helper_unreachable(error, target).await
            {
                self.state
                    .lock()
                    .await
                    .paused_deletions
                    .insert(operation.id.clone(), error.clone());
            }
            return result;
        }
        if record.lifecycle == Lifecycle::Stopping {
            self.complete_stop(operation, &mut record).await?;
        }
        self.update_observation(operation, &mut record).await
    }

    /// Whether `error` came from a helper that also fails a read-only probe.
    ///
    /// The helper client connects afresh for every request, so a helper that
    /// starts late or is replaced by a new process is reached on the next
    /// poll. A delete that failed only because the helper was unreachable
    /// stays retryable; pausing it would repeat that transport error until the
    /// driver restarts. Any failure from a reachable helper still pauses.
    async fn helper_unreachable(&self, error: &Status, target: HostTarget) -> bool {
        error.code() == tonic::Code::Unavailable
            && matches!(
                self.host.inspect(target).await,
                Err(probe) if probe.code() == tonic::Code::Unavailable
            )
    }

    async fn complete_delete(&self, operation: &Operation, record: &Record) -> Result<(), Status> {
        operation
            .host("helper delete", self.host.delete(record.target()))
            .await?;
        let path = self.record_path(&operation.id);
        tokio::task::spawn_blocking(move || remove_durable(&path))
            .await
            .map_err(|_| Status::internal("state removal task failed"))??;
        let mut state = self.state.lock().await;
        state.records.remove(&operation.id);
        state.paused_deletions.remove(&operation.id);
        state.cleanup_failures.remove(&operation.id);
        state.published.remove(&operation.id);
        // Waiters holding this lock see the entry gone and resolve again.
        state.operations.remove(&operation.id);
        let _ = self.events.send(Ok(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Deleted(
                WatchSandboxesDeletedEvent {
                    sandbox_id: operation.id.clone(),
                },
            )),
        }));
        Ok(())
    }

    async fn complete_stop(
        &self,
        operation: &Operation,
        record: &mut Record,
    ) -> Result<(), Status> {
        self.persist(record).await?;
        operation
            .host("helper stop", self.host.stop(record.target()))
            .await?;
        let observed = self.host.inspect(record.target()).await?;
        if let Some(instance) = &observed
            && !self.known_stopped_generation(record, instance)?
        {
            validate_instance(record, instance)?;
        }
        if observed.as_ref().is_some_and(|instance| instance.running) {
            return Err(Status::failed_precondition(
                "helper still observes running sandbox processes",
            ));
        }
        let mut candidate = record.clone();
        candidate.lifecycle = Lifecycle::Stopped;
        candidate.status = status(
            &candidate,
            observed
                .as_ref()
                .filter(|instance| instance.generation_id == record.generation),
        )
        .encode_to_vec();
        self.commit(operation, record, candidate).await
    }

    async fn finish_launch(
        &self,
        operation: &Operation,
        record: &mut Record,
        instance: HostInstance,
    ) -> Result<RuntimeLaunch, Status> {
        validate_instance(record, &instance)?;
        let mut candidate = record.clone();
        // The helper reports a launch only after spawning the supervisor, so a
        // stopped instance here means the supervisor already exited.
        candidate.lifecycle = if instance.running {
            Lifecycle::Running
        } else if instance.attached {
            Lifecycle::Stopped
        } else {
            Lifecycle::Failed
        };
        candidate.observed_generation = Some(instance.generation_id.clone());
        candidate.status = status(&candidate, Some(&instance)).encode_to_vec();
        self.commit(operation, record, candidate).await?;
        record.launch_result()
    }

    /// Observe each named sandbox whose operation lock is free and return its
    /// snapshot; a busy sandbox reports its record as its operation left it.
    async fn observe_snapshot(
        &self,
        id: &str,
        operation: Option<Operation>,
        mut record: Record,
    ) -> Result<DriverSandbox, Status> {
        if let Some(operation) = operation {
            self.update_observation(&operation, &mut record).await?;
        } else {
            tracing::debug!(sandbox_id = %id, "sandbox operation in flight; reporting its last state");
        }
        Self::reported(&*self.state.lock().await, &record)
    }
}

impl<H: HostRuntime + 'static> RuntimeManager<H> {
    async fn validate_inner(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        check_sandbox_driver_config(self.admission.allow_driver_config, sandbox)?;
        validate_specification(sandbox)?;
        let policy = sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.policy.as_ref())
            .ok_or_else(|| Status::invalid_argument("native policy is required"))?;
        crate::profile::validate_launch_policy(policy)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        self.check_host_resource_admission(sandbox)
    }

    async fn create_inner(&self, sandbox: DriverSandbox) -> Result<RuntimeLaunch, Status> {
        self.validate_inner(&sandbox).await?;
        self.check_provenance(&sandbox)?;
        let spec = sandbox
            .spec
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("sandbox spec is required"))?;
        let authentication = decode_launch(&spec.launch_authentication)?;
        let generation = authentication.supervisor.runtime_generation.to_string();
        let epoch = authentication.supervisor.auth_epoch.get();
        let credentials = spec.launch_authentication.clone();
        let clean = sanitize(sandbox);
        let id = clean.id.clone();
        let same_request = |record: &Record| -> Result<(), Status> {
            if record.specification()? != clean || record.create_generation != generation {
                return Err(Status::already_exists(
                    "sandbox id belongs to another create request",
                ));
            }
            Ok(())
        };
        loop {
            let waiting = Instant::now();
            let mut state = self.state.lock().await;
            log_wait("create", &id, "state lock wait", waiting.elapsed());
            if let Some(record) = state.records.get(&id) {
                same_request(record)?;
                drop(state);
                // A retry of the same create waits for the original behind its
                // operation lock, exactly as it waited for the global lock.
                let (operation, mut record) = match self
                    .lock_sandbox("create", |state| {
                        state
                            .records
                            .contains_key(&id)
                            .then(|| id.clone())
                            .ok_or_else(|| Status::not_found("sandbox not found"))
                    })
                    .await
                {
                    Ok(locked) => locked,
                    // Deleted while waiting: decide again as a fresh create.
                    Err(error) if error.code() == tonic::Code::NotFound => continue,
                    Err(error) => return Err(error),
                };
                same_request(&record)?;
                if record.lifecycle == Lifecycle::Provisioning {
                    self.persist(&record).await?;
                    let instance = operation
                        .host(
                            "helper provision",
                            self.host.provision(launch_request(&record, credentials)?),
                        )
                        .await?;
                    return self.finish_launch(&operation, &mut record, instance).await;
                }
                if record.lifecycle == Lifecycle::Failed || record.lifecycle == Lifecycle::Deleting
                {
                    return Err(Status::failed_precondition(
                        "original sandbox launch cannot be replayed",
                    ));
                }
                self.update_observation(&operation, &mut record).await?;
                return record.launch_result();
            }
            // A reservation that fails to persist releases its name and its
            // capacity. Wait for it instead of rejecting this create on its
            // account, as this create waited for the global lock before.
            let mut reservation_pending = false;
            if state.records.len() >= MAX_RETAINED_SANDBOXES {
                if state.reserved.is_empty() {
                    return Err(Status::resource_exhausted("too many retained sandboxes"));
                }
                reservation_pending = true;
            }
            for record in state.records.values() {
                let existing = record.specification()?;
                if existing.workspace == clean.workspace && existing.name == clean.name {
                    if !state.reserved.contains(&record.sandbox_id) {
                        return Err(Status::already_exists(
                            "sandbox name already exists in this workspace",
                        ));
                    }
                    reservation_pending = true;
                }
            }
            if reservation_pending {
                // Created under `state`, so the settling create's notify_waiters
                // (also under `state`) cannot be missed.
                let settled = self.reservations.notified();
                drop(state);
                settled.await;
                continue;
            }
            let mut record = Record {
                version: RECORD_VERSION,
                sandbox_id: id.clone(),
                runtime_identity: Uuid::new_v4().to_string(),
                create_generation: generation.clone(),
                generation: generation.clone(),
                observed_generation: None,
                used_generations: BTreeSet::from([generation.clone()]),
                launch_epoch: epoch,
                lifecycle: Lifecycle::Provisioning,
                specification: clean.encode_to_vec(),
                status: Vec::new(),
            };
            record.status = status(&record, None).encode_to_vec();
            // Reserve the ID and name under `state`, atomically with the
            // checks above, holding the new sandbox's operation lock. A fresh
            // lock replaces any stale entry, so a waiter on an old one
            // re-resolves instead of sharing this sandbox.
            let lock = Arc::new(Mutex::new(()));
            let guard = Arc::clone(&lock)
                .try_lock_owned()
                .map_err(|_| Status::internal("new sandbox operation lock is busy"))?;
            state.operations.insert(id.clone(), lock);
            state.records.insert(id.clone(), record.clone());
            state.reserved.insert(id.clone());
            drop(state);
            let operation = Operation {
                id: id.clone(),
                kind: "create",
                _guard: guard,
            };
            // The durable intent still precedes the privileged side effect,
            // but its fsync no longer holds `state`. If the client
            // disconnects, a retry finds the same identity and generation.
            let persisted = self.persist(&record).await;
            {
                let mut state = self.state.lock().await;
                state.reserved.remove(&id);
                let published = match &persisted {
                    Ok(()) => self.publish(&mut state, &record),
                    Err(_) => {
                        // Nothing was published for it; waiters on its lock
                        // find it gone and resolve again.
                        state.records.remove(&id);
                        state.operations.remove(&id);
                        Ok(())
                    }
                };
                self.reservations.notify_waiters();
                published?;
            }
            persisted?;
            let instance = operation
                .host(
                    "helper provision",
                    self.host.provision(launch_request(&record, credentials)?),
                )
                .await?;
            return self.finish_launch(&operation, &mut record, instance).await;
        }
    }

    async fn start_inner(&self, request: StartSandboxRequest) -> Result<RuntimeLaunch, Status> {
        let authentication = decode_launch(&request.launch_authentication)?;
        if request.generation_id != authentication.supervisor.runtime_generation.to_string() {
            return Err(Status::invalid_argument(
                "start generation does not match launch authentication",
            ));
        }
        let input = request
            .launch_policy
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("gateway launch policy is required"))?;
        openshell_core::launch_policy::validate_launch_policy(input, &request.generation_id)
            .map_err(Status::invalid_argument)?;
        let admitted_policy = input
            .policy
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("launch policy is missing"))?;
        crate::profile::validate_launch_policy(admitted_policy)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let epoch = authentication.supervisor.auth_epoch.get();
        let (operation, mut record) = self
            .lock_sandbox("start", |state| {
                resolve(state, &request.sandbox_id, &request.name)
                    .map(|record| record.sandbox_id.clone())
            })
            .await?;
        let record = &mut record;
        self.validate_record(record)?;
        // The pinned gateway supplies this field only for driver-authenticated
        // bootstraps. Empty is its gateway-token mode, not permission to replace
        // the manager's durable resource identity.
        if !request.expected_runtime_identity.is_empty()
            && request.expected_runtime_identity != record.runtime_identity
        {
            return Err(Status::failed_precondition(
                "expected runtime identity does not match retained resource",
            ));
        }
        let mut admitted = record.specification()?;
        let retained = admitted
            .spec
            .as_mut()
            .ok_or_else(|| Status::data_loss("stored sandbox has no spec"))?;
        if request.generation_id == record.generation
            && retained.policy.as_ref() != Some(admitted_policy)
        {
            return Err(Status::failed_precondition(
                "launch policy cannot change within one runtime generation",
            ));
        }
        retained.policy = Some(admitted_policy.clone());
        validate_specification(&admitted)?;
        self.check_provenance(&admitted)?;
        self.check_host_resource_admission(&admitted)?;
        let admitted_specification = admitted.encode_to_vec();
        if request.generation_id == record.generation {
            if record.lifecycle == Lifecycle::Running {
                self.update_observation(&operation, record).await?;
            }
            if record.lifecycle == Lifecycle::Running {
                // A start from Completed carries a strictly newer epoch while
                // the supervisor still runs: it keeps its access plane after
                // the canonical process exits. The gateway has already revoked
                // that supervisor's credentials, so replaying would leave the
                // sandbox in Starting with a supervisor it rejects. Stop it and
                // relaunch below with the new credentials, as the in-tree
                // drivers do. Epoch zero predates epoch tracking and keeps the
                // replay, so gateway recovery never restarts such a sandbox.
                if record.launch_epoch == 0 || epoch <= record.launch_epoch {
                    return record.launch_result();
                }
                let mut candidate = record.clone();
                candidate.lifecycle = Lifecycle::Stopping;
                candidate.status = status(&candidate, None).encode_to_vec();
                self.commit(&operation, record, candidate).await?;
                self.complete_stop(&operation, record).await?;
            }
            if record.lifecycle == Lifecycle::Starting {
                // Match the helper fence: only the pending start's own epoch
                // retries it. A stale or newer epoch waits until reconciliation
                // observes the pending start as running or stopped.
                if epoch != record.launch_epoch {
                    return Err(Status::failed_precondition(
                        "start credential epoch does not match the pending start",
                    ));
                }
                self.persist(record).await?;
                let instance = operation
                    .host(
                        "helper start",
                        self.host
                            .start(launch_request(record, request.launch_authentication)?),
                    )
                    .await?;
                return self.finish_launch(&operation, record, instance).await;
            }
            // A start after stop or failure keeps the generation and carries a
            // strictly higher credential epoch. Equal or lower epochs stay
            // replays.
            if matches!(record.lifecycle, Lifecycle::Stopped | Lifecycle::Failed)
                && epoch > record.launch_epoch
            {
                let mut candidate = record.clone();
                candidate.launch_epoch = epoch;
                candidate.lifecycle = Lifecycle::Starting;
                candidate.status = status(&candidate, None).encode_to_vec();
                self.commit(&operation, record, candidate).await?;
                let instance = operation
                    .host(
                        "helper start",
                        self.host
                            .start(launch_request(record, request.launch_authentication)?),
                    )
                    .await?;
                return self.finish_launch(&operation, record, instance).await;
            }
            return Err(Status::failed_precondition(
                "completed runtime generation cannot be replayed",
            ));
        }
        if record.used_generations.contains(&request.generation_id) {
            return Err(Status::failed_precondition(
                "retired runtime generation cannot be replayed",
            ));
        }
        if epoch <= record.launch_epoch {
            return Err(Status::failed_precondition(
                "new runtime generation requires a newer credential epoch",
            ));
        }
        if record.used_generations.len() >= MAX_GENERATIONS {
            return Err(Status::resource_exhausted(
                "sandbox generation history is full; recreate the sandbox",
            ));
        }
        if record.lifecycle == Lifecycle::Running {
            self.update_observation(&operation, record).await?;
        }
        if record.lifecycle == Lifecycle::Running
            && record.launch_epoch != 0
            && epoch > record.launch_epoch
        {
            // The gateway starts a Completed sandbox with a new generation and
            // no Stop, while its supervisor still runs. Every start rotates the
            // credential epoch, so only a strictly newer one replaces it.
            let mut candidate = record.clone();
            candidate.lifecycle = Lifecycle::Stopping;
            candidate.status = status(&candidate, None).encode_to_vec();
            self.commit(&operation, record, candidate).await?;
            self.complete_stop(&operation, record).await?;
        }
        if !matches!(record.lifecycle, Lifecycle::Stopped | Lifecycle::Failed) {
            return Err(Status::failed_precondition(
                "sandbox must be stopped or failed before a new generation starts",
            ));
        }
        let mut candidate = record.clone();
        candidate.specification = admitted_specification;
        candidate.generation = request.generation_id;
        candidate
            .used_generations
            .insert(candidate.generation.clone());
        candidate.launch_epoch = epoch;
        candidate.lifecycle = Lifecycle::Starting;
        candidate.status = status(&candidate, None).encode_to_vec();
        self.commit(&operation, record, candidate).await?;
        let instance = operation
            .host(
                "helper start",
                self.host
                    .start(launch_request(record, request.launch_authentication)?),
            )
            .await?;
        self.finish_launch(&operation, record, instance).await
    }

    async fn stop_inner(&self, request: StopSandboxRequest) -> Result<(), Status> {
        let (operation, mut record) = match self
            .lock_sandbox("stop", |state| {
                resolve(state, &request.sandbox_id, &request.name)
                    .map(|record| record.sandbox_id.clone())
            })
            .await
        {
            Ok(locked) => locked,
            Err(error) if error.code() == tonic::Code::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if record.lifecycle == Lifecycle::Deleting {
            return Err(Status::failed_precondition(
                "sandbox deletion is in progress",
            ));
        }
        let mut candidate = record.clone();
        candidate.lifecycle = Lifecycle::Stopping;
        candidate.status = status(&candidate, None).encode_to_vec();
        self.commit(&operation, &mut record, candidate).await?;
        self.complete_stop(&operation, &mut record).await
    }

    async fn delete_inner(&self, request: DeleteSandboxRequest) -> Result<bool, Status> {
        let (operation, mut record) = match self
            .lock_sandbox("delete", |state| {
                resolve(state, &request.sandbox_id, &request.name)
                    .map(|record| record.sandbox_id.clone())
            })
            .await
        {
            Ok(locked) => locked,
            Err(error) if error.code() == tonic::Code::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut candidate = record.clone();
        candidate.lifecycle = Lifecycle::Deleting;
        candidate.status = status(&candidate, None).encode_to_vec();
        self.commit(&operation, &mut record, candidate).await?;
        if self.background_delete {
            // Every process of the sandbox UID is killed and proven gone, with
            // the helper's lease fence held, before Delete returns. The
            // record stays Deleting (name reserved, listed with deleting=true)
            // and the helper lease keeps its UID until account and domain
            // removal finish below; only then does the Deleted event go out.
            match operation
                .host("helper stop", self.host.stop(record.target()))
                .await
            {
                Ok(()) => {
                    let manager = self.clone();
                    tokio::spawn(async move {
                        if let Err(error) = manager.complete_delete(&operation, &record).await {
                            manager.record_cleanup_failure(&operation, error).await;
                        }
                    });
                    return Ok(true);
                }
                Err(error) => {
                    // The helper's Delete does more than its Stop: it first
                    // recovers a lease whose account removal already finished
                    // (for example, one that never launched and whose earlier
                    // delete lost its last step). Stop requires a verified
                    // account and fails on that lease. Fall back to the
                    // synchronous helper Delete, exactly as before Delete
                    // returned early; its error and pause rules apply.
                    tracing::info!(
                        sandbox_id = %operation.id,
                        code = ?error.code(),
                        message = %error.message(),
                        "helper stop failed; deleting synchronously"
                    );
                }
            }
        }
        self.finish_delete(&operation, &record).await?;
        Ok(true)
    }

    /// Report a failed background cleanup on its sandbox and schedule the
    /// next attempt. The caller holds the sandbox's operation lock.
    async fn record_cleanup_failure(&self, operation: &Operation, error: Status) {
        tracing::warn!(
            sandbox_id = %operation.id,
            code = ?error.code(),
            message = %error.message(),
            "background sandbox cleanup failed; the driver retries it with backoff"
        );
        let mut state = self.state.lock().await;
        let attempts = state
            .cleanup_failures
            .get(&operation.id)
            .map_or(0, |failure| failure.attempts)
            .saturating_add(1);
        let exponent = attempts.saturating_sub(1).min(16);
        let delay = self
            .cleanup_retry
            .saturating_mul(1 << exponent)
            .min(CLEANUP_RETRY_MAX);
        let failure = CleanupFailure {
            error,
            attempts,
            retry_at: Instant::now() + delay,
        };
        let message = failure.message(delay);
        state.cleanup_failures.insert(operation.id.clone(), failure);
        // Republish the unchanged record so a watcher sees the failure, and
        // send it once as a platform warning, which gateways keep for a
        // sandbox even while it is Deleting.
        if let Some(record) = state.records.get(&operation.id).cloned()
            && let Err(error) = self.publish(&mut state, &record)
        {
            tracing::warn!(sandbox_id = %operation.id, message = %error.message(), "cannot publish cleanup failure");
        }
        let _ = self.events.send(Ok(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::PlatformEvent(
                WatchSandboxesPlatformEvent {
                    sandbox_id: operation.id.clone(),
                    event: Some(DriverPlatformEvent {
                        event_time: Some(prost_types::Timestamp::from(SystemTime::now())),
                        source: "appsandbox".into(),
                        r#type: "Warning".into(),
                        reason: "CleanupFailed".into(),
                        message,
                        metadata: Default::default(),
                    }),
                },
            )),
        }));
    }

    /// Remove the account and record of a sandbox already marked Deleting.
    ///
    /// Explicit requests always retry. A precondition failure requires an
    /// operator change before another automatic attempt; other failures get
    /// one recovery attempt unless this manager already paused the record.
    async fn finish_delete(&self, operation: &Operation, record: &Record) -> Result<(), Status> {
        let result = self.complete_delete(operation, record).await;
        if let Err(error) = &result {
            self.pause_failed_delete(&operation.id, error).await;
        }
        result
    }

    async fn pause_failed_delete(&self, id: &str, error: &Status) {
        let mut state = self.state.lock().await;
        if error.code() == tonic::Code::FailedPrecondition
            || state.paused_deletions.contains_key(id)
        {
            state.paused_deletions.insert(id.to_owned(), error.clone());
        }
    }

    async fn get_inner(&self, request: GetSandboxRequest) -> Result<DriverSandbox, Status> {
        let (id, operation, record) = {
            let mut state = self.state.lock().await;
            let id = resolve(&mut state, &request.sandbox_id, &request.name)?
                .sandbox_id
                .clone();
            // A reserved create is not durable yet; it exists once its
            // record is persisted and published.
            if state.reserved.contains(&id) {
                return Err(Status::not_found("sandbox not found"));
            }
            let operation = Self::try_lock_sandbox(&mut state, "get", &id)?;
            let record = state
                .records
                .get(&id)
                .cloned()
                .ok_or_else(|| Status::not_found("sandbox not found"))?;
            (id, operation, record)
        };
        self.observe_snapshot(&id, operation, record).await
    }

    async fn list_inner(&self) -> Result<Vec<DriverSandbox>, Status> {
        let ids: Vec<_> = self.state.lock().await.records.keys().cloned().collect();
        let mut snapshots = Vec::with_capacity(ids.len());
        for id in ids {
            let selected = {
                let mut state = self.state.lock().await;
                if state.reserved.contains(&id) {
                    continue;
                }
                let operation = Self::try_lock_sandbox(&mut state, "list", &id)?;
                state
                    .records
                    .get(&id)
                    .cloned()
                    .map(|record| (operation, record))
            };
            // Removed since the list was taken.
            let Some((operation, record)) = selected else {
                continue;
            };
            snapshots.push(self.observe_snapshot(&id, operation, record).await?);
        }
        Ok(snapshots)
    }

    async fn ensure_workspace_inner(&self, workspace: String) -> Result<(), Status> {
        validate_identifier(&workspace, "workspace")?;
        let mut state = self.state.lock().await;
        if state.workspaces.contains(&workspace) {
            return Ok(());
        }
        let mut workspaces = state.workspaces.clone();
        workspaces.insert(workspace);
        let path = self.directory.join("workspaces.json");
        let bytes = serde_json::to_vec(&workspaces)
            .map_err(|_| Status::internal("serialize workspace state"))?;
        tokio::task::spawn_blocking(move || atomic_write(&path, &bytes))
            .await
            .map_err(|_| Status::internal("workspace writer task failed"))??;
        state.workspaces = workspaces;
        Ok(())
    }

    async fn delete_workspace_inner(&self, workspace: String) -> Result<(), Status> {
        validate_identifier(&workspace, "workspace")?;
        let mut state = loop {
            let state = self.state.lock().await;
            let mut reservation_pending = false;
            for record in state.records.values() {
                if record.specification()?.workspace == workspace {
                    if !state.reserved.contains(&record.sandbox_id) {
                        return Err(Status::failed_precondition(
                            "workspace still contains retained sandboxes",
                        ));
                    }
                    reservation_pending = true;
                }
            }
            if !reservation_pending {
                break state;
            }
            // Decide once the pending create is persisted or dropped.
            let settled = self.reservations.notified();
            drop(state);
            settled.await;
        };
        let mut workspaces = state.workspaces.clone();
        workspaces.remove(&workspace);
        let path = self.directory.join("workspaces.json");
        let bytes = serde_json::to_vec(&workspaces)
            .map_err(|_| Status::internal("serialize workspace state"))?;
        tokio::task::spawn_blocking(move || atomic_write(&path, &bytes))
            .await
            .map_err(|_| Status::internal("workspace writer task failed"))??;
        state.workspaces = workspaces;
        Ok(())
    }

    async fn watch_inner(&self) -> Result<RuntimeWatch, Status> {
        // Subscribe and copy every record, with the number of its last event,
        // in one state-lock hold. Each sandbox is then observed in turn, and
        // its operation lock is tried only when its turn comes, so a
        // lifecycle call on one sandbox never waits for another's inspection.
        //
        // Ordering: a sandbox whose event number is unchanged at its turn has
        // published nothing since the subscription, and nothing can publish
        // for it while this holds its lock, so a fresh observation is newer
        // than every event the stream will carry for it. A sandbox that
        // changed or is busy reports the copy, which is older than every
        // event the stream will carry for it. Either way the stream never
        // goes back to an older state.
        let (mut events, selected) = {
            let state = self.state.lock().await;
            let events = self.events.subscribe();
            let selected: Vec<_> = state
                .records
                .iter()
                .filter(|(id, _)| !state.reserved.contains(*id))
                .map(|(id, record)| (id.clone(), record.clone(), state.published.get(id).copied()))
                .collect();
            (events, selected)
        };
        let mut snapshots = Vec::with_capacity(selected.len());
        for (id, record, published) in selected {
            let operation = {
                let mut state = self.state.lock().await;
                if state.published.get(&id).copied() == published {
                    Self::try_lock_sandbox(&mut state, "watch", &id)?
                } else {
                    None
                }
            };
            snapshots.push(WatchSandboxesEvent {
                payload: Some(watch_sandboxes_event::Payload::Sandbox(
                    WatchSandboxesSandboxEvent {
                        sandbox: Some(self.observe_snapshot(&id, operation, record).await?),
                    },
                )),
            });
        }
        let (sender, receiver) = mpsc::channel(WATCH_CAPACITY);
        tokio::spawn(async move {
            // Send after returning the receiver; initial state can exceed the
            // channel capacity and must not deadlock subscription setup.
            for snapshot in snapshots {
                if sender.send(Ok(snapshot)).await.is_err() {
                    return;
                }
            }
            loop {
                let event = tokio::select! {
                    () = sender.closed() => break,
                    event = events.recv() => event,
                };
                let event = match event {
                    Ok(event) => event,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = sender
                            .send(Err(Status::resource_exhausted(
                                "sandbox watcher lagged; reconnect for a new snapshot",
                            )))
                            .await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                let terminal = event.is_err();
                if sender.send(event).await.is_err() || terminal {
                    break;
                }
            }
        });
        Ok(receiver)
    }
}

#[tonic::async_trait]
impl<H: HostRuntime + 'static> RuntimeControl for RuntimeManager<H> {
    fn ingress_admission(
        &self,
        sandbox: &DriverSandbox,
    ) -> Result<openshell_core::proto::SandboxIngressAdmission, Status> {
        let spec = sandbox
            .spec
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("sandbox spec is required"))?;
        let options = native_options_for_spec(spec)?;
        Ok(openshell_core::proto::SandboxIngressAdmission {
            scope: openshell_core::proto::IngressScope::SharedHostLoopback as i32,
            all_ports: false,
            ports: options.service_ports.into_iter().map(u32::from).collect(),
        })
    }
    async fn validate(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        self.validate_inner(sandbox).await
    }

    async fn create(&self, sandbox: DriverSandbox) -> Result<RuntimeLaunch, Status> {
        self.owned(move |manager| async move {
            let started = Instant::now();
            let id = sandbox.id.clone();
            let result = manager.create_inner(sandbox).await;
            log_total("create", &id, started, &result);
            result
        })
        .await
    }

    async fn start(&self, request: StartSandboxRequest) -> Result<RuntimeLaunch, Status> {
        self.owned(move |manager| async move {
            let started = Instant::now();
            let id = request.sandbox_id.clone();
            let result = manager.start_inner(request).await;
            log_total("start", &id, started, &result);
            result
        })
        .await
    }

    async fn stop(&self, request: StopSandboxRequest) -> Result<(), Status> {
        self.owned(move |manager| async move {
            let started = Instant::now();
            let id = request.sandbox_id.clone();
            let result = manager.stop_inner(request).await;
            log_total("stop", &id, started, &result);
            result
        })
        .await
    }

    async fn delete(&self, request: DeleteSandboxRequest) -> Result<bool, Status> {
        self.owned(move |manager| async move {
            let started = Instant::now();
            let id = request.sandbox_id.clone();
            let result = manager.delete_inner(request).await;
            log_total("delete", &id, started, &result);
            result
        })
        .await
    }

    async fn get(&self, request: GetSandboxRequest) -> Result<DriverSandbox, Status> {
        self.owned(move |manager| async move { manager.get_inner(request).await })
            .await
    }

    async fn list(&self) -> Result<Vec<DriverSandbox>, Status> {
        self.owned(move |manager| async move { manager.list_inner().await })
            .await
    }

    async fn ensure_workspace(&self, workspace: String) -> Result<(), Status> {
        self.owned(move |manager| async move { manager.ensure_workspace_inner(workspace).await })
            .await
    }

    async fn delete_workspace(&self, workspace: String) -> Result<(), Status> {
        self.owned(move |manager| async move { manager.delete_workspace_inner(workspace).await })
            .await
    }

    async fn watch(&self) -> Result<RuntimeWatch, Status> {
        self.owned(move |manager| async move { manager.watch_inner().await })
            .await
    }
}

fn validate_specification(sandbox: &DriverSandbox) -> Result<(), Status> {
    validate_identifier(&sandbox.id, "sandbox id")?;
    validate_identifier(&sandbox.name, "sandbox name")?;
    validate_identifier(&sandbox.workspace, "workspace")?;
    if !sandbox.namespace.is_empty() {
        return Err(Status::invalid_argument(
            "caller-selected platform namespaces are unsupported",
        ));
    }
    if sandbox.encoded_len() > 128 * 1024 {
        return Err(Status::resource_exhausted(
            "sandbox specification is oversized",
        ));
    }
    let spec = sandbox
        .spec
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("sandbox spec is required"))?;
    let template = spec
        .template
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("sandbox template is required"))?;
    if !matches!(
        template.image.as_str(),
        "appsandbox:offline" | "appsandbox:native"
    ) {
        return Err(Status::invalid_argument(
            "native sandbox image must be appsandbox:native or appsandbox:offline",
        ));
    }
    if !template.agent_socket_path.is_empty() || template.user_namespaces.is_some() {
        return Err(Status::invalid_argument(
            "custom agent sockets and Linux user namespaces are unsupported",
        ));
    }
    // Check both maps before merging so a spec override cannot hide a rejected
    // template key. Spec values take precedence, as in the Docker driver.
    for environment in [&template.environment, &spec.environment] {
        crate::environment::validate_workload_environment(
            environment
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )
        .map_err(|error| Status::invalid_argument(error.to_string()))?;
    }
    let mut environment = template.environment.clone();
    environment.extend(spec.environment.clone());
    crate::environment::validate_workload_environment(
        environment
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    )
    .map_err(|error| Status::invalid_argument(error.to_string()))?;
    if spec
        .resource_requirements
        .as_ref()
        .is_some_and(|requirements| requirements.gpu.is_some())
        || template.resources.as_ref().is_some_and(|resources| {
            !resources.cpu_request.is_empty()
                || !resources.cpu_limit.is_empty()
                || !resources.memory_request.is_empty()
                || !resources.memory_limit.is_empty()
        })
    {
        return Err(Status::invalid_argument(
            "portable CPU, memory, and GPU resources are unsupported",
        ));
    }
    openshell_core::resource_contract::validate_request(
        sandbox,
        Some(&crate::resources::capabilities()),
        true,
    )
    .map_err(Status::invalid_argument)?;
    native_options_for_spec(spec)?;
    if template
        .platform_config
        .as_ref()
        .is_some_and(|config| !config.fields.is_empty())
    {
        return Err(Status::invalid_argument(
            "native runtime accepts no platform configuration fields",
        ));
    }
    if spec
        .workload_identity
        .as_ref()
        .is_some_and(|identity| !identity.user.is_empty() || !identity.group.is_empty())
    {
        return Err(Status::invalid_argument(
            "native accounts are assigned by the privileged helper",
        ));
    }
    if !matches!(
        spec.log_level.as_str(),
        "" | "error" | "warn" | "info" | "debug" | "trace"
    ) {
        return Err(Status::invalid_argument("log level is unsupported"));
    }
    if spec.command.len() > 256
        || spec.command.first().is_some_and(String::is_empty)
        || spec
            .command
            .iter()
            .any(|argument| argument.len() > 16 * 1024 || argument.as_bytes().contains(&0))
    {
        return Err(Status::invalid_argument(
            "command must be empty for a scratch shell or have a program and bounded arguments without NUL bytes",
        ));
    }
    let policy = spec
        .policy
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("explicit native offline policy is required"))?;
    crate::descriptor::validate_offline_policy(policy)
        .map_err(|error| Status::invalid_argument(error.to_string()))?;
    if template.image == "appsandbox:offline"
        && (!policy.network_policies.is_empty()
            || !native_options_for_spec(spec)?.service_ports.is_empty())
    {
        return Err(Status::invalid_argument(
            "appsandbox:offline does not admit network policy or service ports; select appsandbox:native",
        ));
    }
    Ok(())
}

fn native_runtime_options(
    template: &openshell_core::proto::compute::v1::DriverSandboxTemplate,
) -> Result<crate::profile::NativeRuntimeOptions, Status> {
    let options = match template.driver_config.as_ref() {
        None => crate::profile::NativeRuntimeOptions::default(),
        Some(value) => openshell_core::proto_struct::from_struct(value).map_err(|error| {
            use openshell_core::proto_struct::StructDecodeError;
            match error {
                StructDecodeError::NonFiniteNumber => {
                    Status::invalid_argument("native driver config contains non-finite numbers")
                }
                StructDecodeError::Deserialize(_) => Status::invalid_argument(
                    "native driver config has unsupported fields or invalid types",
                ),
            }
        })?,
    };
    options
        .validate()
        .map_err(|error| Status::invalid_argument(error.to_string()))?;
    Ok(options)
}

fn native_options_for_spec(
    spec: &openshell_core::proto::compute::v1::DriverSandboxSpec,
) -> Result<crate::profile::NativeRuntimeOptions, Status> {
    let template = spec
        .template
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("sandbox template is required"))?;
    let mut options = native_runtime_options(template)?;
    if let Some(budget) = spec
        .resource_requirements
        .as_ref()
        .and_then(|r| r.sampled_budget.as_ref())
    {
        openshell_core::resource_contract::validate_sampled_budget(budget)
            .map_err(Status::invalid_argument)?;
        if let Some(cpu) = budget.cpu_time {
            if options.limits.max_cpu_time_millis.is_some() {
                return Err(Status::invalid_argument(
                    "CPU budget is specified in both sampled_budget and driver config",
                ));
            }
            if cpu.nanos % 1_000_000 != 0 {
                return Err(Status::invalid_argument(
                    "native CPU budgets require millisecond precision",
                ));
            }
            let millis = u64::try_from(cpu.seconds)
                .ok()
                .and_then(|seconds| seconds.checked_mul(1000))
                .and_then(|millis| {
                    millis.checked_add(u64::from(cpu.nanos.unsigned_abs()) / 1_000_000)
                });
            options.limits.max_cpu_time_millis = Some(
                millis.ok_or_else(|| Status::invalid_argument("native CPU budget is too large"))?,
            );
        }
        if let Some(bytes) = budget.resident_bytes {
            if options.limits.max_resident_bytes.is_some() {
                return Err(Status::invalid_argument(
                    "resident-memory budget is specified in both sampled_budget and driver config",
                ));
            }
            options.limits.max_resident_bytes = Some(bytes);
        }
    }
    options
        .validate()
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    Ok(options)
}

fn sanitize(mut sandbox: DriverSandbox) -> DriverSandbox {
    sandbox.status = None;
    if let Some(spec) = &mut sandbox.spec {
        spec.sandbox_token.clear();
        spec.launch_authentication.clear();
    }
    sandbox
}

fn validate_identifier(value: &str, field: &'static str) -> Result<(), Status> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Status::invalid_argument(format!(
            "{field} must contain only letters, digits, hyphens, or underscores"
        )));
    }
    Ok(())
}

fn resolve<'a>(state: &'a mut State, id: &str, name: &str) -> Result<&'a mut Record, Status> {
    if !id.is_empty() {
        validate_identifier(id, "sandbox id")?;
        let record = state
            .records
            .get_mut(id)
            .ok_or_else(|| Status::not_found("sandbox not found"))?;
        if !name.is_empty() && record.specification()?.name != name {
            return Err(Status::failed_precondition(
                "sandbox name does not match its identifier",
            ));
        }
        return Ok(record);
    }
    validate_identifier(name, "sandbox name")?;
    let mut found = None;
    for (key, record) in &state.records {
        if record.specification()?.name == name {
            if found.is_some() {
                return Err(Status::failed_precondition(
                    "sandbox name is ambiguous; use its identifier",
                ));
            }
            found = Some(key.clone());
        }
    }
    let key = found.ok_or_else(|| Status::not_found("sandbox not found"))?;
    state
        .records
        .get_mut(&key)
        .ok_or_else(|| Status::not_found("sandbox not found"))
}

fn decode_launch(encoded: &[u8]) -> Result<SandboxLaunchAuthentication, Status> {
    if encoded.is_empty() || encoded.len() > 512 * 1024 {
        return Err(Status::invalid_argument(
            "launch authentication is missing or oversized",
        ));
    }
    let authentication: SandboxLaunchAuthentication = serde_json::from_slice(encoded)
        .map_err(|_| Status::invalid_argument("launch authentication is malformed"))?;
    authentication
        .validate()
        .map_err(|_| Status::invalid_argument("launch authentication is invalid"))?;
    Ok(authentication)
}

fn launch_request(record: &Record, authentication: Vec<u8>) -> Result<HostLaunchRequest, Status> {
    let sandbox = record.specification()?;
    let spec = sandbox
        .spec
        .ok_or_else(|| Status::data_loss("stored sandbox has no spec"))?;
    let policy = spec
        .policy
        .as_ref()
        .ok_or_else(|| Status::data_loss("stored sandbox has no policy"))?;
    let mut environment = spec
        .template
        .as_ref()
        .map(|template| template.environment.clone())
        .unwrap_or_default();
    let runtime_options = native_options_for_spec(&spec)?;
    environment.extend(spec.environment);
    Ok(HostLaunchRequest {
        sandbox_id: record.sandbox_id.clone(),
        sandbox_name: sandbox.name,
        runtime_identity: record.runtime_identity.clone(),
        generation_id: record.generation.clone(),
        workspace: sandbox.workspace,
        launch_authentication: authentication,
        command: spec.command,
        environment: environment.into_iter().collect(),
        tty: spec.tty,
        await_main_process_attachment: spec.await_main_process_attachment,
        runtime_options,
        policy: policy.encode_to_vec(),
        log_level: spec.log_level,
    })
}

fn validate_instance(record: &Record, instance: &HostInstance) -> Result<(), Status> {
    if instance.runtime_identity != record.runtime_identity
        || instance.generation_id != record.generation
    {
        return Err(Status::failed_precondition(
            "helper observed a different runtime generation",
        ));
    }
    if instance.resolved_identity.uid == 0
        || instance.resolved_identity.gid == 0
        || instance.resolved_identity.supplementary_gids.contains(&0)
        || (instance.running && instance.pid == 0)
        || instance.fence_evidence.as_ref().is_some_and(|fence| {
            fence.generation != record.generation || fence.evidence_digest.is_empty()
        })
    {
        return Err(Status::failed_precondition(
            "helper returned invalid workload identity or generation evidence",
        ));
    }
    Ok(())
}

fn status(record: &Record, instance: Option<&HostInstance>) -> DriverSandboxStatus {
    let (ready, reason, message) = match record.lifecycle {
        Lifecycle::Provisioning => (
            "False",
            "ContainerStarting",
            "native account is being provisioned",
        ),
        Lifecycle::Starting => ("False", "Starting", "native supervisor is starting"),
        Lifecycle::Running => ("True", "Running", "native supervisor process is running"),
        Lifecycle::Stopping => (
            "Unknown",
            "Stopping",
            "native process tree is being stopped",
        ),
        Lifecycle::Stopped => (
            "False",
            "ContainerStopped",
            "native process tree is stopped",
        ),
        Lifecycle::Deleting => (
            "False",
            "ContainerStopped",
            "native account is being removed",
        ),
        // Neither reason is on the gateway's transient list, so the sandbox
        // becomes Error and a waiting CLI stops instead of timing out.
        Lifecycle::Failed if instance.is_some() => (
            "False",
            "SupervisorExited",
            "native supervisor exited without a stop request",
        ),
        Lifecycle::Failed => (
            "False",
            "RuntimeMissing",
            "native runtime could not be observed",
        ),
    };
    let mut conditions = vec![DriverCondition {
        r#type: "Ready".into(),
        status: ready.into(),
        reason: reason.into(),
        message: message.into(),
        transition_time: None,
    }];
    if record.lifecycle == Lifecycle::Stopped {
        conditions.push(DriverCondition {
            r#type: "Suspended".into(),
            status: "True".into(),
            reason: "ContainerStopped".into(),
            message: "native process tree is stopped".into(),
            transition_time: None,
        });
    }
    if record.lifecycle == Lifecycle::Starting {
        conditions.push(DriverCondition {
            r#type: "Bootstrapping".into(),
            status: "True".into(),
            reason: "Starting".into(),
            message: "waiting for supervisor attachment".into(),
            transition_time: None,
        });
    }
    DriverSandboxStatus {
        name: record.sandbox_id.clone(),
        instance_id: record.runtime_identity.clone(),
        conditions,
        deleting: record.lifecycle == Lifecycle::Deleting,
        resolved_identity: instance.map(|value| value.resolved_identity.clone()),
        fence_evidence: instance.and_then(|value| value.fence_evidence.clone()),
        ..Default::default()
    }
}

/// Locked state file, current records, and retired runtime generations.
type OpenedStore = (File, BTreeMap<String, Record>, BTreeSet<String>);

fn open_store(directory: &Path) -> Result<OpenedStore, Status> {
    if !directory.is_absolute() {
        return Err(Status::invalid_argument("state directory must be absolute"));
    }
    let io_error = |operation: &str, path: &Path, error: std::io::Error| {
        Status::internal(format!("{operation} {}: {error}", path.display()))
    };
    std::fs::create_dir_all(directory)
        .map_err(|error| io_error("create state directory", directory, error))?;
    let metadata = std::fs::symlink_metadata(directory)
        .map_err(|error| io_error("inspect state directory", directory, error))?;
    // SAFETY: geteuid has no arguments and returns the calling process identity.
    let owner = unsafe { libc::geteuid() };
    if !metadata.is_dir() || metadata.uid() != owner {
        return Err(Status::permission_denied(format!(
            "state directory {} must be a directory owned by the driver user",
            directory.display()
        )));
    }
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| io_error("protect state directory", directory, error))?;
    let lock = directory.join("manager.lock");
    let ownership = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock)
        .map_err(|error| io_error("open manager lock", &lock, error))?;
    // SAFETY: flock receives a valid retained descriptor and no pointers.
    if unsafe { libc::flock(ownership.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Status::failed_precondition(format!(
            "another driver manager owns state directory {}",
            directory.display()
        )));
    }
    let mut records = BTreeMap::new();
    for entry in std::fs::read_dir(directory)
        .map_err(|error| io_error("list sandbox state", directory, error))?
    {
        let entry =
            entry.map_err(|error| io_error("read sandbox state entry", directory, error))?;
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json")
            || !path
                .file_stem()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("sandbox-"))
        {
            continue;
        }
        if records.len() >= MAX_RETAINED_SANDBOXES {
            return Err(Status::resource_exhausted(
                "too many retained sandbox records",
            ));
        }
        let bytes = read_private_file(&path, owner)?;
        let record = decode_record(&path, &bytes)?;
        validate_identifier(&record.sandbox_id, "stored sandbox id")?;
        if path
            .file_stem()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("sandbox-"))
            != Some(record.sandbox_id.as_str())
            || records.insert(record.sandbox_id.clone(), record).is_some()
        {
            return Err(Status::data_loss(format!(
                "sandbox record {} does not match its sandbox id",
                path.display()
            )));
        }
    }
    let workspaces_path = directory.join("workspaces.json");
    let workspaces: BTreeSet<String> = if workspaces_path
        .try_exists()
        .map_err(|error| io_error("inspect workspace state", &workspaces_path, error))?
    {
        serde_json::from_slice(&read_private_file(&workspaces_path, owner)?).map_err(|error| {
            Status::data_loss(format!(
                "malformed workspace state {}: {error}",
                workspaces_path.display()
            ))
        })?
    } else {
        BTreeSet::new()
    };
    for workspace in &workspaces {
        validate_identifier(workspace, "stored workspace")?;
    }
    Ok((ownership, records, workspaces))
}

/// Decode one record, naming its file and format in every failure.
fn decode_record(path: &Path, bytes: &[u8]) -> Result<Record, Status> {
    let malformed = |error: serde_json::Error| {
        Status::data_loss(format!(
            "malformed sandbox record {}: {error}",
            path.display()
        ))
    };
    let RecordVersion { version } = serde_json::from_slice(bytes).map_err(malformed)?;
    if version > RECORD_VERSION {
        return Err(Status::data_loss(format!(
            "sandbox record {} has format v{version}; this driver reads up to \
             v{RECORD_VERSION}; upgrade the driver or restore the matching installation",
            path.display()
        )));
    }
    if version < MIN_RECORD_VERSION {
        return Err(Status::data_loss(format!(
            "sandbox record {} has unsupported format v{version}",
            path.display()
        )));
    }
    let mut record: Record = serde_json::from_slice(bytes).map_err(malformed)?;
    record.version = RECORD_VERSION;
    Ok(record)
}

fn read_private_file(path: &Path, owner: u32) -> Result<Vec<u8>, Status> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            Status::permission_denied(format!(
                "open private state file {}: {error}",
                path.display()
            ))
        })?;
    let metadata = file.metadata().map_err(|error| {
        Status::internal(format!(
            "inspect private state file {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_RECORD_BYTES
    {
        return Err(Status::permission_denied(format!(
            "state file {} must be a regular file owned by the driver user, \
             without group or other access, and at most {MAX_RECORD_BYTES} bytes",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            Status::internal(format!(
                "read private state file {}: {error}",
                path.display()
            ))
        })?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(Status::resource_exhausted(format!(
            "state file {} is oversized",
            path.display()
        )));
    }
    Ok(bytes)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), Status> {
    atomic_write_with_hook(path, bytes, || Ok(()))
}

fn atomic_write_with_hook(
    path: &Path,
    bytes: &[u8],
    before_rename: impl FnOnce() -> Result<(), Status>,
) -> Result<(), Status> {
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(Status::resource_exhausted("state record is oversized"));
    }
    let directory = path
        .parent()
        .ok_or_else(|| Status::internal("state file has no directory"))?;
    let temporary = directory.join(format!(".{}.tmp", Uuid::new_v4()));
    let failed = |operation: &str, error: std::io::Error| {
        Status::internal(format!("{operation} {}: {error}", path.display()))
    };
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)
            .map_err(|error| failed("create temporary state file", error))?;
        file.write_all(bytes)
            .map_err(|error| failed("write sandbox state", error))?;
        file.sync_all()
            .map_err(|error| failed("sync sandbox state", error))?;
        before_rename()?;
        std::fs::rename(&temporary, path)
            .map_err(|error| failed("replace sandbox state", error))?;
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| failed("sync state directory", error))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn remove_durable(path: &Path) -> Result<(), Status> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Status::internal(format!(
                "remove sandbox record {}: {error}",
                path.display()
            )));
        }
    }
    let directory = path
        .parent()
        .ok_or_else(|| Status::internal("state file has no directory"))?;
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            Status::internal(format!(
                "sync state removal {}: {error}",
                directory.display()
            ))
        })
}

#[cfg(test)]
#[derive(Default)]
struct PersistenceFaults {
    before_rename: std::sync::Mutex<Option<Arc<WriteBarrier>>>,
    fail_running: std::sync::atomic::AtomicUsize,
    // Fail this many next record writes of any lifecycle.
    fail_any: std::sync::atomic::AtomicUsize,
    writes: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
struct WriteBarrier {
    entered: tokio::sync::Notify,
    released: std::sync::Mutex<bool>,
    changed: std::sync::Condvar,
}

#[cfg(test)]
impl WriteBarrier {
    fn release(&self) -> Result<(), Status> {
        *self
            .released
            .lock()
            .map_err(|_| Status::internal("test release lock poisoned"))? = true;
        self.changed.notify_all();
        Ok(())
    }
}

#[cfg(test)]
impl PersistenceFaults {
    fn before_rename(&self, running: bool) -> Result<(), Status> {
        use std::sync::atomic::Ordering;
        self.writes.fetch_add(1, Ordering::SeqCst);
        let gate = self
            .before_rename
            .lock()
            .map_err(|_| Status::internal("test write gate poisoned"))?
            .take();
        if let Some(gate) = gate {
            gate.entered.notify_one();
            let mut released = gate
                .released
                .lock()
                .map_err(|_| Status::internal("test release lock poisoned"))?;
            while !*released {
                released = gate
                    .changed
                    .wait(released)
                    .map_err(|_| Status::internal("test release lock poisoned"))?;
            }
        }
        let take = |counter: &std::sync::atomic::AtomicUsize| {
            counter
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
        };
        if (running && take(&self.fail_running)) || take(&self.fail_any) {
            return Err(Status::unavailable("injected state write failure"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use openshell_core::proto::{
        compute::v1::{DriverSandboxSpec, DriverSandboxTemplate, ResolvedWorkloadIdentity},
        sandbox::v1::{FilesystemPolicy, SandboxPolicy},
    };

    use super::*;

    #[derive(Default)]
    struct FakeHost {
        instances: Mutex<BTreeMap<String, HostInstance>>,
        launches: Mutex<Vec<HostLaunchRequest>>,
        provisions: AtomicUsize,
        starts: AtomicUsize,
        stops: AtomicUsize,
        deletes: AtomicUsize,
        delete_error: Mutex<Option<Status>>,
        fail_stop: AtomicBool,
        fail_start: AtomicBool,
        // Start fails as the helper's does after it consumed the generation:
        // the lease moves to the new generation and nothing runs.
        fail_start_after_generation: AtomicBool,
        fail_provision: AtomicBool,
        fail_inspect: Mutex<BTreeSet<String>>,
        exit_on_launch: AtomicBool,
        attach_before_exit: AtomicBool,
        // Provision and delete for these sandbox IDs wait until released.
        provision_gates: std::sync::Mutex<BTreeMap<String, Arc<HostGate>>>,
        delete_gates: std::sync::Mutex<BTreeMap<String, Arc<HostGate>>>,
        active_provisions: AtomicUsize,
        most_active_provisions: AtomicUsize,
        // Inspect for these sandbox IDs waits until released.
        inspect_gates: std::sync::Mutex<BTreeMap<String, Arc<HostGate>>>,
        // Stop fails as the helper's does for a lease whose account is
        // already removed; Delete recovers such a lease without a stop.
        account_removed: AtomicBool,
    }

    /// A host call that announces itself and then waits for the test.
    struct HostGate {
        entered: tokio::sync::Semaphore,
        released: tokio::sync::Semaphore,
    }

    impl HostGate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                entered: tokio::sync::Semaphore::new(0),
                released: tokio::sync::Semaphore::new(0),
            })
        }

        async fn pass(&self) -> Result<(), Status> {
            self.entered.add_permits(1);
            self.released
                .acquire()
                .await
                .map_err(|_| Status::internal("test gate closed"))?
                .forget();
            Ok(())
        }

        async fn wait_entered(&self) -> Result<(), Status> {
            tokio::time::timeout(Duration::from_secs(5), self.entered.acquire())
                .await
                .map_err(|_| Status::deadline_exceeded("gated host call was not reached"))?
                .map_err(|_| Status::internal("test gate closed"))?
                .forget();
            Ok(())
        }

        fn release(&self) {
            self.released.add_permits(1);
        }
    }

    impl FakeHost {
        fn gate(
            gates: &std::sync::Mutex<BTreeMap<String, Arc<HostGate>>>,
            id: &str,
        ) -> Result<Option<Arc<HostGate>>, Status> {
            Ok(gates
                .lock()
                .map_err(|_| Status::internal("test gates poisoned"))?
                .get(id)
                .cloned())
        }

        fn gate_provision(&self, id: &str) -> Result<Arc<HostGate>, Status> {
            let gate = HostGate::new();
            self.provision_gates
                .lock()
                .map_err(|_| Status::internal("test gates poisoned"))?
                .insert(id.into(), Arc::clone(&gate));
            Ok(gate)
        }

        fn gate_inspect(&self, id: &str) -> Result<Arc<HostGate>, Status> {
            let gate = HostGate::new();
            self.inspect_gates
                .lock()
                .map_err(|_| Status::internal("test gates poisoned"))?
                .insert(id.into(), Arc::clone(&gate));
            Ok(gate)
        }

        fn ungate_inspect(&self, id: &str) -> Result<(), Status> {
            self.inspect_gates
                .lock()
                .map_err(|_| Status::internal("test gates poisoned"))?
                .remove(id);
            Ok(())
        }

        fn gate_delete(&self, id: &str) -> Result<Arc<HostGate>, Status> {
            let gate = HostGate::new();
            self.delete_gates
                .lock()
                .map_err(|_| Status::internal("test gates poisoned"))?
                .insert(id.into(), Arc::clone(&gate));
            Ok(gate)
        }

        async fn launch(&self, request: HostLaunchRequest) -> Result<HostInstance, Status> {
            self.launches.lock().await.push(request.clone());
            let mut instances = self.instances.lock().await;
            if let Some(existing) = instances.get(&request.sandbox_id) {
                if existing.runtime_identity != request.runtime_identity {
                    return Err(Status::failed_precondition(
                        "test runtime identity mismatch",
                    ));
                }
                // Like the helper, relaunch a stopped generation and return
                // a running one unchanged.
                if existing.generation_id == request.generation_id && existing.running {
                    return Ok(existing.clone());
                }
            }
            let running = !self.exit_on_launch.load(Ordering::Relaxed);
            let instance = HostInstance {
                runtime_identity: request.runtime_identity,
                generation_id: request.generation_id,
                pid: if running { 100 } else { 0 },
                running,
                attached: running || self.attach_before_exit.load(Ordering::Relaxed),
                resolved_identity: ResolvedWorkloadIdentity {
                    uid: 62_000,
                    gid: 62_000,
                    source: "test-account".into(),
                    resource_digest: "a".repeat(64),
                    ..Default::default()
                },
                fence_evidence: None,
            };
            instances.insert(request.sandbox_id, instance.clone());
            Ok(instance)
        }
    }

    #[tonic::async_trait]
    impl HostRuntime for FakeHost {
        async fn provision(&self, request: HostLaunchRequest) -> Result<HostInstance, Status> {
            self.provisions.fetch_add(1, Ordering::Relaxed);
            if self.fail_provision.load(Ordering::Relaxed) {
                return Err(Status::unavailable("test provision not applied"));
            }
            let active = self.active_provisions.fetch_add(1, Ordering::SeqCst) + 1;
            self.most_active_provisions
                .fetch_max(active, Ordering::SeqCst);
            let gated = match Self::gate(&self.provision_gates, &request.sandbox_id) {
                Ok(Some(gate)) => gate.pass().await,
                Ok(None) => Ok(()),
                Err(error) => Err(error),
            };
            self.active_provisions.fetch_sub(1, Ordering::SeqCst);
            gated?;
            self.launch(request).await
        }

        async fn start(&self, request: HostLaunchRequest) -> Result<HostInstance, Status> {
            self.starts.fetch_add(1, Ordering::Relaxed);
            if self.fail_start.load(Ordering::Relaxed) {
                return Err(Status::unavailable("test start not applied"));
            }
            if self.fail_start_after_generation.load(Ordering::Relaxed) {
                if let Some(instance) = self.instances.lock().await.get_mut(&request.sandbox_id) {
                    instance.generation_id = request.generation_id;
                    instance.running = false;
                    instance.pid = 0;
                    instance.attached = false;
                }
                return Err(Status::failed_precondition(
                    "test start failed after consuming its generation",
                ));
            }
            self.launch(request).await
        }

        async fn stop(&self, target: HostTarget) -> Result<(), Status> {
            self.stops.fetch_add(1, Ordering::Relaxed);
            if self.fail_stop.load(Ordering::Relaxed) {
                return Err(Status::unavailable("test cleanup failed"));
            }
            if self.account_removed.load(Ordering::Relaxed) {
                return Err(Status::failed_precondition(
                    "directory account tool rejected the operation",
                ));
            }
            if let Some(instance) = self.instances.lock().await.get_mut(&target.sandbox_id) {
                if instance.runtime_identity != target.runtime_identity {
                    return Err(Status::failed_precondition(
                        "test runtime identity mismatch",
                    ));
                }
                instance.running = false;
                instance.pid = 0;
            }
            Ok(())
        }

        async fn delete(&self, target: HostTarget) -> Result<(), Status> {
            self.deletes.fetch_add(1, Ordering::Relaxed);
            if let Some(gate) = Self::gate(&self.delete_gates, &target.sandbox_id)? {
                gate.pass().await?;
            }
            if let Some(error) = self.delete_error.lock().await.as_ref() {
                return Err(error.clone());
            }
            // The helper's completed-removal recovery retires such a lease
            // before, and instead of, its stop.
            if !self.account_removed.load(Ordering::Relaxed) {
                self.stop(target.clone()).await?;
            }
            self.instances.lock().await.remove(&target.sandbox_id);
            Ok(())
        }

        async fn inspect(&self, target: HostTarget) -> Result<Option<HostInstance>, Status> {
            if let Some(gate) = Self::gate(&self.inspect_gates, &target.sandbox_id)? {
                gate.pass().await?;
            }
            if self.fail_inspect.lock().await.contains(&target.sandbox_id) {
                return Err(Status::unavailable("test instance inspection failed"));
            }
            Ok(self.instances.lock().await.get(&target.sandbox_id).cloned())
        }
    }

    fn authentication(generation: &str) -> Result<Vec<u8>, Status> {
        authentication_at(generation, 1)
    }

    fn authentication_at(generation: &str, epoch: u64) -> Result<Vec<u8>, Status> {
        serde_json::to_vec(&serde_json::json!({
            "supervisor": {
                "session_id": "00000000-0000-4000-8000-000000000001",
                "runtime_generation": generation,
                "session_rotation": 1,
                "auth_epoch": epoch,
                "gateway_token": "supervisor-fixture-secret",
                "gateway_expires_at": 4102444800_i64,
                "sandbox_token": "runtime-fixture-secret",
                "sandbox_expires_at": 4102444800_i64
            },
            "gateway_id": "gateway-fixture",
            "verification_keys": [{"key_id": "fixture", "public_key_pem": [1]}]
        }))
        .map_err(|_| Status::internal("serialize test authentication"))
    }

    fn sandbox(id: &str) -> Result<DriverSandbox, Status> {
        Ok(DriverSandbox {
            id: id.into(),
            name: id.into(),
            workspace: "default".into(),
            spec: Some(DriverSandboxSpec {
                template: Some(DriverSandboxTemplate {
                    image: "appsandbox:offline".into(),
                    labels: [(CONFIG_USED_LABEL.into(), "false".into())].into(),
                    ..Default::default()
                }),
                policy: Some(SandboxPolicy {
                    version: 1,
                    filesystem: Some(FilesystemPolicy {
                        include_workdir: true,
                        read_only: vec!["/".into()],
                        read_write: vec!["/private".into(), "/dev".into()],
                    }),
                    ..Default::default()
                }),
                command: vec!["/bin/sleep".into(), "60".into()],
                sandbox_token: "legacy-fixture-secret".into(),
                launch_authentication: authentication("generation-one")?,
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    fn temporary() -> Result<tempfile::TempDir, Status> {
        tempfile::tempdir().map_err(|_| Status::internal("create test directory"))
    }

    /// A manager whose Delete finishes cleanup before it returns, so tests
    /// can check each cleanup error where the request sees it.
    async fn manager(
        path: &Path,
        host: Arc<FakeHost>,
    ) -> Result<Arc<RuntimeManager<FakeHost>>, Status> {
        RuntimeManager::open_with(
            path.to_owned(),
            host,
            DriverAdmissionConfig::default(),
            false,
            POLL_INTERVAL,
            POLL_INTERVAL,
        )
        .await
    }

    /// The production manager: Delete returns once processes are gone.
    async fn background_manager(
        path: &Path,
        host: Arc<FakeHost>,
    ) -> Result<Arc<RuntimeManager<FakeHost>>, Status> {
        RuntimeManager::open(path.to_owned(), host, DriverAdmissionConfig::default()).await
    }

    /// The production manager with a short first cleanup retry and no
    /// automatic poll, so the test decides when reconciliation runs.
    async fn background_manager_retrying_after(
        path: &Path,
        host: Arc<FakeHost>,
        retry: Duration,
    ) -> Result<Arc<RuntimeManager<FakeHost>>, Status> {
        RuntimeManager::open_with(
            path.to_owned(),
            host,
            DriverAdmissionConfig::default(),
            true,
            retry,
            Duration::from_secs(3600),
        )
        .await
    }

    fn launch_input(
        generation: &str,
        policy: SandboxPolicy,
    ) -> openshell_core::proto::SandboxLaunchPolicy {
        openshell_core::proto::SandboxLaunchPolicy {
            generation_id: generation.into(),
            policy_hash: openshell_core::policy_identity::deterministic_policy_hash(&policy),
            policy: Some(policy),
        }
    }

    fn start_request(generation: &str) -> Result<StartSandboxRequest, Status> {
        start_request_at(
            generation,
            match generation {
                "generation-one" => 1,
                "generation-three" => 3,
                _ => 2,
            },
        )
    }

    fn start_request_at(generation: &str, epoch: u64) -> Result<StartSandboxRequest, Status> {
        Ok(StartSandboxRequest {
            sandbox_id: "one".into(),
            name: "one".into(),
            generation_id: generation.into(),
            launch_authentication: authentication_at(generation, epoch)?,
            expected_runtime_identity: String::new(),
            launch_policy: Some(launch_input(
                generation,
                sandbox("one")?
                    .spec
                    .and_then(|s| s.policy)
                    .ok_or_else(|| Status::internal("test policy absent"))?,
            )),
            isolation_backend: Some(
                openshell_core::proto::compute::v1::IsolationBackendRegistration {
                    name: crate::compute::ISOLATION_BACKEND.into(),
                    endpoint: None,
                },
            ),
            ..Default::default()
        })
    }

    async fn lifecycle(manager: &RuntimeManager<FakeHost>, id: &str) -> Option<Lifecycle> {
        let state = manager.state.lock().await;
        state.records.get(id).map(|record| record.lifecycle)
    }

    fn ready_reason(sandbox: &DriverSandbox) -> Option<&str> {
        sandbox
            .status
            .as_ref()?
            .conditions
            .iter()
            .find(|condition| condition.r#type == "Ready")
            .map(|condition| condition.reason.as_str())
    }

    #[tokio::test]
    async fn create_is_idempotent_and_persisted_spec_contains_no_credentials() -> Result<(), Status>
    {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let first = manager.create(sandbox("one")?).await?;
        let repeated = manager.create(sandbox("one")?).await?;
        assert_eq!(first.runtime_identity, repeated.runtime_identity);
        assert_eq!(host.provisions.load(Ordering::Relaxed), 1);
        let bytes = std::fs::read(directory.path().join("sandbox-one.json"))
            .map_err(|_| Status::internal("read test state"))?;
        let record: Record =
            serde_json::from_slice(&bytes).map_err(|_| Status::internal("decode test state"))?;
        let clean = record.specification()?;
        let spec = clean
            .spec
            .ok_or_else(|| Status::internal("test spec absent"))?;
        assert!(spec.sandbox_token.is_empty());
        assert!(spec.launch_authentication.is_empty());
        for secret in [
            b"supervisor-fixture-secret".as_slice(),
            b"runtime-fixture-secret",
            b"legacy-fixture-secret",
        ] {
            assert!(
                !record
                    .specification
                    .windows(secret.len())
                    .any(|bytes| bytes == secret)
            );
        }
        assert_eq!(record.generation, "generation-one");
        Ok(())
    }

    #[test]
    fn native_options_decode_protobuf_integer_values_and_reject_lossy_numbers()
    -> Result<(), Box<dyn std::error::Error>> {
        use openshell_core::proto_struct::json_object_to_struct;
        let mut template = openshell_core::proto::compute::v1::DriverSandboxTemplate::default();
        let json = serde_json::json!({"service_ports":[8080],"allow_host_network_services":true,"limits":{"max_processes":128,"max_resident_bytes":1073741824}});
        template.driver_config = Some(json_object_to_struct(
            json.as_object().ok_or("not object")?.clone(),
        )?);
        let parsed = native_runtime_options(&template)?;
        assert!(parsed.service_ports.contains(&8080));
        assert_eq!(parsed.limits.max_processes, Some(128));
        assert_eq!(parsed.limits.max_resident_bytes, Some(1073741824));
        let mut input = sandbox("offline-services")?;
        let spec = input.spec.as_mut().ok_or("missing test specification")?;
        spec.template
            .as_mut()
            .ok_or("missing test template")?
            .driver_config = template.driver_config.clone();
        let error = validate_specification(&input)
            .err()
            .ok_or("offline service admission unexpectedly succeeded")?;
        assert!(error.message().contains("appsandbox:offline"), "{error}");
        let mut typed = sandbox("typed-budget")?;
        let spec = typed.spec.as_mut().ok_or("missing test specification")?;
        spec.resource_requirements =
            Some(openshell_core::proto::compute::v1::ResourceRequirements {
                sampled_budget: Some(openshell_core::proto::sandbox::v1::SampledResourceBudget {
                    cpu_time: Some(prost_types::Duration {
                        seconds: 2,
                        nanos: 3_000_000,
                    }),
                    resident_bytes: Some(1_048_576),
                }),
                ..Default::default()
            });
        let typed_options = native_options_for_spec(spec)?;
        assert_eq!(typed_options.limits.max_cpu_time_millis, Some(2003));
        assert_eq!(typed_options.limits.max_resident_bytes, Some(1_048_576));
        spec.template
            .as_mut()
            .ok_or("missing test template")?
            .driver_config = template.driver_config.clone();
        assert!(
            native_options_for_spec(spec).is_err(),
            "duplicate typed/config memory budgets fail"
        );
        for number in [0.5, f64::NAN, f64::INFINITY, 9_007_199_254_740_992.0] {
            template.driver_config = Some(prost_types::Struct {
                fields: [(
                    "limits".into(),
                    prost_types::Value {
                        kind: Some(prost_types::value::Kind::StructValue(prost_types::Struct {
                            fields: [(
                                "max_processes".into(),
                                prost_types::Value {
                                    kind: Some(prost_types::value::Kind::NumberValue(number)),
                                },
                            )]
                            .into(),
                        })),
                    },
                )]
                .into(),
            });
            assert!(native_runtime_options(&template).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn host_resource_admission_is_independent_from_driver_config_permission()
    -> Result<(), Status> {
        for enabled in [true, false] {
            let directory = temporary()?;
            let host = Arc::new(FakeHost::default());
            let mut admission = DriverAdmissionConfig {
                allow_driver_config: true,
                ..Default::default()
            };
            admission.resource_admission.enabled = enabled;
            let manager = RuntimeManager::open_with(
                directory.path().to_path_buf(),
                Arc::clone(&host),
                admission.clone(),
                false,
                POLL_INTERVAL,
                POLL_INTERVAL,
            )
            .await?;
            for case in 0..3 {
                let mut input = sandbox("one")?;
                let spec = input
                    .spec
                    .as_mut()
                    .ok_or_else(|| Status::internal("test spec absent"))?;
                let fs = spec
                    .policy
                    .as_mut()
                    .and_then(|p| p.filesystem.as_mut())
                    .ok_or_else(|| Status::internal("test filesystem absent"))?;
                match case {
                    0 => {
                        let template = spec
                            .template
                            .as_mut()
                            .ok_or_else(|| Status::internal("test template absent"))?;
                        template.image = "appsandbox:native".into();
                        template.driver_config = Some(openshell_core::proto_struct::json_object_to_struct(serde_json::Map::from_iter([("mounts".into(), serde_json::json!([{"source":"/Users/Shared/project","destination":"project"}]))])).map_err(|_| Status::internal("test config malformed"))?);
                    }
                    1 => fs.read_write.push("/Users/Shared/project".into()),
                    _ => fs.read_only.push("/sandbox/subdir".into()),
                }
                let result = manager.validate(&input).await;
                assert_eq!(result.is_ok(), !enabled, "case={case}, enabled={enabled}");
                if enabled {
                    assert!(manager.create(input).await.is_err());
                }
            }
            assert_eq!(host.provisions.load(Ordering::Relaxed), 0);
            if !enabled {
                let mut retained = sandbox("one")?;
                retained
                    .spec
                    .as_mut()
                    .and_then(|s| s.policy.as_mut())
                    .and_then(|p| p.filesystem.as_mut())
                    .ok_or_else(|| Status::internal("test filesystem absent"))?
                    .read_write
                    .push("/Users/Shared/project".into());
                let policy = retained
                    .spec
                    .as_ref()
                    .and_then(|s| s.policy.clone())
                    .ok_or_else(|| Status::internal("test policy absent"))?;
                manager.create(retained).await?;
                drop(manager);
                admission.resource_admission.enabled = true;
                let tightened = RuntimeManager::open_with(
                    directory.path().to_path_buf(),
                    Arc::clone(&host),
                    admission,
                    false,
                    POLL_INTERVAL,
                    POLL_INTERVAL,
                )
                .await?;
                tightened
                    .get(GetSandboxRequest {
                        sandbox_id: "one".into(),
                        name: String::new(),
                    })
                    .await?;
                let mut restart = start_request("generation-two")?;
                restart.launch_policy = Some(launch_input("generation-two", policy));
                assert!(tightened.start(restart).await.is_err());
                assert_eq!(host.starts.load(Ordering::Relaxed), 0);
                tightened.delete(delete_request("one")).await?;
                assert!(!directory.path().join("sandbox-one.json").exists());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn historical_unqualified_policies_remain_available_for_cleanup() -> Result<(), Status> {
        for narrow_reads in [false, true] {
            let directory = temporary()?;
            let host = Arc::new(FakeHost::default());
            let first = manager(directory.path(), Arc::clone(&host)).await?;
            first.create(sandbox("one")?).await?;
            first
                .stop(StopSandboxRequest {
                    sandbox_id: "one".into(),
                    name: String::new(),
                })
                .await?;
            let mut record = first
                .state
                .lock()
                .await
                .records
                .get("one")
                .cloned()
                .ok_or_else(|| Status::internal("test record absent"))?;
            let mut historical = record.specification()?;
            let policy = historical
                .spec
                .as_mut()
                .and_then(|spec| spec.policy.as_mut())
                .ok_or_else(|| Status::internal("test policy absent"))?;
            let filesystem = policy
                .filesystem
                .as_mut()
                .ok_or_else(|| Status::internal("test filesystem absent"))?;
            filesystem.include_workdir = false;
            if narrow_reads {
                filesystem.read_only = vec!["/usr".into()];
            } else {
                filesystem.read_write = vec!["/sandbox/output".into()];
            }
            let policy = policy.clone();
            record.specification = historical.encode_to_vec();
            first.persist(&record).await?;
            drop(first);
            let reopened = manager(directory.path(), Arc::clone(&host)).await?;
            assert_eq!(reopened.list().await?.len(), 1);
            let mut restart = start_request("generation-two")?;
            restart.launch_policy = Some(launch_input("generation-two", policy));
            assert!(reopened.start(restart).await.is_err());
            assert_eq!(host.starts.load(Ordering::Relaxed), 0);
            reopened.delete(delete_request("one")).await?;
            assert!(!directory.path().join("sandbox-one.json").exists());
        }
        Ok(())
    }

    #[tokio::test]
    async fn unqualified_filesystem_shapes_do_not_allocate_an_account() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        for narrow_reads in [false, true] {
            let mut input = sandbox("one")?;
            let filesystem = input
                .spec
                .as_mut()
                .and_then(|spec| spec.policy.as_mut())
                .and_then(|policy| policy.filesystem.as_mut())
                .ok_or_else(|| Status::internal("test filesystem absent"))?;
            filesystem.include_workdir = false;
            if narrow_reads {
                filesystem.read_only = vec!["/usr".into()];
            } else {
                filesystem.read_write = vec!["/sandbox/output".into()];
            }
            let error =
                manager.create(input).await.err().ok_or_else(|| {
                    Status::internal("unqualified filesystem policy was admitted")
                })?;
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains("include_workdir: true"));
        }
        assert_eq!(host.provisions.load(Ordering::Relaxed), 0);
        assert!(!directory.path().join("sandbox-one.json").exists());
        Ok(())
    }

    #[tokio::test]
    async fn unsafe_input_is_rejected_before_helper_provisioning() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        for kind in 0..5 {
            let mut input = sandbox("one")?;
            let spec = input
                .spec
                .as_mut()
                .ok_or_else(|| Status::internal("test spec absent"))?;
            match kind {
                0 => {
                    spec.environment
                        .insert("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil".into());
                }
                1 => {
                    spec.environment
                        .insert("HOME".into(), "/Users/operator".into());
                }
                2 => {
                    spec.template
                        .as_mut()
                        .ok_or_else(|| Status::internal("test template absent"))?
                        .environment
                        .insert("SSH_AUTH_SOCK".into(), "/tmp/agent".into());
                }
                3 => {
                    spec.template
                        .as_mut()
                        .ok_or_else(|| Status::internal("test template absent"))?
                        .driver_config = Some(prost_types::Struct {
                        fields: [("host_path".into(), prost_types::Value::default())].into(),
                    });
                }
                _ => {
                    spec.policy
                        .as_mut()
                        .and_then(|policy| policy.filesystem.as_mut())
                        .ok_or_else(|| Status::internal("test policy absent"))?
                        .read_write = vec!["/tmp/../escape".into()];
                }
            }
            assert!(manager.create(input).await.is_err());
        }
        assert_eq!(host.provisions.load(Ordering::Relaxed), 0);
        assert!(!directory.path().join("sandbox-one.json").exists());
        Ok(())
    }

    #[tokio::test]
    async fn create_environment_and_terminal_options_survive_restart() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let first = manager(directory.path(), Arc::clone(&host)).await?;
        let mut input = sandbox("one")?;
        let spec = input
            .spec
            .as_mut()
            .ok_or_else(|| Status::internal("test spec absent"))?;
        let template = spec
            .template
            .as_mut()
            .ok_or_else(|| Status::internal("test template absent"))?;
        template
            .environment
            .insert("PROJECT".into(), "template".into());
        template
            .environment
            .insert("FROM_TEMPLATE".into(), "retained".into());
        spec.environment.insert("PROJECT".into(), "sandbox".into());
        spec.tty = true;
        spec.await_main_process_attachment = true;
        first.create(input).await?;
        first
            .stop(StopSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        drop(first);
        let reopened = manager(directory.path(), Arc::clone(&host)).await?;
        reopened.start(start_request("generation-two")?).await?;
        let launches = host.launches.lock().await;
        assert_eq!(launches.len(), 2);
        for launch in launches.iter() {
            assert_eq!(
                launch.environment.get("PROJECT").map(String::as_str),
                Some("sandbox")
            );
            assert_eq!(
                launch.environment.get("FROM_TEMPLATE").map(String::as_str),
                Some("retained")
            );
            assert!(launch.tty);
            assert!(launch.await_main_process_attachment);
        }
        Ok(())
    }

    #[test]
    fn scratch_command_is_empty_rather_than_an_empty_program() -> Result<(), Status> {
        let mut input = sandbox("one")?;
        let spec = input
            .spec
            .as_mut()
            .ok_or_else(|| Status::internal("test spec absent"))?;
        spec.command.clear();
        validate_specification(&input)?;
        input
            .spec
            .as_mut()
            .ok_or_else(|| Status::internal("test spec absent"))?
            .command
            .push(String::new());
        assert!(validate_specification(&input).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn restart_uses_fresh_admitted_policy_and_fences_generation_retries() -> Result<(), Status>
    {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let mut initial = sandbox("one")?;
        initial
            .spec
            .as_mut()
            .and_then(|spec| spec.policy.as_mut())
            .and_then(|policy| policy.filesystem.as_mut())
            .ok_or_else(|| Status::internal("test filesystem absent"))?
            .read_only
            .push(crate::profile::ALPHA8_SUPERVISOR_READ.into());
        initial
            .spec
            .as_mut()
            .ok_or_else(|| Status::internal("test spec absent"))?
            .resource_requirements =
            Some(openshell_core::proto::compute::v1::ResourceRequirements {
                sampled_budget: Some(openshell_core::proto::sandbox::v1::SampledResourceBudget {
                    cpu_time: Some(prost_types::Duration {
                        seconds: 30,
                        nanos: 0,
                    }),
                    resident_bytes: Some(1_048_576),
                }),
                ..Default::default()
            });
        manager.create(initial).await?;
        manager
            .stop(StopSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        let original = start_request("generation-two")?;
        let mut fresh = original.clone();
        let mut policy = fresh
            .launch_policy
            .as_ref()
            .and_then(|i| i.policy.clone())
            .ok_or_else(|| Status::internal("test policy absent"))?;
        let filesystem = policy
            .filesystem
            .as_mut()
            .ok_or_else(|| Status::internal("test filesystem absent"))?;
        filesystem.read_write = vec!["/dev".into()];
        filesystem
            .read_only
            .push(crate::profile::ALPHA8_SUPERVISOR_READ.into());
        fresh.launch_policy = Some(launch_input("generation-two", policy.clone()));
        let mut corrupted = fresh.clone();
        corrupted
            .launch_policy
            .as_mut()
            .ok_or_else(|| Status::internal("test input absent"))?
            .policy_hash = "wrong".into();
        assert!(manager.start(corrupted).await.is_err());
        assert_eq!(host.starts.load(Ordering::Relaxed), 0);
        let mut forbidden = fresh.clone();
        let mut forbidden_policy = policy.clone();
        forbidden_policy
            .filesystem
            .as_mut()
            .ok_or_else(|| Status::internal("test filesystem absent"))?
            .read_only
            .push("/Users/Shared/project".into());
        forbidden.launch_policy = Some(launch_input("generation-two", forbidden_policy));
        assert!(
            manager.start(forbidden).await.is_err(),
            "a policy restart must recheck host resource admission"
        );
        let stale = start_request_at("generation-stale", 1)?;
        assert!(manager.start(stale).await.is_err());
        assert_eq!(host.starts.load(Ordering::Relaxed), 0);
        manager.start(fresh.clone()).await?;
        manager.start(fresh).await?;
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);
        let launches = host.launches.lock().await;
        let last = launches
            .last()
            .ok_or_else(|| Status::internal("test launch absent"))?;
        assert_eq!(
            SandboxPolicy::decode(last.policy.as_slice())
                .map_err(|_| Status::internal("test launch policy malformed"))?,
            policy
        );
        assert_eq!(
            last.runtime_options.limits.max_cpu_time_millis,
            Some(30_000)
        );
        assert_eq!(
            last.runtime_options.limits.max_resident_bytes,
            Some(1_048_576)
        );
        drop(launches);

        assert!(
            manager.start(original).await.is_err(),
            "one generation cannot regain its old grant"
        );
        let state = manager.state.lock().await;
        let stored = state
            .records
            .get("one")
            .ok_or_else(|| Status::internal("test record absent"))?
            .specification()?;
        assert_eq!(stored.spec.and_then(|s| s.policy), Some(policy));
        Ok(())
    }

    #[tokio::test]
    async fn restart_retains_identity_and_rejects_replayed_or_mismatched_generations()
    -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let first_manager = manager(directory.path(), Arc::clone(&host)).await?;
        let created = first_manager.create(sandbox("one")?).await?;
        first_manager
            .stop(StopSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        drop(first_manager);
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let mut wrong_identity = start_request("generation-two")?;
        wrong_identity.expected_runtime_identity = "unrelated-runtime".into();
        assert_eq!(
            manager
                .start(wrong_identity)
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        let mut wrong_generation = start_request("generation-two")?;
        wrong_generation.generation_id = "generation-three".into();
        assert_eq!(
            manager
                .start(wrong_generation)
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::InvalidArgument)
        );
        assert_eq!(host.starts.load(Ordering::Relaxed), 0);

        let started = manager.start(start_request("generation-two")?).await?;
        let repeated = manager.start(start_request("generation-two")?).await?;
        assert_eq!(started.runtime_identity, created.runtime_identity);
        assert_eq!(repeated.runtime_identity, created.runtime_identity);
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);
        manager
            .stop(StopSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        assert_eq!(
            manager
                .start(start_request("generation-one")?)
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        assert_eq!(
            manager
                .start(start_request("generation-two")?)
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn failed_stop_remains_pending_and_reconciliation_finishes_it() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        host.fail_stop.store(true, Ordering::Relaxed);
        assert!(
            manager
                .stop(StopSandboxRequest {
                    sandbox_id: "one".into(),
                    name: String::new()
                })
                .await
                .is_err()
        );
        {
            let state = manager.state.lock().await;
            assert!(
                state
                    .records
                    .get("one")
                    .is_some_and(|record| record.lifecycle == Lifecycle::Stopping)
            );
        }
        host.fail_stop.store(false, Ordering::Relaxed);
        manager.refresh_all().await?;
        let state = manager.state.lock().await;
        assert!(
            state
                .records
                .get("one")
                .is_some_and(|record| record.lifecycle == Lifecycle::Stopped)
        );
        Ok(())
    }

    fn delete_request(id: &str) -> DeleteSandboxRequest {
        DeleteSandboxRequest {
            sandbox_id: id.into(),
            name: String::new(),
        }
    }

    #[tokio::test]
    async fn delete_precondition_requires_explicit_retry_and_retains_state() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let created = manager.create(sandbox("one")?).await?;
        let mut events = manager.events.subscribe();
        *host.delete_error.lock().await = Some(Status::failed_precondition("cleanup refused"));
        assert_eq!(
            manager
                .delete(delete_request("one"))
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        let path = directory.path().join("sandbox-one.json");
        let retained =
            std::fs::read(&path).map_err(|_| Status::internal("read deleting record"))?;
        let record: Record = serde_json::from_slice(&retained)
            .map_err(|_| Status::internal("decode deleting record"))?;
        assert!(record.lifecycle == Lifecycle::Deleting);
        assert_eq!(record.runtime_identity, created.runtime_identity);
        for _ in 0..3 {
            let error = manager
                .refresh_all()
                .await
                .err()
                .ok_or_else(|| Status::internal("paused cleanup reported success"))?;
            assert_eq!(error.code(), tonic::Code::FailedPrecondition);
            assert_eq!(error.message(), "cleanup refused");
        }
        assert_eq!(host.deletes.load(Ordering::Relaxed), 1);
        assert_eq!(
            std::fs::read(&path).ok().as_deref(),
            Some(retained.as_slice())
        );
        let snapshots = manager.list().await?;
        assert_eq!(snapshots.len(), 1);
        assert!(
            snapshots
                .first()
                .and_then(|sandbox| sandbox.status.as_ref())
                .is_some_and(|status| status.deleting)
        );
        assert_eq!(
            manager
                .delete_workspace("default".into())
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        while let Ok(event) = events.try_recv() {
            if let Ok(event) = event {
                assert!(!matches!(
                    event.payload,
                    Some(watch_sandboxes_event::Payload::Deleted(_))
                ));
            }
        }
        assert!(manager.delete(delete_request("one")).await.is_err());
        assert!(manager.refresh_all().await.is_err());
        assert_eq!(host.deletes.load(Ordering::Relaxed), 2);
        *host.delete_error.lock().await = None;
        assert!(manager.delete(delete_request("one")).await?);
        assert_eq!(host.deletes.load(Ordering::Relaxed), 3);
        assert!(!path.exists());
        assert!(manager.list().await?.is_empty());
        let mut deleted_events = 0;
        while let Ok(event) = events.try_recv() {
            if let Ok(event) = event
                && matches!(
                    event.payload,
                    Some(watch_sandboxes_event::Payload::Deleted(_))
                )
            {
                deleted_events += 1;
            }
        }
        assert_eq!(deleted_events, 1);

        // A new resource using the same logical ID gets its own recovery attempt.
        manager.create(sandbox("one")?).await?;
        *host.delete_error.lock().await = Some(Status::unavailable("helper disconnected"));
        assert!(manager.delete(delete_request("one")).await.is_err());
        *host.delete_error.lock().await = None;
        manager.refresh_all().await?;
        assert_eq!(host.deletes.load(Ordering::Relaxed), 5);
        assert!(!path.exists());
        Ok(())
    }

    #[tokio::test]
    async fn delete_transient_retry_is_bounded_across_clones_and_explicit_failures()
    -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        *host.delete_error.lock().await = Some(Status::unavailable("helper disconnected"));
        assert!(manager.delete(delete_request("one")).await.is_err());
        let cloned_manager = manager.as_ref().clone();
        for _ in 0..3 {
            assert_eq!(
                cloned_manager
                    .refresh_all()
                    .await
                    .err()
                    .map(|error| error.code()),
                Some(tonic::Code::Unavailable)
            );
        }
        assert_eq!(host.deletes.load(Ordering::Relaxed), 2);
        *host.delete_error.lock().await = Some(Status::deadline_exceeded("helper did not reply"));
        assert_eq!(
            manager
                .delete(delete_request("one"))
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::DeadlineExceeded)
        );
        assert_eq!(
            cloned_manager
                .refresh_all()
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::DeadlineExceeded)
        );
        assert_eq!(host.deletes.load(Ordering::Relaxed), 3);
        assert!(directory.path().join("sandbox-one.json").exists());
        *host.delete_error.lock().await = None;
        assert!(manager.delete(delete_request("one")).await?);
        assert_eq!(host.deletes.load(Ordering::Relaxed), 4);
        Ok(())
    }

    #[tokio::test]
    async fn delete_restart_retries_retained_intent_once_and_can_finish() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let path = directory.path().join("sandbox-one.json");
        let retained = {
            let first = manager(directory.path(), Arc::clone(&host)).await?;
            first.create(sandbox("one")?).await?;
            *host.delete_error.lock().await = Some(Status::failed_precondition("cleanup refused"));
            assert!(first.delete(delete_request("one")).await.is_err());
            assert_eq!(host.deletes.load(Ordering::Relaxed), 1);
            std::fs::read(&path).map_err(|_| Status::internal("read deleting record"))?
        };
        {
            let reopened = manager(directory.path(), Arc::clone(&host)).await?;
            for _ in 0..3 {
                assert_eq!(
                    reopened.refresh_all().await.err().map(|error| error.code()),
                    Some(tonic::Code::FailedPrecondition)
                );
            }
            assert_eq!(host.deletes.load(Ordering::Relaxed), 2);
            assert_eq!(
                std::fs::read(&path).ok().as_deref(),
                Some(retained.as_slice())
            );
        }
        *host.delete_error.lock().await = None;
        let reopened = manager(directory.path(), Arc::clone(&host)).await?;
        reopened.refresh_all().await?;
        assert_eq!(host.deletes.load(Ordering::Relaxed), 3);
        assert!(reopened.list().await?.is_empty());
        assert!(!path.exists());
        Ok(())
    }

    #[tokio::test]
    async fn delete_pause_does_not_block_other_reconciliation() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        for id in ["a", "b"] {
            manager.create(sandbox(id)?).await?;
        }
        *host.delete_error.lock().await = Some(Status::failed_precondition("cleanup refused"));
        assert!(manager.delete(delete_request("a")).await.is_err());
        host.fail_stop.store(true, Ordering::Relaxed);
        assert!(
            manager
                .stop(StopSandboxRequest {
                    sandbox_id: "b".into(),
                    name: String::new()
                })
                .await
                .is_err()
        );
        host.fail_stop.store(false, Ordering::Relaxed);
        assert_eq!(
            manager.refresh_all().await.err().map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        assert_eq!(host.deletes.load(Ordering::Relaxed), 1);
        let state = manager.state.lock().await;
        assert!(
            state
                .records
                .get("a")
                .is_some_and(|record| record.lifecycle == Lifecycle::Deleting)
        );
        assert!(
            state
                .records
                .get("b")
                .is_some_and(|record| record.lifecycle == Lifecycle::Stopped)
        );
        Ok(())
    }

    #[tokio::test]
    async fn state_lock_excludes_another_manager_and_state_files_are_private() -> Result<(), Status>
    {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let duplicate = RuntimeManager::open(
            directory.path().to_owned(),
            Arc::clone(&host),
            DriverAdmissionConfig::default(),
        )
        .await;
        assert_eq!(
            duplicate.err().map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        manager.create(sandbox("one")?).await?;
        let metadata = std::fs::metadata(directory.path().join("sandbox-one.json"))
            .map_err(|_| Status::internal("inspect test state"))?;
        assert_eq!(metadata.mode() & 0o777, 0o600);
        Ok(())
    }

    #[tokio::test]
    async fn watch_returns_before_initial_snapshot_exceeds_channel_capacity() -> Result<(), Status>
    {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        // Populate consistent fake platform state without charging this stream
        // regression for hundreds of durable provisioning transactions.
        {
            let mut state = manager.state.lock().await;
            for index in 0..=WATCH_CAPACITY {
                let id = format!("watch-{index}");
                let clean = sanitize(sandbox(&id)?);
                let mut record = Record {
                    version: RECORD_VERSION,
                    sandbox_id: id.clone(),
                    runtime_identity: Uuid::new_v4().to_string(),
                    create_generation: "generation-one".into(),
                    generation: "generation-one".into(),
                    observed_generation: Some("generation-one".into()),
                    used_generations: BTreeSet::from(["generation-one".into()]),
                    launch_epoch: 1,
                    lifecycle: Lifecycle::Running,
                    specification: clean.encode_to_vec(),
                    status: Vec::new(),
                };
                let instance = host
                    .launch(launch_request(&record, authentication("generation-one")?)?)
                    .await?;
                record.status = status(&record, Some(&instance)).encode_to_vec();
                state.records.insert(id, record);
            }
        }
        let mut receiver = tokio::time::timeout(Duration::from_secs(1), manager.watch())
            .await
            .map_err(|_| Status::deadline_exceeded("watch setup blocked on initial snapshot"))??;
        for _ in 0..=WATCH_CAPACITY {
            tokio::time::timeout(Duration::from_secs(1), receiver.recv())
                .await
                .map_err(|_| Status::deadline_exceeded("initial watch event missing"))?
                .ok_or_else(|| Status::internal("watch closed early"))??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn workspace_deletion_waits_for_retained_sandbox_removal() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), host).await?;
        manager.ensure_workspace("default".into()).await?;
        manager.create(sandbox("one")?).await?;
        assert_eq!(
            manager
                .delete_workspace("default".into())
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        assert!(
            manager
                .delete(DeleteSandboxRequest {
                    sandbox_id: "one".into(),
                    name: String::new()
                })
                .await?
        );
        assert!(
            !manager
                .delete(DeleteSandboxRequest {
                    sandbox_id: "one".into(),
                    name: String::new()
                })
                .await?
        );
        manager.delete_workspace("default".into()).await?;
        assert!(!directory.path().join("sandbox-one.json").exists());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_create_cannot_overwrite_newer_identity() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let gate = Arc::new(WriteBarrier {
            entered: tokio::sync::Notify::new(),
            released: std::sync::Mutex::new(false),
            changed: std::sync::Condvar::new(),
        });
        *manager
            .persistence_faults
            .before_rename
            .lock()
            .map_err(|_| Status::internal("test write gate poisoned"))? = Some(Arc::clone(&gate));
        let first_manager = Arc::clone(&manager);
        let first = tokio::spawn(async move { first_manager.create(sandbox("one")?).await });
        if tokio::time::timeout(Duration::from_secs(2), gate.entered.notified())
            .await
            .is_err()
        {
            gate.release()?;
            return Err(Status::deadline_exceeded(
                "first writer did not reach rename barrier",
            ));
        }
        first.abort();
        let cancelled = first.await.is_err();
        let retry_manager = Arc::clone(&manager);
        let retry = tokio::spawn(async move { retry_manager.create(sandbox("one")?).await });
        let completed_while_paused = tokio::time::timeout(Duration::from_millis(30), async {
            while !retry.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        let writes_while_paused = manager.persistence_faults.writes.load(Ordering::SeqCst);
        gate.release()?;
        let result = retry
            .await
            .map_err(|_| Status::internal("retry task failed"))??;
        assert!(cancelled);
        assert!(!completed_while_paused);
        assert_eq!(writes_while_paused, 1);
        assert_eq!(host.provisions.load(Ordering::Relaxed), 1);
        let bytes = std::fs::read(directory.path().join("sandbox-one.json"))
            .map_err(|_| Status::internal("read test record"))?;
        let record: Record =
            serde_json::from_slice(&bytes).map_err(|_| Status::internal("decode test record"))?;
        let instance = host
            .instances
            .lock()
            .await
            .get("one")
            .cloned()
            .ok_or_else(|| Status::internal("test helper resource absent"))?;
        assert_eq!(record.runtime_identity, result.runtime_identity);
        assert_eq!(record.runtime_identity, instance.runtime_identity);
        assert_eq!(record.generation, instance.generation_id);
        Ok(())
    }

    #[tokio::test]
    async fn observation_write_failure_is_retried_before_success() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager
            .persistence_faults
            .fail_running
            .store(2, Ordering::SeqCst);
        assert!(manager.create(sandbox("one")?).await.is_err());
        {
            let state = manager.state.lock().await;
            assert!(
                state
                    .records
                    .get("one")
                    .is_some_and(|record| record.lifecycle == Lifecycle::Provisioning)
            );
        }
        let writes = manager.persistence_faults.writes.load(Ordering::SeqCst);
        assert!(
            manager
                .get(GetSandboxRequest {
                    sandbox_id: "one".into(),
                    name: String::new()
                })
                .await
                .is_err()
        );
        assert!(manager.persistence_faults.writes.load(Ordering::SeqCst) > writes);
        let observed = manager
            .get(GetSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        assert!(observed.status.as_ref().is_some_and(|status| {
            status
                .conditions
                .iter()
                .any(|condition| condition.r#type == "Ready" && condition.status == "True")
        }));
        let bytes = std::fs::read(directory.path().join("sandbox-one.json"))
            .map_err(|_| Status::internal("read test record"))?;
        let record: Record =
            serde_json::from_slice(&bytes).map_err(|_| Status::internal("decode test record"))?;
        assert!(record.lifecycle == Lifecycle::Running);
        assert_eq!(host.provisions.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn unapplied_create_remains_retryable_after_reconciliation() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        host.fail_provision.store(true, Ordering::Relaxed);
        assert!(manager.create(sandbox("one")?).await.is_err());
        manager.refresh_all().await?;
        {
            let state = manager.state.lock().await;
            assert!(
                state
                    .records
                    .get("one")
                    .is_some_and(|record| record.lifecycle == Lifecycle::Provisioning)
            );
        }
        host.fail_provision.store(false, Ordering::Relaxed);
        let result = manager.create(sandbox("one")?).await?;
        assert!(!result.runtime_identity.is_empty());
        assert_eq!(host.provisions.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test]
    async fn adapter_retries_unapplied_start_after_reading_previous_stopped_generation()
    -> Result<(), Status> {
        use crate::compute::AppSandboxComputeDriver;
        use openshell_core::proto::compute::v1::compute_driver_server::ComputeDriver;
        use tonic::Request;
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let initial = manager.create(sandbox("one")?).await?;
        manager
            .stop(StopSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        let adapter =
            AppSandboxComputeDriver::new(Arc::clone(&manager), DriverAdmissionConfig::default())?;
        host.fail_start.store(true, Ordering::Relaxed);
        let first = adapter
            .start_sandbox(Request::new(start_request("generation-two")?))
            .await;
        assert_eq!(
            first.err().map(|error| error.code()),
            Some(tonic::Code::Unavailable)
        );
        host.fail_start.store(false, Ordering::Relaxed);
        let retried = adapter
            .start_sandbox(Request::new(start_request("generation-two")?))
            .await?
            .into_inner();
        assert_eq!(retried.runtime_identity, initial.runtime_identity);
        assert_eq!(host.starts.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test]
    async fn reconciliation_continues_after_unrelated_observation_failure() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        for id in ["a", "b", "c"] {
            manager.create(sandbox(id)?).await?;
        }
        host.fail_stop.store(true, Ordering::Relaxed);
        assert!(
            manager
                .stop(StopSandboxRequest {
                    sandbox_id: "b".into(),
                    name: String::new()
                })
                .await
                .is_err()
        );
        assert!(
            manager
                .delete(DeleteSandboxRequest {
                    sandbox_id: "c".into(),
                    name: String::new()
                })
                .await
                .is_err()
        );
        host.fail_stop.store(false, Ordering::Relaxed);
        host.fail_inspect.lock().await.insert("a".into());
        assert_eq!(
            manager.refresh_all().await.err().map(|error| error.code()),
            Some(tonic::Code::Unavailable)
        );
        let state = manager.state.lock().await;
        assert!(
            state
                .records
                .get("b")
                .is_some_and(|record| record.lifecycle == Lifecycle::Stopped)
        );
        assert!(!state.records.contains_key("c"));
        assert!(state.records.contains_key("a"));
        Ok(())
    }

    #[tokio::test]
    async fn supervisor_exit_without_stop_is_terminal_and_start_recovers() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        if let Some(instance) = host.instances.lock().await.get_mut("one") {
            instance.running = false;
            instance.attached = false;
            instance.pid = 0;
        }
        manager.refresh_all().await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Failed));
        let observed = manager
            .get(GetSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        assert_eq!(ready_reason(&observed), Some("SupervisorExited"));
        // Suspended=True would make the gateway report Stopped instead of Error.
        assert!(observed.status.as_ref().is_some_and(|status| {
            !status
                .conditions
                .iter()
                .any(|condition| condition.r#type == "Suspended")
        }));
        assert_eq!(
            manager
                .start(start_request("generation-one")?)
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        manager
            .start(start_request_at("generation-one", 2)?)
            .await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Running));
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);

        if let Some(instance) = host.instances.lock().await.get_mut("one") {
            instance.running = false;
        }
        manager.refresh_all().await?;
        manager
            .start(start_request_at("generation-two", 3)?)
            .await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Running));
        Ok(())
    }

    #[tokio::test]
    async fn attached_supervisor_exit_is_a_recoverable_stop() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        if let Some(instance) = host.instances.lock().await.get_mut("one") {
            instance.running = false;
            instance.pid = 0;
        }
        manager.refresh_all().await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Stopped));
        manager
            .start(start_request_at("generation-one", 2)?)
            .await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Running));
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_provision_reports_a_preattach_exit_as_failed() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        host.fail_provision.store(true, Ordering::Relaxed);
        assert!(manager.create(sandbox("one")?).await.is_err());
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Provisioning));
        // The helper finished the launch the driver lost, and the supervisor
        // then exited before attaching.
        let request = {
            let state = manager.state.lock().await;
            let record = state
                .records
                .get("one")
                .ok_or_else(|| Status::internal("record is missing"))?;
            launch_request(record, authentication("generation-one")?)?
        };
        host.exit_on_launch.store(true, Ordering::Relaxed);
        host.launch(request).await?;
        manager.refresh_all().await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Failed));
        Ok(())
    }

    #[tokio::test]
    async fn launch_that_returns_an_exited_supervisor_is_terminal() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        host.exit_on_launch.store(true, Ordering::Relaxed);
        let launched = manager.create(sandbox("one")?).await?;
        assert_eq!(ready_reason(&launched.sandbox), Some("SupervisorExited"));
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Failed));
        Ok(())
    }

    #[tokio::test]
    async fn launch_that_returns_an_attached_exited_supervisor_is_a_stop() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        host.exit_on_launch.store(true, Ordering::Relaxed);
        host.attach_before_exit.store(true, Ordering::Relaxed);
        manager.create(sandbox("one")?).await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Stopped));
        Ok(())
    }

    #[tokio::test]
    async fn pending_start_retries_only_with_its_own_epoch() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        manager
            .stop(StopSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        host.fail_start.store(true, Ordering::Relaxed);
        assert!(
            manager
                .start(start_request_at("generation-one", 3)?)
                .await
                .is_err()
        );
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Starting));
        host.fail_start.store(false, Ordering::Relaxed);
        for epoch in [2, 4] {
            assert_eq!(
                manager
                    .start(start_request_at("generation-one", epoch)?)
                    .await
                    .err()
                    .map(|error| error.code()),
                Some(tonic::Code::FailedPrecondition)
            );
        }
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);
        manager
            .start(start_request_at("generation-one", 3)?)
            .await?;
        assert_eq!(host.starts.load(Ordering::Relaxed), 2);
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Running));
        Ok(())
    }

    #[tokio::test]
    async fn start_that_fails_after_consuming_its_generation_is_a_failure() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        let stop = || StopSandboxRequest {
            sandbox_id: "one".into(),
            name: String::new(),
        };
        manager.stop(stop()).await?;
        host.fail_start_after_generation
            .store(true, Ordering::Relaxed);
        assert!(
            manager
                .start(start_request_at("generation-two", 2)?)
                .await
                .is_err()
        );
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Starting));
        // The gateway reads the outcome with Get. Stopped would make it restore
        // the identity of epoch 1 and mint epoch 2 again, which is refused.
        let observed = manager
            .get(GetSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Failed));
        assert!(observed.status.is_some_and(|status| {
            status
                .conditions
                .iter()
                .any(|condition| condition.reason == "SupervisorExited")
        }));
        // The gateway keeps the rotated identity for an Error, so a stop and
        // the next start carry a newer epoch and a new generation.
        host.fail_start_after_generation
            .store(false, Ordering::Relaxed);
        manager.stop(stop()).await?;
        manager
            .start(start_request_at("generation-three", 3)?)
            .await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Running));
        Ok(())
    }

    #[tokio::test]
    async fn newer_epoch_relaunches_a_running_supervisor_with_new_credentials() -> Result<(), Status>
    {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let created = manager.create(sandbox("one")?).await?;
        // Gateway recovery repeats the persisted epoch: a replay.
        manager
            .start(start_request_at("generation-one", 1)?)
            .await?;
        assert_eq!(host.stops.load(Ordering::Relaxed), 0);
        assert_eq!(host.starts.load(Ordering::Relaxed), 0);

        // A start from Completed: the supervisor still runs and the gateway
        // has rotated to epoch 2. The old supervisor must not survive it.
        let started = manager
            .start(start_request_at("generation-one", 2)?)
            .await?;
        assert_eq!(started.runtime_identity, created.runtime_identity);
        assert_eq!(host.stops.load(Ordering::Relaxed), 1);
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);
        {
            let state = manager.state.lock().await;
            let record = state
                .records
                .get("one")
                .ok_or_else(|| Status::internal("record is missing"))?;
            assert!(record.lifecycle == Lifecycle::Running);
            assert_eq!(record.launch_epoch, 2);
        }

        // Retries of that start, and older epochs, replay without stopping.
        for epoch in [2, 1] {
            manager
                .start(start_request_at("generation-one", epoch)?)
                .await?;
        }
        assert_eq!(host.stops.load(Ordering::Relaxed), 1);
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn new_generation_replaces_a_completed_sandbox_supervisor() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        // A stale epoch never stops the running supervisor.
        assert_eq!(
            manager
                .start(start_request_at("generation-two", 1)?)
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        assert_eq!(host.stops.load(Ordering::Relaxed), 0);

        // The gateway starts a Completed sandbox with a new generation and a
        // rotated epoch, without stopping it first.
        manager
            .start(start_request_at("generation-three", 2)?)
            .await?;
        assert_eq!(host.stops.load(Ordering::Relaxed), 1);
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);
        {
            let state = manager.state.lock().await;
            let record = state
                .records
                .get("one")
                .ok_or_else(|| Status::internal("record is missing"))?;
            assert!(record.lifecycle == Lifecycle::Running);
            assert_eq!(record.generation, "generation-three");
            assert_eq!(record.launch_epoch, 2);
        }
        manager
            .start(start_request_at("generation-three", 2)?)
            .await?;
        assert_eq!(host.stops.load(Ordering::Relaxed), 1);
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_relaunch_stop_is_finished_and_retried() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        host.fail_stop.store(true, Ordering::Relaxed);
        assert!(
            manager
                .start(start_request_at("generation-one", 2)?)
                .await
                .is_err()
        );
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Stopping));
        assert_eq!(host.starts.load(Ordering::Relaxed), 0);

        host.fail_stop.store(false, Ordering::Relaxed);
        manager.refresh_all().await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Stopped));
        manager
            .start(start_request_at("generation-one", 2)?)
            .await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Running));
        assert_eq!(host.starts.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn running_record_without_an_epoch_keeps_replaying() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        if let Some(record) = manager.state.lock().await.records.get_mut("one") {
            record.launch_epoch = 0;
        }
        manager
            .start(start_request_at("generation-one", 2)?)
            .await?;
        assert!(lifecycle(&manager, "one").await == Some(Lifecycle::Running));
        assert_eq!(host.stops.load(Ordering::Relaxed), 0);
        assert_eq!(host.starts.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn delete_retries_until_an_unreachable_helper_serves() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        // The 2026-10-13 failure: the helper was not serving, so every request
        // failed to connect, and a paused deletion replayed that error forever.
        *host.delete_error.lock().await = Some(Status::unavailable("connect root helper"));
        host.fail_inspect.lock().await.insert("one".into());
        assert!(manager.delete(delete_request("one")).await.is_err());
        for _ in 0..3 {
            assert_eq!(
                manager.refresh_all().await.err().map(|error| error.code()),
                Some(tonic::Code::Unavailable)
            );
        }
        assert_eq!(host.deletes.load(Ordering::Relaxed), 4);
        *host.delete_error.lock().await = None;
        host.fail_inspect.lock().await.clear();
        manager.refresh_all().await?;
        assert_eq!(host.deletes.load(Ordering::Relaxed), 5);
        assert!(!directory.path().join("sandbox-one.json").exists());
        assert!(manager.list().await?.is_empty());
        Ok(())
    }

    fn rewrite_record(
        path: &Path,
        change: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) -> Result<(), Status> {
        let bytes = std::fs::read(path).map_err(|_| Status::internal("read test record"))?;
        let mut value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| Status::internal("decode test record"))?;
        change(
            value
                .as_object_mut()
                .ok_or_else(|| Status::internal("test record is not an object"))?,
        );
        let bytes = serde_json::to_vec(&value).map_err(|_| Status::internal("encode record"))?;
        atomic_write(path, &bytes)
    }

    #[tokio::test]
    async fn record_versions_load_older_and_name_the_file_on_failure() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let path = directory.path().join("sandbox-one.json");
        manager(directory.path(), Arc::clone(&host))
            .await?
            .create(sandbox("one")?)
            .await?;
        rewrite_record(&path, |record| {
            record.insert("version".into(), 1.into());
            record.remove("launch_epoch");
        })?;
        {
            let reopened = manager(directory.path(), Arc::clone(&host)).await?;
            let state = reopened.state.lock().await;
            let record = state
                .records
                .get("one")
                .ok_or_else(|| Status::internal("version 1 record not loaded"))?;
            assert_eq!(record.version, RECORD_VERSION);
            assert_eq!(record.launch_epoch, 0);
        }
        rewrite_record(&path, |record| {
            record.insert("version".into(), 3.into());
            record.insert("added_in_v3".into(), true.into());
        })?;
        let newer = manager(directory.path(), Arc::clone(&host))
            .await
            .err()
            .ok_or_else(|| Status::internal("newer record format loaded"))?;
        assert_eq!(newer.code(), tonic::Code::DataLoss);
        assert!(newer.message().contains(&path.display().to_string()));
        assert!(newer.message().contains("format v3"));
        rewrite_record(&path, |record| {
            record.insert("version".into(), 2.into());
        })?;
        let malformed = manager(directory.path(), Arc::clone(&host))
            .await
            .err()
            .ok_or_else(|| Status::internal("record with unknown field loaded"))?;
        assert!(malformed.message().contains(&path.display().to_string()));
        assert!(malformed.message().contains("added_in_v3"));
        Ok(())
    }

    fn named(id: &str, name: &str) -> Result<DriverSandbox, Status> {
        let mut sandbox = sandbox(id)?;
        sandbox.name = name.into();
        Ok(sandbox)
    }

    async fn within<T>(
        what: &'static str,
        future: impl Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        tokio::time::timeout(Duration::from_secs(2), future)
            .await
            .map_err(|_| Status::deadline_exceeded(what))?
    }

    async fn joined<T>(task: tokio::task::JoinHandle<Result<T, Status>>) -> Result<T, Status> {
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .map_err(|_| Status::deadline_exceeded("operation did not finish"))?
            .map_err(|_| Status::internal("operation task failed"))?
    }

    #[tokio::test]
    async fn concurrent_creates_of_different_sandboxes_overlap() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let gates = [host.gate_provision("a")?, host.gate_provision("b")?];
        let tasks = ["a", "b"].map(|id| {
            let manager = Arc::clone(&manager);
            tokio::spawn(async move { manager.create(sandbox(id)?).await })
        });
        // Both provisions are inside the helper at the same time; the first
        // no longer holds a lock that the second needs.
        for gate in &gates {
            gate.wait_entered().await?;
        }
        assert_eq!(host.most_active_provisions.load(Ordering::SeqCst), 2);
        for gate in &gates {
            gate.release();
        }
        let [a, b] = tasks;
        let (a, b) = (joined(a).await?, joined(b).await?);
        assert_ne!(a.runtime_identity, b.runtime_identity);
        assert!(lifecycle(&manager, "a").await == Some(Lifecycle::Running));
        assert!(lifecycle(&manager, "b").await == Some(Lifecycle::Running));
        Ok(())
    }

    #[tokio::test]
    async fn same_name_concurrent_creates_still_conflict() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let gate = host.gate_provision("a")?;
        let first_manager = Arc::clone(&manager);
        let first = tokio::spawn(async move { first_manager.create(named("a", "shared")?).await });
        gate.wait_entered().await?;
        // The pending record already holds the name: the duplicate fails at
        // once instead of waiting for, or racing, the first provision.
        let duplicate = within("duplicate create blocked", async {
            Ok(manager.create(named("b", "shared")?).await)
        })
        .await?;
        assert_eq!(
            duplicate.err().map(|error| error.code()),
            Some(tonic::Code::AlreadyExists)
        );
        // A different create request reusing the pending ID also conflicts.
        let mut other = named("a", "shared")?;
        if let Some(spec) = other.spec.as_mut() {
            spec.command = vec!["/bin/echo".into()];
        }
        let reused = within("conflicting id blocked", async {
            Ok(manager.create(other).await)
        })
        .await?;
        assert_eq!(
            reused.err().map(|error| error.code()),
            Some(tonic::Code::AlreadyExists)
        );
        gate.release();
        joined(first).await?;
        assert_eq!(host.provisions.load(Ordering::Relaxed), 1);
        assert!(!directory.path().join("sandbox-b.json").exists());
        Ok(())
    }

    #[tokio::test]
    async fn retried_create_waits_for_the_pending_one_and_does_not_provision_again()
    -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let gate = host.gate_provision("one")?;
        let first_manager = Arc::clone(&manager);
        let first = tokio::spawn(async move { first_manager.create(sandbox("one")?).await });
        gate.wait_entered().await?;
        let retry_manager = Arc::clone(&manager);
        let retry = tokio::spawn(async move { retry_manager.create(sandbox("one")?).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!retry.is_finished());
        gate.release();
        let (first, retry) = (joined(first).await?, joined(retry).await?);
        assert_eq!(first.runtime_identity, retry.runtime_identity);
        assert_eq!(host.provisions.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn get_list_and_watch_do_not_wait_for_a_slow_provision() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("ready")?).await?;
        let gate = host.gate_provision("slow")?;
        let creating_manager = Arc::clone(&manager);
        let creating = tokio::spawn(async move { creating_manager.create(sandbox("slow")?).await });
        gate.wait_entered().await?;
        let pending = within(
            "get blocked behind provision",
            manager.get(GetSandboxRequest {
                sandbox_id: "slow".into(),
                name: String::new(),
            }),
        )
        .await?;
        assert_eq!(ready_reason(&pending), Some("ContainerStarting"));
        let listed = within("list blocked behind provision", manager.list()).await?;
        assert_eq!(listed.len(), 2);
        let mut watch = within("watch blocked behind provision", manager.watch()).await?;
        for _ in 0..2 {
            within("initial watch event missing", async {
                watch
                    .recv()
                    .await
                    .ok_or_else(|| Status::internal("watch closed"))?
            })
            .await?;
        }
        // Reconciliation also passes over the busy sandbox.
        within("reconciliation blocked", manager.refresh_all()).await?;
        // Other sandboxes still change while the create is pending.
        within(
            "stop blocked behind provision",
            manager.stop(StopSandboxRequest {
                sandbox_id: "ready".into(),
                name: String::new(),
            }),
        )
        .await?;
        gate.release();
        joined(creating).await?;
        // The finished create reaches an existing watcher.
        let running = within("create result not published", async {
            loop {
                let event = watch
                    .recv()
                    .await
                    .ok_or_else(|| Status::internal("watch closed"))??;
                if let Some(watch_sandboxes_event::Payload::Sandbox(event)) = event.payload
                    && let Some(sandbox) = event.sandbox
                    && sandbox.id == "slow"
                    && ready_reason(&sandbox) != Some("ContainerStarting")
                {
                    return Ok(sandbox);
                }
            }
        })
        .await?;
        assert!(running.status.as_ref().is_some_and(|status| {
            status
                .conditions
                .iter()
                .any(|condition| condition.r#type == "Ready" && condition.status == "True")
        }));
        Ok(())
    }

    #[tokio::test]
    async fn delete_during_create_waits_for_the_launch_and_then_deletes() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let gate = host.gate_provision("one")?;
        let creating_manager = Arc::clone(&manager);
        let creating = tokio::spawn(async move { creating_manager.create(sandbox("one")?).await });
        gate.wait_entered().await?;
        let deleting_manager = Arc::clone(&manager);
        let deleting = tokio::spawn(async move {
            deleting_manager
                .delete(DeleteSandboxRequest {
                    sandbox_id: String::new(),
                    name: "one".into(),
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!deleting.is_finished());
        assert_eq!(host.deletes.load(Ordering::Relaxed), 0);
        gate.release();
        joined(creating).await?;
        assert!(joined(deleting).await?);
        assert_eq!(host.deletes.load(Ordering::Relaxed), 1);
        assert!(lifecycle(&manager, "one").await.is_none());
        assert!(!directory.path().join("sandbox-one.json").exists());
        // The name is free again once the record is gone.
        manager.create(named("two", "one")?).await?;
        Ok(())
    }

    #[tokio::test]
    async fn background_delete_returns_after_stop_and_keeps_the_name_until_cleanup()
    -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = background_manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        let mut events = manager.events.subscribe();
        let gate = host.gate_delete("one")?;
        let deleted = within(
            "delete waited for account removal",
            manager.delete(delete_request("one")),
        )
        .await?;
        assert!(deleted);
        // Processes were stopped before Delete returned.
        assert_eq!(host.stops.load(Ordering::Relaxed), 1);
        assert!(
            host.instances
                .lock()
                .await
                .get("one")
                .is_some_and(|instance| !instance.running)
        );
        gate.wait_entered().await?;
        // While cleanup runs, the sandbox stays listed as deleting, its name
        // stays reserved, and reconciliation does not start a second delete.
        let listed = manager.list().await?;
        assert!(
            listed
                .first()
                .and_then(|sandbox| sandbox.status.as_ref())
                .is_some_and(|status| status.deleting)
        );
        assert_eq!(
            manager
                .create(named("two", "one")?)
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::AlreadyExists)
        );
        manager.refresh_all().await?;
        assert_eq!(host.deletes.load(Ordering::Relaxed), 1);
        assert!(directory.path().join("sandbox-one.json").exists());
        gate.release();
        within("deleted event missing", async {
            loop {
                match events.recv().await {
                    Ok(Ok(WatchSandboxesEvent {
                        payload: Some(watch_sandboxes_event::Payload::Deleted(event)),
                    })) if event.sandbox_id == "one" => return Ok(()),
                    Ok(_) => {}
                    Err(_) => return Err(Status::internal("event stream ended")),
                }
            }
        })
        .await?;
        assert!(!directory.path().join("sandbox-one.json").exists());
        assert!(manager.list().await?.is_empty());
        manager.create(named("two", "one")?).await?;
        Ok(())
    }

    fn cleanup_condition(sandbox: &DriverSandbox) -> Option<&DriverCondition> {
        sandbox
            .status
            .as_ref()?
            .conditions
            .iter()
            .find(|condition| condition.r#type == "CleanupFailed")
    }

    async fn cleanup_attempts(manager: &RuntimeManager<FakeHost>, id: &str) -> Option<u32> {
        manager
            .state
            .lock()
            .await
            .cleanup_failures
            .get(id)
            .map(|failure| failure.attempts)
    }

    #[tokio::test]
    async fn background_delete_failure_is_reported_and_retried_with_backoff() -> Result<(), Status>
    {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = background_manager_retrying_after(
            directory.path(),
            Arc::clone(&host),
            Duration::from_millis(300),
        )
        .await?;
        manager.create(sandbox("one")?).await?;
        let mut events = manager.events.subscribe();
        *host.delete_error.lock().await = Some(Status::failed_precondition("cleanup refused"));
        assert!(manager.delete(delete_request("one")).await?);
        within("background cleanup failure not recorded", async {
            while cleanup_attempts(&manager, "one").await != Some(1) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Ok(())
        })
        .await?;
        // Not paused: the failure is on the sandbox's status, and the name
        // and record stay reserved while Deleting.
        assert!(manager.state.lock().await.paused_deletions.is_empty());
        let reported = manager
            .get(GetSandboxRequest {
                sandbox_id: "one".into(),
                name: String::new(),
            })
            .await?;
        assert!(
            reported
                .status
                .as_ref()
                .is_some_and(|status| status.deleting)
        );
        let condition = cleanup_condition(&reported)
            .ok_or_else(|| Status::internal("cleanup failure not reported"))?;
        assert_eq!(condition.status, "True");
        assert!(condition.message.contains("cleanup refused"));
        assert!(condition.message.contains("1 time(s)"));
        assert!(
            manager
                .list()
                .await?
                .first()
                .and_then(cleanup_condition)
                .is_some()
        );
        // Watchers got the failure, as a snapshot and as a platform warning.
        let (mut snapshot, mut warning) = (false, false);
        while let Ok(event) = events.try_recv() {
            match event.ok().and_then(|event| event.payload) {
                Some(watch_sandboxes_event::Payload::Sandbox(event)) => {
                    snapshot |= event.sandbox.as_ref().and_then(cleanup_condition).is_some();
                }
                Some(watch_sandboxes_event::Payload::PlatformEvent(event)) => {
                    warning |= event.sandbox_id == "one"
                        && event
                            .event
                            .is_some_and(|event| event.reason == "CleanupFailed");
                }
                _ => {}
            }
        }
        assert!(snapshot && warning);
        // Before the backoff elapses the poll leaves it alone, without error.
        manager.refresh_all().await?;
        assert_eq!(host.deletes.load(Ordering::Relaxed), 1);
        assert_eq!(
            manager
                .create(named("two", "one")?)
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::AlreadyExists)
        );
        // After it (300 ms), the poll retries; a second failure doubles the
        // backoff to 600 ms.
        tokio::time::sleep(Duration::from_millis(350)).await;
        manager.refresh_all().await?;
        assert_eq!(host.deletes.load(Ordering::Relaxed), 2);
        assert_eq!(cleanup_attempts(&manager, "one").await, Some(2));
        tokio::time::sleep(Duration::from_millis(300)).await;
        manager.refresh_all().await?;
        assert_eq!(host.deletes.load(Ordering::Relaxed), 2);
        // Once the cause is fixed, the next retry finishes the delete.
        *host.delete_error.lock().await = None;
        tokio::time::sleep(Duration::from_millis(350)).await;
        manager.refresh_all().await?;
        assert_eq!(host.deletes.load(Ordering::Relaxed), 3);
        assert!(lifecycle(&manager, "one").await.is_none());
        assert!(!directory.path().join("sandbox-one.json").exists());
        assert!(manager.state.lock().await.cleanup_failures.is_empty());
        manager.create(named("two", "one")?).await?;
        Ok(())
    }

    #[tokio::test]
    async fn background_delete_failure_of_stop_is_reported_to_the_caller() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = background_manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("two")?).await?;
        host.fail_stop.store(true, Ordering::Relaxed);
        // The synchronous fallback's helper Delete fails the same way, and
        // that error reaches the caller before anything returns.
        assert_eq!(
            manager
                .delete(delete_request("two"))
                .await
                .err()
                .map(|error| error.code()),
            Some(tonic::Code::Unavailable)
        );
        assert_eq!(host.deletes.load(Ordering::Relaxed), 1);
        assert!(lifecycle(&manager, "two").await == Some(Lifecycle::Deleting));
        Ok(())
    }

    #[tokio::test]
    async fn background_delete_recovers_an_already_removed_account_through_helper_delete()
    -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = background_manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        // The account is already gone: helper Stop fails with
        // FailedPrecondition and only helper Delete can retire the lease.
        host.account_removed.store(true, Ordering::Relaxed);
        assert!(manager.delete(delete_request("one")).await?);
        assert_eq!(host.stops.load(Ordering::Relaxed), 1);
        assert_eq!(host.deletes.load(Ordering::Relaxed), 1);
        assert!(lifecycle(&manager, "one").await.is_none());
        assert!(!directory.path().join("sandbox-one.json").exists());
        let state = manager.state.lock().await;
        assert!(state.paused_deletions.is_empty() && state.cleanup_failures.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn watch_does_not_hold_other_sandboxes_while_it_inspects_one() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        for id in ["a", "b"] {
            manager.create(sandbox(id)?).await?;
        }
        let gate = host.gate_inspect("a")?;
        let watching_manager = Arc::clone(&manager);
        let watching = tokio::spawn(async move { watching_manager.watch().await });
        gate.wait_entered().await?;
        host.ungate_inspect("a")?;
        // The watch is inside a's inspection. A stop of b doesn't wait for it.
        within(
            "stop waited for another sandbox's watch inspection",
            manager.stop(StopSandboxRequest {
                sandbox_id: "b".into(),
                name: String::new(),
            }),
        )
        .await?;
        gate.release();
        let mut watch = joined(watching).await?;
        // b's reports never go back once its stop has been seen.
        let mut stopped = false;
        within("b's stop never reached the watch", async {
            loop {
                let event = watch
                    .recv()
                    .await
                    .ok_or_else(|| Status::internal("watch closed"))??;
                if let Some(watch_sandboxes_event::Payload::Sandbox(event)) = event.payload
                    && let Some(sandbox) = event.sandbox
                    && sandbox.id == "b"
                {
                    let reason = ready_reason(&sandbox);
                    if stopped {
                        assert_ne!(reason, Some("Running"));
                    }
                    if reason == Some("ContainerStopped") {
                        stopped = true;
                        return Ok(());
                    }
                }
            }
        })
        .await?;
        assert!(stopped);
        Ok(())
    }

    /// Releases a write barrier when dropped, so a failed assertion cannot
    /// leave a blocked writer that keeps the test runtime from shutting down.
    struct ReleaseOnDrop(Arc<WriteBarrier>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let _ = self.0.release();
        }
    }

    #[tokio::test]
    async fn create_persists_without_holding_the_state_lock() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let barrier = Arc::new(WriteBarrier {
            entered: tokio::sync::Notify::new(),
            released: std::sync::Mutex::new(false),
            changed: std::sync::Condvar::new(),
        });
        *manager
            .persistence_faults
            .before_rename
            .lock()
            .map_err(|_| Status::internal("test write gate poisoned"))? =
            Some(Arc::clone(&barrier));
        let _release = ReleaseOnDrop(Arc::clone(&barrier));
        let entered = barrier.entered.notified();
        let creating_manager = Arc::clone(&manager);
        let creating = tokio::spawn(async move { creating_manager.create(named("a", "a")?).await });
        within("create never reached its persist", async {
            entered.await;
            Ok(())
        })
        .await?;
        // a's record is reserved, not durable: reads skip it, and other
        // creates and reads don't wait for its fsync.
        assert!(
            within("list waited for a persist", manager.list())
                .await?
                .is_empty()
        );
        assert_eq!(
            within(
                "get waited for a persist",
                manager.get(GetSandboxRequest {
                    sandbox_id: "a".into(),
                    name: String::new(),
                }),
            )
            .await
            .err()
            .map(|error| error.code()),
            Some(tonic::Code::NotFound)
        );
        // A create of the same name, and a deletion of the workspace, wait
        // for the reservation to settle.
        let duplicate_manager = Arc::clone(&manager);
        let duplicate =
            tokio::spawn(async move { duplicate_manager.create(named("c", "a")?).await });
        let workspace_manager = Arc::clone(&manager);
        let workspace =
            tokio::spawn(async move { workspace_manager.delete_workspace("default".into()).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let waited = !duplicate.is_finished() && !workspace.is_finished();
        // A create of another name doesn't wait for a's fsync.
        let other = within("create waited for another persist", async {
            Ok(manager.create(named("b", "b")?).await)
        })
        .await;
        barrier.release()?;
        assert!(waited);
        other??;
        joined(creating).await?;
        assert_eq!(
            joined(duplicate).await.err().map(|error| error.code()),
            Some(tonic::Code::AlreadyExists)
        );
        assert_eq!(
            joined(workspace).await.err().map(|error| error.code()),
            Some(tonic::Code::FailedPrecondition)
        );
        assert_eq!(manager.list().await?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn a_reservation_that_fails_to_persist_releases_its_name() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        let barrier = Arc::new(WriteBarrier {
            entered: tokio::sync::Notify::new(),
            released: std::sync::Mutex::new(false),
            changed: std::sync::Condvar::new(),
        });
        *manager
            .persistence_faults
            .before_rename
            .lock()
            .map_err(|_| Status::internal("test write gate poisoned"))? =
            Some(Arc::clone(&barrier));
        let _release = ReleaseOnDrop(Arc::clone(&barrier));
        manager
            .persistence_faults
            .fail_any
            .store(1, Ordering::SeqCst);
        let entered = barrier.entered.notified();
        let creating_manager = Arc::clone(&manager);
        let creating = tokio::spawn(async move { creating_manager.create(named("a", "a")?).await });
        within("create never reached its persist", async {
            entered.await;
            Ok(())
        })
        .await?;
        let duplicate_manager = Arc::clone(&manager);
        let duplicate =
            tokio::spawn(async move { duplicate_manager.create(named("c", "a")?).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!duplicate.is_finished());
        barrier.release()?;
        // The failed reservation leaves nothing behind and was never
        // provisioned; the waiting create gets the name, as it would have
        // after waiting for the global lock.
        assert_eq!(
            joined(creating).await.err().map(|error| error.code()),
            Some(tonic::Code::Unavailable)
        );
        joined(duplicate).await?;
        assert!(!directory.path().join("sandbox-a.json").exists());
        assert!(lifecycle(&manager, "a").await.is_none());
        assert_eq!(host.provisions.load(Ordering::Relaxed), 1);
        assert!(lifecycle(&manager, "c").await == Some(Lifecycle::Running));
        Ok(())
    }

    #[tokio::test]
    async fn an_operation_waiting_on_a_deleted_sandbox_resolves_it_again() -> Result<(), Status> {
        let directory = temporary()?;
        let host = Arc::new(FakeHost::default());
        let manager = manager(directory.path(), Arc::clone(&host)).await?;
        manager.create(sandbox("one")?).await?;
        let gate = host.gate_delete("one")?;
        let deleting_manager = Arc::clone(&manager);
        let deleting =
            tokio::spawn(async move { deleting_manager.delete(delete_request("one")).await });
        gate.wait_entered().await?;
        let stopping_manager = Arc::clone(&manager);
        let stopping = tokio::spawn(async move {
            stopping_manager
                .stop(StopSandboxRequest {
                    sandbox_id: "one".into(),
                    name: String::new(),
                })
                .await
        });
        let second_manager = Arc::clone(&manager);
        let second_delete =
            tokio::spawn(async move { second_manager.delete(delete_request("one")).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!stopping.is_finished() && !second_delete.is_finished());
        gate.release();
        assert!(joined(deleting).await?);
        // Both waiters find the sandbox gone, as when they queued on one lock.
        joined(stopping).await?;
        assert!(!joined(second_delete).await?);
        assert_eq!(host.deletes.load(Ordering::Relaxed), 1);
        assert!(manager.state.lock().await.operations.is_empty());
        Ok(())
    }
}
