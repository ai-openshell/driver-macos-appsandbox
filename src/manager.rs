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
    time::Duration,
};

use openshell_core::{
    jwt::SandboxLaunchAuthentication,
    proto::compute::v1::{
        DeleteSandboxRequest, DriverCondition, DriverSandbox, DriverSandboxStatus,
        GetSandboxRequest, StartSandboxRequest, StopSandboxRequest, WatchSandboxesDeletedEvent,
        WatchSandboxesEvent, WatchSandboxesSandboxEvent, watch_sandboxes_event,
    },
    resource_admission::{
        CONFIG_USED_LABEL, DriverAdmissionConfig, check_config_provenance,
        check_sandbox_driver_config,
    },
};
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, broadcast, mpsc};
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
    // OpenShell v0.1.3 keeps the runtime generation across stop and start and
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
}

/// Runtime manager backed by a privileged host helper and private state files.
///
/// Lifecycle operations share one asynchronous lock. It covers state writes
/// and helper calls so an admission check cannot race a local stop or delete.
/// The helper separately serializes account ownership and process creation.
pub struct RuntimeManager<H> {
    host: Arc<H>,
    admission: DriverAdmissionConfig,
    directory: PathBuf,
    state: Arc<Mutex<State>>,
    events: broadcast::Sender<Result<WatchSandboxesEvent, Status>>,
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
            })),
            events,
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
            let mut interval = tokio::time::interval(POLL_INTERVAL);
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
        // The operation task owns the lifecycle guard and cannot be cancelled
        // by the RPC caller. Retain the file lock in the writer too, so manager
        // teardown cannot admit another process before this rename completes.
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

    fn publish(&self, record: &Record) -> Result<(), Status> {
        let _ = self.events.send(Ok(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Sandbox(
                WatchSandboxesSandboxEvent {
                    sandbox: Some(record.snapshot()?),
                },
            )),
        }));
        Ok(())
    }

    async fn update_observation(&self, record: &mut Record) -> Result<(), Status> {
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
                    // is a stop that `start` recovers. Starting may still show
                    // the previous run, so it is not judged here.
                    (Lifecycle::Running | Lifecycle::Provisioning, false) if !instance.attached => {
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
            self.commit(record, candidate).await?;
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

    async fn commit(&self, record: &mut Record, candidate: Record) -> Result<(), Status> {
        self.persist(&candidate).await?;
        *record = candidate;
        self.publish(record)
    }

    async fn refresh_all(&self) -> Result<(), Status> {
        let mut state = self.state.lock().await;
        let ids: Vec<_> = state.records.keys().cloned().collect();
        let mut first_error = None;
        for id in ids {
            if let Err(error) = self.refresh_one(&mut state, &id).await {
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

    async fn refresh_one(&self, state: &mut State, id: &str) -> Result<(), Status> {
        let record = state
            .records
            .get_mut(id)
            .ok_or_else(|| Status::internal("retained sandbox missing"))?;
        if record.lifecycle == Lifecycle::Deleting {
            if let Some(error) = state.paused_deletions.get(id) {
                return Err(error.clone());
            }
            // A failed automatic attempt may already have mutated the host.
            // Retain its error so polling cannot repeat those mutations, even
            // when cleanup succeeded but durable record removal failed.
            let target = record.target();
            let result = match self.persist(record).await {
                Ok(()) => self.complete_delete(state, id).await,
                Err(error) => Err(error),
            };
            if let Err(error) = &result
                && !self.helper_unreachable(error, target).await
            {
                state.paused_deletions.insert(id.into(), error.clone());
            }
            return result;
        }
        if record.lifecycle == Lifecycle::Stopping {
            self.complete_stop(record).await?;
        }
        self.update_observation(record).await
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

    async fn complete_delete(&self, state: &mut State, id: &str) -> Result<(), Status> {
        let record = state
            .records
            .get(id)
            .ok_or_else(|| Status::internal("retained sandbox missing"))?;
        self.host.delete(record.target()).await?;
        let path = self.record_path(id);
        tokio::task::spawn_blocking(move || remove_durable(&path))
            .await
            .map_err(|_| Status::internal("state removal task failed"))??;
        state.records.remove(id);
        state.paused_deletions.remove(id);
        let _ = self.events.send(Ok(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Deleted(
                WatchSandboxesDeletedEvent {
                    sandbox_id: id.into(),
                },
            )),
        }));
        Ok(())
    }

    async fn complete_stop(&self, record: &mut Record) -> Result<(), Status> {
        self.persist(record).await?;
        self.host.stop(record.target()).await?;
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
        self.commit(record, candidate).await
    }

    async fn finish_launch(
        &self,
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
        self.commit(record, candidate).await?;
        record.launch_result()
    }
}

impl<H: HostRuntime + 'static> RuntimeManager<H> {
    async fn validate_inner(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        check_sandbox_driver_config(self.admission.allow_driver_config, sandbox)?;
        validate_specification(sandbox)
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
        let mut state = self.state.lock().await;
        if let Some(record) = state.records.get_mut(&clean.id) {
            if record.specification()? != clean || record.create_generation != generation {
                return Err(Status::already_exists(
                    "sandbox id belongs to another create request",
                ));
            }
            if record.lifecycle == Lifecycle::Provisioning {
                self.persist(record).await?;
                let instance = self
                    .host
                    .provision(launch_request(record, credentials)?)
                    .await?;
                return self.finish_launch(record, instance).await;
            }
            if record.lifecycle == Lifecycle::Failed || record.lifecycle == Lifecycle::Deleting {
                return Err(Status::failed_precondition(
                    "original sandbox launch cannot be replayed",
                ));
            }
            self.update_observation(record).await?;
            return record.launch_result();
        }
        if state.records.len() >= MAX_RETAINED_SANDBOXES {
            return Err(Status::resource_exhausted("too many retained sandboxes"));
        }
        for record in state.records.values() {
            let existing = record.specification()?;
            if existing.workspace == clean.workspace && existing.name == clean.name {
                return Err(Status::already_exists(
                    "sandbox name already exists in this workspace",
                ));
            }
        }
        let id = clean.id.clone();
        let mut record = Record {
            version: RECORD_VERSION,
            sandbox_id: id.clone(),
            runtime_identity: Uuid::new_v4().to_string(),
            create_generation: generation.clone(),
            generation: generation.clone(),
            observed_generation: None,
            used_generations: BTreeSet::from([generation]),
            launch_epoch: epoch,
            lifecycle: Lifecycle::Provisioning,
            specification: clean.encode_to_vec(),
            status: Vec::new(),
        };
        record.status = status(&record, None).encode_to_vec();
        // The durable intent precedes the privileged side effect. If the client
        // disconnects, a retry finds the same identity and generation here.
        self.persist(&record).await?;
        self.publish(&record)?;
        state.records.insert(id.clone(), record);
        let record = state
            .records
            .get_mut(&id)
            .ok_or_else(|| Status::internal("new sandbox record missing"))?;
        let instance = self
            .host
            .provision(launch_request(record, credentials)?)
            .await?;
        self.finish_launch(record, instance).await
    }

    async fn start_inner(&self, request: StartSandboxRequest) -> Result<RuntimeLaunch, Status> {
        let authentication = decode_launch(&request.launch_authentication)?;
        if request.generation_id != authentication.supervisor.runtime_generation.to_string() {
            return Err(Status::invalid_argument(
                "start generation does not match launch authentication",
            ));
        }
        let epoch = authentication.supervisor.auth_epoch.get();
        let mut state = self.state.lock().await;
        let record = resolve(&mut state, &request.sandbox_id, &request.name)?;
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
        if request.generation_id == record.generation {
            if record.lifecycle == Lifecycle::Running {
                self.update_observation(record).await?;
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
                self.commit(record, candidate).await?;
                self.complete_stop(record).await?;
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
                let instance = self
                    .host
                    .start(launch_request(record, request.launch_authentication)?)
                    .await?;
                return self.finish_launch(record, instance).await;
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
                self.commit(record, candidate).await?;
                let instance = self
                    .host
                    .start(launch_request(record, request.launch_authentication)?)
                    .await?;
                return self.finish_launch(record, instance).await;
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
        if !matches!(record.lifecycle, Lifecycle::Stopped | Lifecycle::Failed) {
            return Err(Status::failed_precondition(
                "sandbox must be stopped or failed before a new generation starts",
            ));
        }
        if record.used_generations.len() >= MAX_GENERATIONS {
            return Err(Status::resource_exhausted(
                "sandbox generation history is full; recreate the sandbox",
            ));
        }
        let mut candidate = record.clone();
        candidate.generation = request.generation_id;
        candidate
            .used_generations
            .insert(candidate.generation.clone());
        candidate.launch_epoch = epoch;
        candidate.lifecycle = Lifecycle::Starting;
        candidate.status = status(&candidate, None).encode_to_vec();
        self.commit(record, candidate).await?;
        let instance = self
            .host
            .start(launch_request(record, request.launch_authentication)?)
            .await?;
        self.finish_launch(record, instance).await
    }

    async fn stop_inner(&self, request: StopSandboxRequest) -> Result<(), Status> {
        let mut state = self.state.lock().await;
        let record = match resolve(&mut state, &request.sandbox_id, &request.name) {
            Ok(record) => record,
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
        self.commit(record, candidate).await?;
        self.complete_stop(record).await
    }

    async fn delete_inner(&self, request: DeleteSandboxRequest) -> Result<bool, Status> {
        let mut state = self.state.lock().await;
        let record = match resolve(&mut state, &request.sandbox_id, &request.name) {
            Ok(record) => record,
            Err(error) if error.code() == tonic::Code::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut candidate = record.clone();
        candidate.lifecycle = Lifecycle::Deleting;
        candidate.status = status(&candidate, None).encode_to_vec();
        self.commit(record, candidate).await?;
        let id = record.sandbox_id.clone();
        // Explicit requests always retry. A precondition failure requires an
        // operator change before another automatic attempt; other failures get
        // one recovery attempt unless this manager already paused the record.
        if let Err(error) = self.complete_delete(&mut state, &id).await {
            if error.code() == tonic::Code::FailedPrecondition
                || state.paused_deletions.contains_key(&id)
            {
                state.paused_deletions.insert(id, error.clone());
            }
            return Err(error);
        }
        Ok(true)
    }

    async fn get_inner(&self, request: GetSandboxRequest) -> Result<DriverSandbox, Status> {
        let mut state = self.state.lock().await;
        let record = resolve(&mut state, &request.sandbox_id, &request.name)?;
        self.update_observation(record).await?;
        record.snapshot()
    }

    async fn list_inner(&self) -> Result<Vec<DriverSandbox>, Status> {
        let mut state = self.state.lock().await;
        let mut snapshots = Vec::with_capacity(state.records.len());
        for record in state.records.values_mut() {
            self.update_observation(record).await?;
            snapshots.push(record.snapshot()?);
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
        let mut state = self.state.lock().await;
        for record in state.records.values() {
            if record.specification()?.workspace == workspace {
                return Err(Status::failed_precondition(
                    "workspace still contains retained sandboxes",
                ));
            }
        }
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
        let mut state = self.state.lock().await;
        let mut events = self.events.subscribe();
        let mut snapshots = Vec::with_capacity(state.records.len());
        for record in state.records.values_mut() {
            self.update_observation(record).await?;
            snapshots.push(WatchSandboxesEvent {
                payload: Some(watch_sandboxes_event::Payload::Sandbox(
                    WatchSandboxesSandboxEvent {
                        sandbox: Some(record.snapshot()?),
                    },
                )),
            });
        }
        drop(state);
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
    async fn validate(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        self.validate_inner(sandbox).await
    }

    async fn create(&self, sandbox: DriverSandbox) -> Result<RuntimeLaunch, Status> {
        self.owned(move |manager| async move { manager.create_inner(sandbox).await })
            .await
    }

    async fn start(&self, request: StartSandboxRequest) -> Result<RuntimeLaunch, Status> {
        self.owned(move |manager| async move { manager.start_inner(request).await })
            .await
    }

    async fn stop(&self, request: StopSandboxRequest) -> Result<(), Status> {
        self.owned(move |manager| async move { manager.stop_inner(request).await })
            .await
    }

    async fn delete(&self, request: DeleteSandboxRequest) -> Result<bool, Status> {
        self.owned(move |manager| async move { manager.delete_inner(request).await })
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
    if template.image != "appsandbox:offline" {
        return Err(Status::invalid_argument(
            "native sandbox image must be appsandbox:offline",
        ));
    }
    if !template.agent_socket_path.is_empty() || template.user_namespaces.is_some() {
        return Err(Status::invalid_argument(
            "custom agent sockets and Linux user namespaces are unsupported",
        ));
    }
    if !spec.environment.is_empty() || !template.environment.is_empty() {
        return Err(Status::invalid_argument(
            "caller-provided environment is unsupported",
        ));
    }
    if spec.tty || spec.await_main_process_attachment {
        return Err(Status::invalid_argument(
            "create requires a detached command without a terminal",
        ));
    }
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
    if template
        .driver_config
        .as_ref()
        .is_some_and(|config| !config.fields.is_empty())
        || template
            .platform_config
            .as_ref()
            .is_some_and(|config| !config.fields.is_empty())
    {
        return Err(Status::invalid_argument(
            "native runtime accepts no driver or platform configuration fields",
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
    if spec.command.is_empty()
        || spec.command.len() > 256
        || spec.command.first().is_none_or(String::is_empty)
        || spec
            .command
            .iter()
            .any(|argument| argument.len() > 16 * 1024 || argument.as_bytes().contains(&0))
    {
        return Err(Status::invalid_argument(
            "command must have a program and bounded arguments without NUL bytes",
        ));
    }
    let policy = spec
        .policy
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("explicit native offline policy is required"))?;
    crate::descriptor::validate_offline_policy(policy)
        .map_err(|error| Status::invalid_argument(error.to_string()))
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
        .ok_or_else(|| Status::data_loss("stored sandbox has no policy"))?;
    Ok(HostLaunchRequest {
        sandbox_id: record.sandbox_id.clone(),
        sandbox_name: sandbox.name,
        runtime_identity: record.runtime_identity.clone(),
        generation_id: record.generation.clone(),
        workspace: sandbox.workspace,
        launch_authentication: authentication,
        command: spec.command,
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
        if running
            && self
                .fail_running
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
        {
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
        provisions: AtomicUsize,
        starts: AtomicUsize,
        stops: AtomicUsize,
        deletes: AtomicUsize,
        delete_error: Mutex<Option<Status>>,
        fail_stop: AtomicBool,
        fail_start: AtomicBool,
        fail_provision: AtomicBool,
        fail_inspect: Mutex<BTreeSet<String>>,
        exit_on_launch: AtomicBool,
        attach_before_exit: AtomicBool,
    }

    impl FakeHost {
        async fn launch(&self, request: HostLaunchRequest) -> Result<HostInstance, Status> {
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
            self.launch(request).await
        }

        async fn start(&self, request: HostLaunchRequest) -> Result<HostInstance, Status> {
            self.starts.fetch_add(1, Ordering::Relaxed);
            if self.fail_start.load(Ordering::Relaxed) {
                return Err(Status::unavailable("test start not applied"));
            }
            self.launch(request).await
        }

        async fn stop(&self, target: HostTarget) -> Result<(), Status> {
            self.stops.fetch_add(1, Ordering::Relaxed);
            if self.fail_stop.load(Ordering::Relaxed) {
                return Err(Status::unavailable("test cleanup failed"));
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
            if let Some(error) = self.delete_error.lock().await.as_ref() {
                return Err(error.clone());
            }
            self.stop(target.clone()).await?;
            self.instances.lock().await.remove(&target.sandbox_id);
            Ok(())
        }

        async fn inspect(&self, target: HostTarget) -> Result<Option<HostInstance>, Status> {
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

    async fn manager(
        path: &Path,
        host: Arc<FakeHost>,
    ) -> Result<Arc<RuntimeManager<FakeHost>>, Status> {
        RuntimeManager::open(path.to_owned(), host, DriverAdmissionConfig::default()).await
    }

    fn start_request(generation: &str) -> Result<StartSandboxRequest, Status> {
        start_request_at(generation, 1)
    }

    fn start_request_at(generation: &str, epoch: u64) -> Result<StartSandboxRequest, Status> {
        Ok(StartSandboxRequest {
            sandbox_id: "one".into(),
            name: "one".into(),
            generation_id: generation.into(),
            launch_authentication: authentication_at(generation, epoch)?,
            expected_runtime_identity: String::new(),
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
                    spec.tty = true;
                }
                2 => {
                    spec.await_main_process_attachment = true;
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
                        .read_write = vec!["/tmp".into()];
                }
            }
            assert!(manager.create(input).await.is_err());
        }
        assert_eq!(host.provisions.load(Ordering::Relaxed), 0);
        assert!(!directory.path().join("sandbox-one.json").exists());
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
        manager.start(start_request("generation-two")?).await?;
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
}
