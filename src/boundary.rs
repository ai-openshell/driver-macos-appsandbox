// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The App Sandbox isolation backend, served to the supervisor in its own process.
//!
//! OpenShell's supervisor drives every isolation backend over two gRPC
//! services: `IsolationBackend` opens the boundary and `SandboxProtocol`
//! carries attach, confirm, start and process control. This supervisor runs
//! the unmodified upstream client and this server side by side. The server
//! listens on a TLS Unix socket in the account's private runtime directory
//! and authenticates every call with the gateway-signed sandbox bearer, as
//! any registered backend must. App Sandbox denies the workload Unix socket
//! connections, and the workload never receives a bearer.
//!
//! No workload starts before Attach, Confirm and StartAgent. Confirm collects
//! and validates this launch's evidence; StartAgent and Exec launch only
//! through the signed runner.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use openshell_core::jwt::{
    SandboxId, SessionJwtVerifier, SessionTokenProfile, SupervisorAuthBundle, SystemJwtClock,
};
use openshell_core::sandbox_generation::SandboxGenerationId;
use openshell_isolation_interface::contract::{
    BackendError, BoundaryConfirmation, BoundaryExitStatus, BoundarySignal, ExecSpec,
    ProvisioningEvidence,
};
use openshell_sandbox_backend::backend_proto::{
    DescribeIsolationBackendRequest, DescribeIsolationBackendResponse, OpenBoundaryRequest,
    OpenBoundaryResponse, ResumeBoundaryRequest, SuspendBoundaryRequest, SuspendBoundaryResponse,
    isolation_backend_server::{IsolationBackend, IsolationBackendServer},
    open_boundary_response::LaunchOutcome,
};
use openshell_sandbox_backend::boundary_protocol::{
    self as wire, BoundaryErrorKind, ExitStatusWire, OutputWindowWire, ProcessKindWire,
    ProcessSnapshotWire, Request, RequestEnvelope, Response, ResponseEnvelope,
    SandboxTlsClientConfig, SandboxTlsMaterial, SessionSnapshotWire,
};
use openshell_sandbox_backend::delegated::DelegatedLaunch;
use openshell_sandbox_backend::proto::{
    ExchangeFrame, MediateFrame,
    sandbox_protocol_server::{SandboxProtocol, SandboxProtocolServer},
};
use openshell_sandbox_backend::sandbox_auth::{
    SandboxConnectionId, SandboxConnectionRegistry, SandboxProtocolAuthenticator,
    SandboxProtocolPrincipal,
};
use openshell_sandbox_backend::stream_adapter::{MAX_MESSAGE_BYTES, Mode, ProtocolFrame};
use openshell_sandbox_backend::{isolation_protocol, protobuf};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{Mutex, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request as RpcRequest, Response as RpcResponse, Status, Streaming};

use crate::backend::{
    NativePreflightCollector, confirm_launch, resource_claims, validate_execution_policy,
};
use crate::descriptor::{BACKEND_NAME, NativeDescriptor, validate_offline_policy};
use crate::helper::GatewayVerification;
use crate::launch_proof::AuthenticatedNativeLaunchProof;
use crate::process::{NativeExecutor, NativeLaunchConfig, NativeProcess, ProcessAttachment};
use crate::uid::{self, DedicatedUid};

/// Replies the server remembers for retried mutations.
const LEDGER_CAPACITY: usize = 1024;
/// Finished exec processes kept for a late Wait.
const FINISHED_EXEC_CAPACITY: usize = 256;
/// Tolerated difference between the supervisor's clock and this one. Both
/// ends run in this process, so it only absorbs scheduling delay.
const EXEC_DEADLINE_SKEW: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const BINDING_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a forwarded connection waits for the service to accept it. The
/// connected socket has no holder until then, so a service that is busy with
/// another request needs more than a few polls.
const SERVICE_ACCEPT_WAIT: Duration = Duration::from_secs(5);
const OUTPUT_BUFFER_BYTES: usize = 16 * 1024;

/// Authenticated inputs from the protected launch document.
pub struct BoundaryInputs {
    pub descriptor: NativeDescriptor,
    pub operator_uid: u32,
    pub collector: Arc<dyn NativePreflightCollector>,
    pub launch_proof: AuthenticatedNativeLaunchProof,
    pub auth: SupervisorAuthBundle,
    pub gateway: GatewayVerification,
    pub workload_environment: BTreeMap<String, String>,
    pub managed_environment: BTreeMap<String, String>,
}

/// One generation's App Sandbox boundary and its protocol state.
pub struct AppSandboxBoundary {
    descriptor: NativeDescriptor,
    workload_environment: BTreeMap<String, String>,
    managed_environment: BTreeMap<String, String>,
    payload: Vec<u8>,
    operator_uid: u32,
    collector: Arc<dyn NativePreflightCollector>,
    launch_proof: AuthenticatedNativeLaunchProof,
    identity: openshell_isolation_interface::contract::ResolvedWorkloadIdentity,
    claims: BTreeMap<String, String>,
    evidence: ProvisioningEvidence,
    authenticator: SandboxProtocolAuthenticator,
    registry: SandboxConnectionRegistry,
    // Per-connection negotiation and route state; Drop of a connection
    // removes its entry, so a synchronous lock is required.
    connections: StdMutex<HashMap<SandboxConnectionId, ConnectionState>>,
    // Serializes replayable mutations through validation, effects and ledger.
    mutation: Mutex<()>,
    state: Mutex<State>,
    ended: watch::Sender<bool>,
}

#[derive(Default, Clone, Copy)]
struct ConnectionState {
    negotiated: bool,
    opened: bool,
}

#[derive(Default)]
struct State {
    policy: Option<wire::SandboxPolicyWire>,
    confirmation: Option<BoundaryConfirmation>,
    executor: Option<Arc<NativeExecutor>>,
    main: Option<(String, Arc<NativeProcess>)>,
    execs: HashMap<String, Arc<NativeProcess>>,
    exec_order: VecDeque<String>,
    ledger: Ledger,
    provider_generation: u64,
    provider_revision: u64,
    terminal: bool,
}

/// Replies for retried mutations, keyed by request ID with their digest.
#[derive(Default)]
struct Ledger {
    entries: HashMap<String, (String, Response)>,
    order: VecDeque<String>,
}

impl Ledger {
    fn get(&self, request_id: &str) -> Option<&(String, Response)> {
        self.entries.get(request_id)
    }

    fn insert(&mut self, request_id: String, digest: String, response: Response) {
        if self.entries.len() >= LEDGER_CAPACITY
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(request_id.clone());
        self.entries.insert(request_id, (digest, response));
    }
}

impl AppSandboxBoundary {
    /// Bind the boundary to one authenticated launch.
    ///
    /// # Errors
    ///
    /// Rejects a descriptor or launch proof that fails validation, and
    /// gateway verification inputs that cannot authenticate a bearer.
    pub fn new(inputs: BoundaryInputs) -> Result<Arc<Self>, BackendError> {
        inputs.descriptor.validate(inputs.operator_uid)?;
        inputs
            .launch_proof
            .validate_descriptor(&inputs.descriptor)?;
        Self::bind(inputs)
    }

    /// Bind without the live filesystem and proof checks of [`Self::new`].
    fn bind(inputs: BoundaryInputs) -> Result<Arc<Self>, BackendError> {
        let BoundaryInputs {
            descriptor,
            operator_uid,
            collector,
            launch_proof,
            auth,
            gateway,
            workload_environment,
            managed_environment,
        } = inputs;
        crate::environment::validate_workload_environment(
            workload_environment
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )?;
        if auth.session_id != descriptor.session_id
            || auth.runtime_generation != descriptor.generation
        {
            return Err(BackendError::Descriptor(
                "native descriptor does not match the supervisor bundle".to_owned(),
            ));
        }
        let payload = descriptor.encode()?.payload;
        let identity = descriptor.identity()?;
        let claims = resource_claims(&descriptor);
        wire::validate_resource_claims(&claims)?;
        // The driver-side commitment is the complete descriptor the helper
        // validated and wrote into the protected launch document.
        let evidence = ProvisioningEvidence::from_enforcement_evidence(
            descriptor.generation.as_str(),
            &payload,
        )?;
        let verifier = SessionJwtVerifier::new(
            &gateway.gateway_id,
            SessionTokenProfile::Sandbox,
            gateway.verification_keys,
            Arc::new(SystemJwtClock),
        )
        .map_err(|error| BackendError::Descriptor(format!("gateway verification keys: {error}")))?;
        let authenticator = SandboxProtocolAuthenticator::new(
            verifier,
            SandboxId::parse(descriptor.sandbox_id.clone())
                .map_err(|error| BackendError::Descriptor(format!("sandbox ID: {error}")))?,
            SandboxGenerationId::parse(descriptor.generation.as_str())
                .map_err(|error| BackendError::Descriptor(format!("generation: {error}")))?,
            auth.auth_epoch,
        );
        Ok(Arc::new(Self {
            registry: SandboxConnectionRegistry::new(
                auth.session_id,
                auth.session_rotation,
                auth.auth_epoch,
            ),
            descriptor,
            workload_environment,
            managed_environment,
            payload,
            operator_uid,
            collector,
            launch_proof,
            identity,
            claims,
            evidence,
            authenticator,
            connections: StdMutex::new(HashMap::new()),
            mutation: Mutex::new(()),
            state: Mutex::new(State::default()),
            ended: watch::channel(false).0,
        }))
    }

    /// The opaque descriptor the supervisor presents at OpenBoundary.
    #[must_use]
    pub fn driver_descriptor(&self) -> &[u8] {
        &self.payload
    }

    /// Resource watchdogs begin after preflight, when workload execution starts.
    pub async fn workload_started(&self) -> bool {
        self.state.lock().await.main.is_some()
    }

    /// Trusted launch metadata for the supervisor's registered-backend client.
    #[must_use]
    pub fn delegated_launch(&self, tls: SandboxTlsClientConfig) -> DelegatedLaunch {
        DelegatedLaunch {
            backend_name: BACKEND_NAME.to_owned(),
            sandbox_id: self.descriptor.sandbox_id.clone(),
            generation: self.descriptor.generation.to_string(),
            session_id: self.descriptor.session_id,
            workload_identity: self.identity.clone(),
            tls,
            host_gateway_ip: None,
            resource_claims: self.claims.clone(),
            provisioning_evidence: self.evidence.clone(),
        }
    }

    /// Bind the backend socket and serve it until the boundary ends.
    ///
    /// The socket's directory must be private to this account.
    ///
    /// # Errors
    ///
    /// Reports invalid TLS material or a failed bind.
    pub fn serve(
        self: &Arc<Self>,
        socket: &Path,
        tls: &SandboxTlsMaterial,
    ) -> Result<tokio::task::JoinHandle<()>, BackendError> {
        let acceptor = tls_acceptor(tls)?;
        let listener = tokio::net::UnixListener::bind(socket)
            .map_err(|error| BackendError::Unavailable(format!("bind backend socket: {error}")))?;
        set_private(socket)?;
        let boundary = Arc::clone(self);
        Ok(tokio::spawn(async move {
            let mut ended = boundary.ended.subscribe();
            loop {
                let accepted = tokio::select! {
                    accepted = listener.accept() => accepted,
                    _ = ended.wait_for(|ended| *ended) => return,
                };
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let boundary = Arc::clone(&boundary);
                tokio::spawn(async move {
                    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    {
                        Ok(Ok(stream)) => boundary.serve_connection(stream).await,
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "backend TLS handshake failed");
                        }
                        Err(_) => tracing::warn!("backend TLS handshake timed out"),
                    }
                });
            }
        }))
    }

    /// One tonic server per physical connection, so each handler knows the
    /// connection that negotiated, opened and attached.
    async fn serve_connection(
        self: Arc<Self>,
        stream: tokio_rustls::server::TlsStream<tokio::net::UnixStream>,
    ) {
        let id = SandboxConnectionId::new();
        lock(&self.connections).insert(id, ConnectionState::default());
        let (alive, mut closed) = watch::channel(());
        let io = ConnectionIo {
            stream,
            _alive: alive,
            _disconnect: Disconnect {
                boundary: Arc::downgrade(&self),
                id,
            },
        };
        let incoming = tokio_stream::StreamExt::chain(
            tokio_stream::iter([Ok::<_, std::io::Error>(io)]),
            tokio_stream::pending(),
        );
        let service = Service {
            boundary: Arc::clone(&self),
            connection: id,
        };
        // A connection ends only with its transport. Ending it with the
        // boundary could drop the reply to the TerminateBoundary that ended it.
        let result = tonic::transport::Server::builder()
            .max_concurrent_streams(wire::BOUNDARY_MAX_CONCURRENT_STREAMS)
            .initial_stream_window_size(wire::BOUNDARY_STREAM_WINDOW_BYTES)
            .initial_connection_window_size(wire::BOUNDARY_CONNECTION_WINDOW_BYTES)
            .add_service(
                IsolationBackendServer::new(service.clone())
                    .max_decoding_message_size(64 * 1024)
                    .max_encoding_message_size(64 * 1024),
            )
            .add_service(
                SandboxProtocolServer::new(service)
                    .max_decoding_message_size(MAX_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_MESSAGE_BYTES),
            )
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = closed.changed().await;
            })
            .await;
        if let Err(error) = result {
            tracing::debug!(%error, "backend connection ended");
        }
        self.disconnect(id);
    }

    fn disconnect(&self, id: SandboxConnectionId) {
        lock(&self.connections).remove(&id);
        self.registry.disconnect(id);
    }

    fn connection(&self, id: SandboxConnectionId) -> ConnectionState {
        lock(&self.connections)
            .get(&id)
            .copied()
            .unwrap_or_default()
    }

    fn update_connection(
        &self,
        id: SandboxConnectionId,
        update: impl FnOnce(&mut ConnectionState),
    ) {
        if let Some(state) = lock(&self.connections).get_mut(&id) {
            update(state);
        }
    }

    fn authenticate<T>(
        &self,
        connection: SandboxConnectionId,
        request: &RpcRequest<T>,
    ) -> Result<SandboxProtocolPrincipal, Status> {
        // Native boundaries keep their launch epoch for the entire generation.
        match self
            .authenticator
            .authenticate(connection, request.metadata())
        {
            Ok(principal) if principal.session().auth_epoch == self.registry.accepted_epoch() => {
                Ok(principal)
            }
            _ => Err(Status::unauthenticated("invalid sandbox launch credential")),
        }
    }

    /// Serve one Exchange stream: a request, its reply, then process I/O.
    async fn exchange(
        self: Arc<Self>,
        principal: SandboxProtocolPrincipal,
        mut stream: DuplexStream,
    ) {
        let envelope = match wire::read_frame_async::<_, RequestEnvelope>(&mut stream).await {
            Ok(envelope) => envelope,
            Err(error) => {
                tracing::debug!(%error, "backend exchange carried no request");
                return;
            }
        };
        if matches!(envelope.request, Request::AcceptNetwork) {
            // App Sandbox denies the workload every socket, so no connection
            // ever needs mediation. Keep the accept pending until the boundary
            // ends or the supervisor closes the stream.
            if self.registry.require_active(&principal).is_ok() {
                let mut ended = self.ended.subscribe();
                let mut byte = [0_u8; 1];
                tokio::select! {
                    _ = ended.wait_for(|ended| *ended) => {}
                    _ = stream.read(&mut byte) => {}
                }
            }
            return;
        }
        let request_id = envelope.request_id.clone();
        let mut response = match self.control(&principal, &envelope).await {
            Ok(response) => response,
            Err(error) => error_response(&error),
        };
        let attached = match (&response, &envelope.request) {
            (Response::ExecStarted { process_id, .. }, _)
            | (Response::ProcessAttached { .. }, Request::AttachProcess { process_id }) => {
                self.process(process_id).await
            }
            _ => None,
        };
        let exec = matches!(response, Response::ExecStarted { .. });
        let loopback =
            if let (Response::LoopbackConnected, Request::LoopbackConnect { host, port }) =
                (&response, &envelope.request)
            {
                match self.connect_loopback(*host, *port).await {
                    Ok(stream) => Some(stream),
                    Err(error) => {
                        response = error_response(&error);
                        None
                    }
                }
            } else {
                None
            };
        let frame = match wire::encode_frame(&ResponseEnvelope {
            request_id,
            response,
        }) {
            Ok(frame) => frame,
            Err(error) => {
                tracing::warn!(%error, "encode backend reply");
                return;
            }
        };
        if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
            return;
        }
        if let Some(mut service) = loopback {
            let mut ended = self.ended.subscribe();
            tokio::select! { _=ended.wait_for(|v|*v)=>{}, _=tokio::io::copy_bidirectional(&mut stream,&mut service)=>{} }
        } else if let Some(process) = attached {
            pump_process(process, exec, stream).await;
        }
    }

    /// Serve the Mediate stream. With no workload network there are no DNS
    /// queries to forward; the stream stays open until the boundary ends.
    async fn mediate(
        self: Arc<Self>,
        principal: SandboxProtocolPrincipal,
        mut stream: DuplexStream,
    ) {
        let Ok(envelope) = wire::read_frame_async::<_, RequestEnvelope>(&mut stream).await else {
            return;
        };
        let response = if !matches!(envelope.request, Request::OpenMediation) {
            error_response(&BackendError::Descriptor(
                "only OpenMediation is allowed on Mediate".to_owned(),
            ))
        } else if self.registry.require_active(&principal).is_err() {
            error_response(&BackendError::Denied(
                "mediation requires the active supervisor connection".to_owned(),
            ))
        } else {
            Response::MediationReady
        };
        let ready = matches!(response, Response::MediationReady);
        let Ok(frame) = wire::encode_frame(&ResponseEnvelope {
            request_id: envelope.request_id,
            response,
        }) else {
            return;
        };
        if stream.write_all(&frame).await.is_err() || !ready {
            return;
        }
        let mut ended = self.ended.subscribe();
        let mut byte = [0_u8; 1];
        tokio::select! {
            _ = ended.wait_for(|ended| *ended) => {}
            _ = stream.read(&mut byte) => {}
        }
    }

    async fn process(&self, process_id: &str) -> Option<Arc<NativeProcess>> {
        let state = self.state.lock().await;
        state
            .main
            .as_ref()
            .filter(|(id, _)| id == process_id)
            .map(|(_, process)| Arc::clone(process))
            .or_else(|| state.execs.get(process_id).cloned())
    }

    async fn known_process(&self, process_id: &str) -> Result<Arc<NativeProcess>, BackendError> {
        self.process(process_id)
            .await
            .ok_or_else(|| BackendError::Process(format!("unknown process {process_id:?}")))
    }

    /// Authorize and apply one control request, replaying retried mutations.
    async fn control(
        self: &Arc<Self>,
        principal: &SandboxProtocolPrincipal,
        envelope: &RequestEnvelope,
    ) -> Result<Response, BackendError> {
        envelope
            .validate_payload_digest()
            .map_err(|_| BackendError::Descriptor("request digest mismatch".to_owned()))?;
        let mutation = envelope.request.is_replayable_mutation();
        let _serialized = if mutation {
            Some(self.mutation.lock().await)
        } else {
            None
        };
        let cached = {
            let state = self.state.lock().await;
            if let Some((digest, response)) = state.ledger.get(&envelope.request_id) {
                if digest != &envelope.payload_digest {
                    return Err(BackendError::Descriptor(
                        "request ID reused with a different request".to_owned(),
                    ));
                }
                Some(response.clone())
            } else {
                if state.terminal
                    && !matches!(
                        envelope.request,
                        Request::Wait { .. } | Request::AttachProcess { .. }
                    )
                {
                    return Err(BackendError::Terminated(
                        "the boundary has terminated".to_owned(),
                    ));
                }
                None
            }
        };
        let denied = |error: openshell_sandbox_backend::sandbox_auth::SandboxAuthError| {
            BackendError::Denied(error.to_string())
        };
        match &envelope.request {
            Request::DiscoverPolicy => return self.discover_policy(),
            Request::Attach {
                supervisor_instance_id,
                supervisor_takeover,
                ..
            } => {
                if supervisor_takeover.is_some() {
                    return Err(BackendError::Denied(
                        "native App Sandbox does not support supervisor takeover".to_owned(),
                    ));
                }
                self.registry
                    .attach(principal, *supervisor_instance_id, None)
                    .map_err(denied)?;
            }
            Request::Confirm => self.registry.require_attached(principal).map_err(denied)?,
            _ => self.registry.require_active(principal).map_err(denied)?,
        }
        if let Some(response) = cached {
            if matches!(envelope.request, Request::Confirm) {
                self.registry.confirm(principal).map_err(denied)?;
            }
            return Ok(response);
        }
        let response = match &envelope.request {
            Request::Attach { policy, .. } => self.attach(policy).await?,
            Request::Confirm => self.confirm(principal).await?,
            Request::StartAgent {
                sandbox_id,
                spec,
                provider_env_revision,
                provider_env,
                provider_files,
                ca_cert,
                ca_bundle,
            } => {
                self.start_agent(
                    sandbox_id,
                    spec,
                    *provider_env_revision,
                    provider_env,
                    provider_files,
                    ca_bundle.as_deref().or(ca_cert.as_deref()),
                )
                .await?
            }
            Request::UpdateProviderEnvironment {
                generation,
                revision,
                provider_env,
                provider_files,
            } => {
                self.update_provider_environment(
                    *generation,
                    *revision,
                    provider_env,
                    provider_files,
                )
                .await?
            }
            Request::AttachProcess { process_id } => {
                let process = self.known_process(process_id).await?;
                Response::ProcessAttached {
                    terminal: process.is_terminal(),
                }
            }
            Request::Wait { process_id } => {
                let process = self.known_process(process_id).await?;
                Response::Exited {
                    status: process.wait().await?.into(),
                }
            }
            Request::Signal { process_id, signal } => {
                let process = self.known_process(process_id).await?;
                process.signal(BoundarySignal::from(*signal)).await?;
                Response::Signaled
            }
            Request::Terminate { process_id } => {
                self.known_process(process_id).await?.terminate().await?;
                Response::Terminated
            }
            Request::TerminateBoundary => self.terminate_boundary().await?,
            Request::ReadProcessEvents { .. } => {
                return Err(BackendError::Unsupported(
                    "native App Sandbox does not retain process events".to_owned(),
                ));
            }
            Request::Exec { spec } => {
                check_exec_deadline(envelope.exec_admission_deadline_unix_ms)?;
                self.exec(spec).await?
            }
            Request::Resize {
                process_id,
                cols,
                rows,
            } => {
                self.known_process(process_id)
                    .await?
                    .resize(*cols, *rows)
                    .await?;
                Response::Resized
            }
            Request::LoopbackConnect { host, port } => {
                self.validate_loopback(*host, *port).await?;
                Response::LoopbackConnected
            }
            Request::OpenMediation | Request::AcceptNetwork | Request::DiscoverPolicy => {
                return Err(BackendError::Descriptor(
                    "request is not valid on an Exchange control stream".to_owned(),
                ));
            }
        };
        if mutation {
            self.state.lock().await.ledger.insert(
                envelope.request_id.clone(),
                envelope.payload_digest.clone(),
                response.clone(),
            );
        }
        Ok(response)
    }

    async fn validate_loopback(
        &self,
        host: std::net::IpAddr,
        port: u16,
    ) -> Result<(), BackendError> {
        let state = self.state.lock().await;
        if state.confirmation.is_none()
            || state.main.is_none()
            || state.terminal
            || host != std::net::Ipv4Addr::LOCALHOST
            || !self
                .descriptor
                .execution
                .as_ref()
                .is_some_and(|p| p.options.service_ports.contains(&port))
        {
            return Err(BackendError::Denied("native forwarding requires a running sandbox and an admitted IPv4 loopback service".into()));
        }
        Ok(())
    }

    async fn connect_loopback(
        &self,
        host: std::net::IpAddr,
        port: u16,
    ) -> Result<tokio::net::TcpStream, BackendError> {
        self.validate_loopback(host, port).await?;
        let uid = self.descriptor.uid;
        tokio::task::spawn_blocking(move || crate::network::verify_service(uid, port))
            .await
            .map_err(|_| BackendError::Denied("native service attribution failed".into()))??;
        let stream = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect((host, port)),
        )
        .await
        .map_err(|_| BackendError::Unavailable("native loopback connect timed out".into()))?
        .map_err(|_| BackendError::Unavailable("native loopback connect failed".into()))?;
        let client_port = stream
            .local_addr()
            .map_err(|_| BackendError::Denied("native forwarding socket address".into()))?
            .port();
        // The kernel completes the handshake before the service calls accept,
        // and only an accepted socket has a holder to attribute. Poll until the
        // deadline, less often once the service has shown it is slow.
        let deadline = tokio::time::Instant::now() + SERVICE_ACCEPT_WAIT;
        let mut pause = Duration::from_millis(25);
        loop {
            if tokio::task::spawn_blocking(move || {
                crate::network::verify_service_connection(uid, port, client_port)
            })
            .await
            .map_err(|_| BackendError::Denied("native service attribution failed".into()))?
            .is_ok()
            {
                return Ok(stream);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(BackendError::Denied(
                    "native forwarding could not verify the connected service owner".into(),
                ));
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(200));
        }
    }

    /// The fixed native policy stands in for an image policy.
    fn discover_policy(&self) -> Result<Response, BackendError> {
        let yaml = String::from_utf8(self.descriptor.read_policy()?)
            .map_err(|_| BackendError::Descriptor("native policy is not UTF-8".to_owned()))?;
        let policy = openshell_policy::parse_sandbox_policy(&yaml)
            .map_err(|error| BackendError::Descriptor(format!("parse native policy: {error}")))?;
        validate_offline_policy(&policy)?;
        Ok(Response::ImagePolicy {
            yaml: Some(yaml),
            invalid: false,
        })
    }

    async fn attach(&self, policy: &wire::SandboxPolicyWire) -> Result<Response, BackendError> {
        validate_execution_policy(&self.descriptor, &policy.clone().into())?;
        let uid = DedicatedUid::new(self.descriptor.uid, self.operator_uid)
            .map_err(|error| BackendError::Denied(error.to_string()))?;
        uid::verify_current_credentials(uid, self.descriptor.gid)
            .map_err(|error| BackendError::Denied(error.to_string()))?;
        let mut state = self.state.lock().await;
        if state.policy.as_ref().is_some_and(|old| old != policy) {
            return Err(BackendError::Denied(
                "policy changed during attachment".to_owned(),
            ));
        }
        state.policy = Some(policy.clone());
        let mut processes = Vec::new();
        let main = state
            .main
            .iter()
            .map(|(id, process)| (id, process, ProcessKindWire::Main));
        let execs = state
            .execs
            .iter()
            .map(|(id, process)| (id, process, ProcessKindWire::Exec));
        for (id, process, kind) in main.chain(execs) {
            processes.push(ProcessSnapshotWire {
                process_id: id.clone(),
                kind,
                terminal: process.is_terminal(),
                status: process.exit_status().await?.map(ExitStatusWire::from),
                retained_output: OutputWindowWire {
                    first_sequence: 0,
                    next_sequence: 0,
                    truncated: false,
                },
            });
        }
        Ok(Response::Attached {
            snapshot: SessionSnapshotWire {
                generation: self.descriptor.generation.to_string(),
                processes,
                // Only a replacement supervisor consumes the bound policy.
                bound_policy: None,
            },
        })
    }

    async fn confirm(
        &self,
        principal: &SandboxProtocolPrincipal,
    ) -> Result<Response, BackendError> {
        let cached = {
            let state = self.state.lock().await;
            if state.policy.is_none() {
                return Err(BackendError::Confirm(
                    "the boundary must be attached before confirmation".to_owned(),
                ));
            }
            state.confirmation.clone()
        };
        let confirmation = match cached {
            Some(confirmation) => confirmation,
            None => {
                let evidence = confirm_launch(
                    self.collector.as_ref(),
                    &self.descriptor,
                    self.operator_uid,
                    &self.launch_proof,
                )
                .await?;
                let audit = serde_json::to_value(&evidence).map_err(|error| {
                    BackendError::Confirm(format!("serialize native evidence: {error}"))
                })?;
                let confirmation = BoundaryConfirmation {
                    generation: self.descriptor.generation.to_string(),
                    identity: self.identity.clone(),
                    session_id: self.descriptor.session_id,
                    resource_claims: self.claims.clone(),
                    provisioning_evidence_digest: self.evidence.evidence_digest,
                    backend_audit: audit,
                };
                self.state.lock().await.confirmation = Some(confirmation.clone());
                confirmation
            }
        };
        self.registry
            .confirm(principal)
            .map_err(|error| BackendError::Denied(error.to_string()))?;
        Ok(Response::Confirmed {
            confirmation: Box::new(confirmation),
        })
    }

    async fn start_agent(
        &self,
        sandbox_id: &str,
        spec: &wire::AgentSpecWire,
        provider_env_revision: u64,
        provider_env: &HashMap<String, String>,
        provider_files: &HashMap<String, String>,
        trust_bundle: Option<&str>,
    ) -> Result<Response, BackendError> {
        let mut state = self.state.lock().await;
        if state.confirmation.is_none() {
            return Err(BackendError::Denied(
                "the boundary must be confirmed before the agent starts".to_owned(),
            ));
        }
        if sandbox_id != self.descriptor.sandbox_id {
            return Err(BackendError::Denied(
                "the agent belongs to another sandbox".to_owned(),
            ));
        }
        if state.main.is_some() {
            return Err(BackendError::Denied(
                "the agent has already started".to_owned(),
            ));
        }
        if spec.timeout_secs != 0
            || spec
                .workdir
                .as_deref()
                .is_some_and(|workdir| Path::new(workdir) != self.descriptor.container_dir)
        {
            return Err(BackendError::Unsupported(
                "native agent requires a launch without a timeout in its assigned container"
                    .to_owned(),
            ));
        }
        if spec.program.is_empty() && !spec.args.is_empty() {
            return Err(BackendError::Process(
                "scratch shell cannot have command arguments".to_owned(),
            ));
        }
        self.descriptor.validate(self.operator_uid)?;
        let networking = self
            .descriptor
            .execution
            .as_ref()
            .is_some_and(|profile| profile.proxy_addr.is_some());
        if !networking && (!provider_env.is_empty() || !provider_files.is_empty()) {
            return Err(no_providers());
        }
        let mut managed_environment = self.managed_environment.clone();
        if networking {
            let bundle = trust_bundle.ok_or_else(|| {
                BackendError::Denied("native proxy trust bundle is missing".into())
            })?;
            if bundle.len() > 512 * 1024
                || bundle.contains("PRIVATE KEY")
                || CertificateDer::pem_reader_iter(bundle.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| BackendError::Denied("invalid native proxy CA bundle".into()))?
                    .is_empty()
            {
                return Err(BackendError::Denied(
                    "invalid native proxy CA bundle".into(),
                ));
            }
            let relative = Path::new(".openshell/trust.pem");
            crate::workspace::publish(&self.descriptor.container_dir, relative, bundle.as_bytes())?;
            let path = self
                .descriptor
                .container_dir
                .join(relative)
                .display()
                .to_string();
            for name in [
                "SSL_CERT_FILE",
                "CURL_CA_BUNDLE",
                "REQUESTS_CA_BUNDLE",
                "NODE_EXTRA_CA_CERTS",
                "GIT_SSL_CAINFO",
            ] {
                managed_environment.insert(name.to_owned(), path.clone());
            }
        }
        if let Some(profile) = &self.descriptor.execution {
            crate::workspace::install_mounts(
                &self.descriptor.container_dir,
                &profile.options.mounts,
            )?;
        }
        let executor = Arc::new(NativeExecutor::new(NativeLaunchConfig {
            runner: self.descriptor.runner.clone(),
            expected_uid: self.descriptor.uid,
            expected_gid: self.descriptor.gid,
            container_dir: self.descriptor.container_dir.clone(),
            environment: self.descriptor.environment.clone(),
            workload_environment: self.workload_environment.clone(),
            managed_environment,
            limits: self
                .descriptor
                .execution
                .as_ref()
                .map(|p| p.options.limits.clone())
                .unwrap_or_default(),
            launch_proof: self.launch_proof.clone(),
        })?);
        let provider_snapshot = crate::workspace::provider_snapshot(
            &self.descriptor.container_dir,
            provider_env,
            provider_files,
        )?;
        executor
            .update_provider_environment(provider_snapshot)
            .await?;
        let process = executor
            .spawn(ExecSpec {
                program: if spec.program.is_empty() {
                    "/bin/sh".to_owned()
                } else {
                    spec.program.clone()
                },
                args: spec.args.clone(),
                shell: None,
                runtime_helper: None,
                env: Vec::new(),
                workdir: Some(self.descriptor.container_dir.display().to_string()),
                pty: spec.interactive,
            })
            .await?;
        let process_id = format!("{}:main", self.descriptor.generation);
        state.executor = Some(executor);
        state.main = Some((process_id.clone(), process));
        state.provider_revision = provider_env_revision;
        Ok(Response::Started {
            process_id,
            provider_env_revision,
            provider_env_generation: state.provider_generation,
        })
    }

    /// Publish one ordered provider placeholder snapshot for subsequent execs.
    async fn update_provider_environment(
        &self,
        generation: u64,
        revision: u64,
        provider_env: &HashMap<String, String>,
        provider_files: &HashMap<String, String>,
    ) -> Result<Response, BackendError> {
        let mut state = self.state.lock().await;
        let executor = state.executor.clone().ok_or_else(|| {
            BackendError::Denied("the agent must run before provider updates".to_owned())
        })?;
        executor.check_active().await?;
        if generation <= state.provider_generation {
            return Ok(Response::ProviderEnvironmentUpdated {
                revision: state.provider_revision,
                generation: state.provider_generation,
                applied: false,
            });
        }
        if self
            .descriptor
            .execution
            .as_ref()
            .is_none_or(|profile| profile.proxy_addr.is_none())
            && (!provider_env.is_empty() || !provider_files.is_empty())
        {
            return Err(no_providers());
        }
        if generation > 1024 {
            return Err(BackendError::Unavailable(
                "native provider publication budget exhausted".into(),
            ));
        }
        let snapshot = crate::workspace::provider_snapshot(
            &self.descriptor.container_dir,
            provider_env,
            provider_files,
        )?;
        executor.update_provider_environment(snapshot).await?;
        state.provider_generation = generation;
        state.provider_revision = revision;
        Ok(Response::ProviderEnvironmentUpdated {
            revision,
            generation,
            applied: true,
        })
    }

    async fn exec(&self, spec: &wire::ExecSpecWire) -> Result<Response, BackendError> {
        let mut state = self.state.lock().await;
        let executor = state
            .executor
            .clone()
            .ok_or_else(|| BackendError::Denied("exec requires a running agent".to_owned()))?;
        retire_finished_execs(&mut state).await;
        let process = executor.spawn(ExecSpec::from(spec.clone())).await?;
        let pty = process.is_terminal();
        let process_id = format!(
            "{}:exec:{}",
            self.descriptor.generation,
            uuid::Uuid::new_v4().simple()
        );
        state.execs.insert(process_id.clone(), process);
        state.exec_order.push_back(process_id.clone());
        Ok(Response::ExecStarted { process_id, pty })
    }

    /// Close admission, kill every workload process of this account and end
    /// the session. Process groups alone cannot contain descendants that fork
    /// and establish another session, so the whole account is swept.
    async fn terminate_boundary(&self) -> Result<Response, BackendError> {
        let executor = {
            let mut state = self.state.lock().await;
            state.terminal = true;
            state.executor.clone()
        };
        self.registry.mark_terminal();
        if let Some(executor) = executor {
            let _group_result = executor.terminate_all().await;
        }
        let uid = DedicatedUid::new(self.descriptor.uid, self.operator_uid)
            .map_err(|error| BackendError::Terminated(error.to_string()))?;
        let swept = tokio::task::spawn_blocking(move || sweep_account(uid))
            .await
            .map_err(|error| BackendError::Terminated(format!("native cleanup task: {error}")))?;
        self.ended.send_replace(true);
        swept.map(|()| Response::BoundaryTerminated)
    }
}

fn sweep_account(uid: DedicatedUid) -> Result<(), BackendError> {
    match uid::sweep_own_uid_peers(uid, Duration::from_secs(10)) {
        Ok(true) => Ok(()),
        Ok(false) => Err(BackendError::Terminated(
            "dedicated account still has workload processes; helper must quarantine it".to_owned(),
        )),
        Err(error) => Err(BackendError::Terminated(error.to_string())),
    }
}

/// Drop the oldest finished execs once the table is full. A running exec,
/// and one whose group is not yet cleaned, always stays.
async fn retire_finished_execs(state: &mut State) {
    let mut index = 0;
    while state.execs.len() >= FINISHED_EXEC_CAPACITY && index < state.exec_order.len() {
        let id = &state.exec_order[index];
        let finished = match state.execs.get(id) {
            Some(process) => process.is_reaped().await,
            None => true,
        };
        if finished {
            if let Some(id) = state.exec_order.remove(index) {
                state.execs.remove(&id);
            }
        } else {
            index += 1;
        }
    }
}

fn check_exec_deadline(deadline: Option<u64>) -> Result<(), BackendError> {
    let deadline = deadline.ok_or_else(|| {
        BackendError::Descriptor("exec requires an admission deadline".to_owned())
    })?;
    let now = wire::unix_time_millis()
        .map_err(|error| BackendError::Unavailable(format!("read clock: {error}")))?;
    let window = wire::EXEC_REQUEST_RETRY_WINDOW + EXEC_DEADLINE_SKEW;
    let latest = now.saturating_add(u64::try_from(window.as_millis()).unwrap_or(u64::MAX));
    if deadline <= now || deadline > latest {
        return Err(BackendError::Denied(
            "exec admission deadline has passed or is out of range".to_owned(),
        ));
    }
    Ok(())
}

fn no_providers() -> BackendError {
    BackendError::Unsupported(
        "offline App Sandbox does not accept provider credentials, environment or files".to_owned(),
    )
}

fn error_response(error: &BackendError) -> Response {
    let kind = match error {
        BackendError::Descriptor(_) => BoundaryErrorKind::Invalid,
        BackendError::Denied(_) => BoundaryErrorKind::Denied,
        BackendError::Unavailable(_) => BoundaryErrorKind::Unavailable,
        BackendError::Unsupported(_) => BoundaryErrorKind::Unsupported,
        BackendError::Terminated(_) => BoundaryErrorKind::Terminated,
        BackendError::Attach(_) | BackendError::Confirm(_) | BackendError::Process(_) => {
            BoundaryErrorKind::Process
        }
    };
    Response::Error {
        kind,
        message: error.to_string(),
    }
}

/// Stream a process's standard I/O, then its exit status.
///
/// An exec ends when its leader exits: its group, or terminal session, is
/// killed so that a background child cannot hold the output open, the output
/// already written is drained, and the leader's status follows. The main
/// process's output instead runs until the last writer closes it.
async fn pump_process(process: Arc<NativeProcess>, exec: bool, stream: DuplexStream) {
    // A retried Exec or a second attachment finds the I/O already taken; it
    // still receives the exit status.
    let attachment = process.attach().await.ok();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (stdin, stdout, stderr) = match attachment {
        Some(ProcessAttachment {
            stdin,
            stdout,
            stderr,
            ..
        }) => (Some(stdin), Some(stdout), stderr),
        None => (None, None, None),
    };
    let input = tokio::spawn(async move {
        let Some(mut stdin) = stdin else {
            return;
        };
        loop {
            match wire::read_stream_frame(&mut reader).await {
                Ok(Some((wire::STREAM_STDIN, payload))) => {
                    if stdin.write_all(&payload).await.is_err() {
                        return;
                    }
                }
                // Dropping the writer closes the process's input.
                Ok(Some((wire::STREAM_STDIN_CLOSED, _))) => return,
                // Only an explicit close ends input. Keep it open until the
                // output side finishes and aborts this task.
                _ => std::future::pending::<()>().await,
            }
        }
    });
    let status = forward_output(&process, exec, stdout, stderr, &mut writer).await;
    input.abort();
    let status = match status {
        Ok(status) => status,
        Err(error) => {
            tracing::debug!(%error, "process output ended without a status");
            return;
        }
    };
    if let Ok(payload) = protobuf::encode(&ExitStatusWire::from(status)) {
        let _ = wire::write_stream_frame(&mut writer, wire::STREAM_EXIT, &payload).await;
    }
    let _ = writer.shutdown().await;
}

async fn forward_output(
    process: &NativeProcess,
    exec: bool,
    mut stdout: Option<openshell_isolation_interface::contract::BoundaryOutput>,
    mut stderr: Option<openshell_isolation_interface::contract::BoundaryOutput>,
    writer: &mut (impl AsyncWrite + Unpin),
) -> Result<BoundaryExitStatus, BackendError> {
    let mut out = vec![0_u8; OUTPUT_BUFFER_BYTES];
    let mut err = vec![0_u8; OUTPUT_BUFFER_BYTES];
    let mut status = None;
    let write_failed =
        |error: std::io::Error| BackendError::Process(format!("forward process output: {error}"));
    while stdout.is_some() || stderr.is_some() {
        tokio::select! {
            read = read_some(&mut stdout, &mut out) => match read {
                Ok(0) | Err(_) => stdout = None,
                Ok(count) => wire::write_stream_frame(writer, wire::STREAM_STDOUT, &out[..count])
                    .await
                    .map_err(write_failed)?,
            },
            read = read_some(&mut stderr, &mut err) => match read {
                Ok(0) | Err(_) => stderr = None,
                Ok(count) => wire::write_stream_frame(writer, wire::STREAM_STDERR, &err[..count])
                    .await
                    .map_err(write_failed)?,
            },
            exited = process.wait(), if exec && status.is_none() => {
                status = Some(exited?);
                process.terminate().await?;
            }
        }
    }
    let status = match status {
        Some(status) => status,
        None => process.wait().await?,
    };
    if exec {
        // Clean the group even when the output closed before the leader
        // exited; this is a no-op once the leader is reaped.
        process.terminate().await?;
    }
    Ok(status)
}

/// Read from an open stream; a closed one never becomes ready.
async fn read_some(
    stream: &mut Option<openshell_isolation_interface::contract::BoundaryOutput>,
    buffer: &mut [u8],
) -> std::io::Result<usize> {
    match stream {
        Some(stream) => stream.read(buffer).await,
        None => std::future::pending().await,
    }
}

fn tls_acceptor(tls: &SandboxTlsMaterial) -> Result<tokio_rustls::TlsAcceptor, BackendError> {
    let invalid = |error: String| BackendError::Descriptor(format!("backend TLS: {error}"));
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certificates = CertificateDer::pem_reader_iter(tls.certificate_chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| invalid(error.to_string()))?;
    let key = PrivateKeyDer::pem_reader_iter(tls.private_key_pem.as_bytes())
        .next()
        .transpose()
        .map_err(|error| invalid(error.to_string()))?
        .ok_or_else(|| invalid("missing private key".to_owned()))?;
    let mut config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(certificates, key)
            .map_err(|error| invalid(error.to_string()))?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

fn set_private(socket: &Path) -> Result<(), BackendError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| BackendError::Unavailable(format!("protect backend socket: {error}")))
}

fn lock<T>(mutex: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The per-connection gRPC service.
#[derive(Clone)]
struct Service {
    boundary: Arc<AppSandboxBoundary>,
    connection: SandboxConnectionId,
}

impl Service {
    /// Authenticate a stream, require an opened route, and check its binding.
    async fn bind<F: ProtocolFrame>(
        &self,
        request: RpcRequest<Streaming<F>>,
    ) -> Result<(Streaming<F>, SandboxProtocolPrincipal), Status> {
        let principal = self.boundary.authenticate(self.connection, &request)?;
        if !self.boundary.connection(self.connection).opened {
            return Err(Status::failed_precondition(
                "open a boundary before opening Sandbox Protocol streams",
            ));
        }
        let mut inbound = request.into_inner();
        let frame = tokio::time::timeout(BINDING_TIMEOUT, inbound.message())
            .await
            .map_err(|_| Status::deadline_exceeded("boundary binding frame timed out"))??;
        let generation = self.boundary.descriptor.generation.to_string();
        match frame.as_ref().and_then(F::boundary_id) {
            Some(id) if id == generation => Ok((inbound, principal)),
            Some(_) => Err(Status::permission_denied(
                "boundary handle does not match this runtime",
            )),
            None => Err(Status::invalid_argument(
                "first Sandbox Protocol frame must bind a boundary",
            )),
        }
    }
}

#[tonic::async_trait]
impl IsolationBackend for Service {
    async fn describe(
        &self,
        request: RpcRequest<DescribeIsolationBackendRequest>,
    ) -> Result<RpcResponse<DescribeIsolationBackendResponse>, Status> {
        // The shared metadata includes optional features of the built-in runtime.
        // Only advertise the base protocol implemented by this boundary.
        let mut backend = isolation_protocol::metadata(BACKEND_NAME);
        backend
            .supported_capabilities
            .retain(|capability| capability == isolation_protocol::SANDBOX_PROTOCOL_CAPABILITY);
        isolation_protocol::negotiate(&backend, request.into_inner().supervisor)?;
        self.boundary
            .update_connection(self.connection, |state| state.negotiated = true);
        Ok(RpcResponse::new(DescribeIsolationBackendResponse {
            backend: Some(backend),
        }))
    }

    async fn open_boundary(
        &self,
        request: RpcRequest<OpenBoundaryRequest>,
    ) -> Result<RpcResponse<OpenBoundaryResponse>, Status> {
        self.boundary.authenticate(self.connection, &request)?;
        if !self.boundary.connection(self.connection).negotiated {
            return Err(Status::failed_precondition(
                "negotiate isolation capabilities before opening a boundary",
            ));
        }
        let request = request.into_inner();
        if request.backend_name != BACKEND_NAME
            || request.session_id != self.boundary.descriptor.session_id.to_string()
            || request.driver_descriptor != self.boundary.payload
        {
            return Err(Status::permission_denied(
                "boundary launch identity does not match this runtime",
            ));
        }
        self.boundary
            .update_connection(self.connection, |state| state.opened = true);
        Ok(RpcResponse::new(OpenBoundaryResponse {
            boundary_id: self.boundary.descriptor.generation.to_string(),
            outcome: LaunchOutcome::Fresh as i32,
        }))
    }

    async fn suspend_boundary(
        &self,
        request: RpcRequest<SuspendBoundaryRequest>,
    ) -> Result<RpcResponse<SuspendBoundaryResponse>, Status> {
        self.boundary.authenticate(self.connection, &request)?;
        Err(Status::unimplemented(
            "App Sandbox boundaries cannot be suspended",
        ))
    }

    async fn resume_boundary(
        &self,
        request: RpcRequest<ResumeBoundaryRequest>,
    ) -> Result<RpcResponse<OpenBoundaryResponse>, Status> {
        self.boundary.authenticate(self.connection, &request)?;
        Err(Status::unimplemented(
            "App Sandbox boundaries cannot be resumed",
        ))
    }
}

type FrameStream<F> = ReceiverStream<Result<F, Status>>;

#[tonic::async_trait]
impl SandboxProtocol for Service {
    type ExchangeStream = FrameStream<ExchangeFrame>;
    type MediateStream = FrameStream<MediateFrame>;

    async fn exchange(
        &self,
        request: RpcRequest<Streaming<ExchangeFrame>>,
    ) -> Result<RpcResponse<Self::ExchangeStream>, Status> {
        let (inbound, principal) = self.bind(request).await?;
        let (stream, response) = bridge(inbound);
        tokio::spawn(Arc::clone(&self.boundary).exchange(principal, stream));
        Ok(RpcResponse::new(response))
    }

    async fn mediate(
        &self,
        request: RpcRequest<Streaming<MediateFrame>>,
    ) -> Result<RpcResponse<Self::MediateStream>, Status> {
        let (inbound, principal) = self.bind(request).await?;
        let (stream, response) = bridge(inbound);
        tokio::spawn(Arc::clone(&self.boundary).mediate(principal, stream));
        Ok(RpcResponse::new(response))
    }
}

/// Adapt one typed gRPC stream to the protocol's framed byte stream, as the
/// upstream client does on its side. The adapter checks frame order.
fn bridge<F: ProtocolFrame>(mut inbound: Streaming<F>) -> (DuplexStream, FrameStream<F>) {
    let (application, transport) = tokio::io::duplex(256 * 1024);
    let (mut reader, mut writer) = tokio::io::split(transport);
    let (outbound, receiver) = tokio::sync::mpsc::channel::<Result<F, Status>>(64);
    // Do not hold the reply sender while the request direction stays open:
    // a finished exchange must still reach the client as end of stream.
    let invalid = outbound.downgrade();
    tokio::spawn(async move {
        let mut mode = Mode::Request;
        loop {
            match inbound.message().await {
                Ok(Some(frame)) => {
                    let data = match frame.receive(&mut mode) {
                        Ok(data) => data,
                        Err(error) => {
                            if let Some(outbound) = invalid.upgrade() {
                                let _ = outbound
                                    .send(Err(Status::invalid_argument(error.to_string())))
                                    .await;
                            }
                            let _ = writer.shutdown().await;
                            return;
                        }
                    };
                    if writer.write_all(&data).await.is_err() {
                        return;
                    }
                }
                Ok(None) => {
                    let _ = writer.shutdown().await;
                    return;
                }
                Err(_) => return,
            }
        }
    });
    tokio::spawn(async move {
        let mut mode = Mode::Response;
        loop {
            match F::send(&mut reader, &mut mode).await {
                Ok(Some(frame)) => {
                    if outbound.send(Ok(frame)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => return,
                Err(error) => {
                    let _ = outbound
                        .send(Err(Status::invalid_argument(error.to_string())))
                        .await;
                    return;
                }
            }
        }
    });
    (application, ReceiverStream::new(receiver))
}

/// A served TLS connection. Dropping it ends that connection's server and
/// removes the connection from the attachment registry.
struct ConnectionIo {
    stream: tokio_rustls::server::TlsStream<tokio::net::UnixStream>,
    _alive: watch::Sender<()>,
    _disconnect: Disconnect,
}

struct Disconnect {
    boundary: std::sync::Weak<AppSandboxBoundary>,
    id: SandboxConnectionId,
}

impl Drop for Disconnect {
    fn drop(&mut self) {
        if let Some(boundary) = self.boundary.upgrade() {
            boundary.disconnect(self.id);
        }
    }
}

impl tonic::transport::server::Connected for ConnectionIo {
    type ConnectInfo = ();
    fn connect_info(&self) -> Self::ConnectInfo {}
}

impl AsyncRead for ConnectionIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for ConnectionIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, data)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// The backend socket's path in a supervisor runtime directory.
#[must_use]
pub fn socket_path(runtime_directory: &Path) -> PathBuf {
    runtime_directory.join(crate::helper::BACKEND_SOCKET_NAME)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use async_trait::async_trait;
    use openshell_core::isolation_registration::SandboxTransport;
    use openshell_core::jwt::{
        CredentialEpoch, SandboxRuntimeIdentity, SessionBearerTokenSlot, SessionJwtIssuer,
        SessionRotation, SessionVerificationKey,
    };
    use openshell_core::provider_credentials::ProviderCredentialState;
    use openshell_isolation_interface::AgentSpec;
    use openshell_isolation_interface::contract::{BackendDescriptor, SandboxContext};
    use openshell_sandbox_backend::OpenShellRuntimeBackend;
    use openshell_sandbox_backend::boundary_protocol::{
        SandboxRuntimeDescriptor, generate_sandbox_tls_material,
    };

    use super::*;
    use crate::backend::{NativeLaunchEvidence, NativePreflightEvidence, test_descriptor};
    use crate::process::test_child;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Confirmation is never reached: attach fails first outside the account.
    struct NoCollector;

    #[async_trait]
    impl NativePreflightCollector for NoCollector {
        async fn collect(
            &self,
            _descriptor: &NativeDescriptor,
        ) -> Result<NativePreflightEvidence, BackendError> {
            Err(BackendError::Unavailable("test collector".to_owned()))
        }

        async fn collect_launch(
            &self,
            _descriptor: &NativeDescriptor,
        ) -> Result<NativeLaunchEvidence, BackendError> {
            Err(BackendError::Unavailable("test collector".to_owned()))
        }
    }

    struct Gateway {
        issuer: SessionJwtIssuer,
        key: SessionVerificationKey,
    }

    fn gateway() -> Result<Gateway, Box<dyn std::error::Error>> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        Ok(Gateway {
            issuer: SessionJwtIssuer::from_ed25519_pem(
                key.serialize_pem().as_bytes(),
                "test-key",
                "test-gateway",
                None,
                Arc::new(SystemJwtClock),
            )?,
            key: SessionVerificationKey {
                key_id: "test-key".to_owned(),
                public_key_pem: key.public_key_pem().into_bytes(),
            },
        })
    }

    struct Served {
        boundary: Arc<AppSandboxBoundary>,
        runtime: SandboxRuntimeDescriptor,
        gateway: Gateway,
        bundle: SupervisorAuthBundle,
        server: tokio::task::JoinHandle<()>,
        _directory: tempfile::TempDir,
    }

    impl Drop for Served {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    fn bundle_for(
        gateway: &Gateway,
        descriptor: &NativeDescriptor,
        auth_epoch: CredentialEpoch,
    ) -> Result<SupervisorAuthBundle, Box<dyn std::error::Error>> {
        let minted = gateway.issuer.mint_pair(&SandboxRuntimeIdentity {
            sandbox_id: SandboxId::parse(descriptor.sandbox_id.clone())?,
            runtime_generation: descriptor.generation.clone(),
            auth_epoch,
        })?;
        Ok(SupervisorAuthBundle {
            session_id: descriptor.session_id,
            runtime_generation: descriptor.generation.clone(),
            session_rotation: SessionRotation::new(1)?,
            auth_epoch,
            gateway_token: minted.gateway.token,
            gateway_expires_at: minted.gateway.expires_at,
            sandbox_token: minted.sandbox.token,
            sandbox_expires_at: minted.sandbox.expires_at,
            ssh_host_private_key: None,
            traces_otlp_headers: None,
            ocsf_otlp_headers: None,
            agent_otlp_headers: None,
            otlp_tls: Vec::new(),
            traces_otlp_tls: None,
            ocsf_otlp_tls: None,
            agent_otlp_tls: None,
        })
    }

    fn serve() -> Result<Served, Box<dyn std::error::Error>> {
        let descriptor = test_descriptor()?;
        let gateway = gateway()?;
        let bundle = bundle_for(&gateway, &descriptor, CredentialEpoch::new(1)?)?;
        let tls = generate_sandbox_tls_material(descriptor.session_id)?;
        let boundary = AppSandboxBoundary::bind(BoundaryInputs {
            launch_proof: AuthenticatedNativeLaunchProof::test_fixture(
                descriptor.uid,
                descriptor.gid,
            ),
            descriptor,
            operator_uid: 501,
            collector: Arc::new(NoCollector),
            workload_environment: BTreeMap::new(),
            managed_environment: BTreeMap::new(),
            auth: bundle.clone(),
            gateway: GatewayVerification {
                gateway_id: "test-gateway".to_owned(),
                verification_keys: vec![gateway.key.clone()],
            },
        })?;
        let directory = tempfile::tempdir()?;
        let socket = socket_path(directory.path());
        let server = boundary.serve(&socket, &tls)?;
        let runtime = boundary
            .delegated_launch(SandboxTlsClientConfig {
                server_name: tls.server_name.clone(),
                trust_anchor_pem: tls.trust_anchor_pem.clone(),
            })
            .runtime_descriptor(SandboxTransport::Unix {
                socket_path: socket,
            })?;
        Ok(Served {
            boundary,
            runtime,
            gateway,
            bundle,
            server,
            _directory: directory,
        })
    }

    fn bearer(
        bundle: &SupervisorAuthBundle,
    ) -> Result<SessionBearerTokenSlot, Box<dyn std::error::Error>> {
        Ok(SessionBearerTokenSlot::new(
            bundle.sandbox_token.clone(),
            bundle.sandbox_expires_at,
            bundle.auth_epoch,
        )?)
    }

    async fn discover(
        served: &Served,
        bearer: SessionBearerTokenSlot,
    ) -> Result<(Option<String>, bool), BackendError> {
        OpenShellRuntimeBackend::discover_registered_policy(
            BACKEND_NAME.to_owned(),
            served.runtime.clone(),
            served.boundary.driver_descriptor().to_vec(),
            bearer,
            Duration::from_secs(10),
        )
        .await
    }

    #[tokio::test]
    async fn describe_declines_optional_runtime_capabilities() -> TestResult {
        let served = serve()?;
        let service = Service {
            boundary: Arc::clone(&served.boundary),
            connection: SandboxConnectionId::new(),
        };
        for capability in [
            isolation_protocol::PROCESS_EVENTS_CAPABILITY,
            isolation_protocol::SUPERVISOR_TAKEOVER_CAPABILITY,
        ] {
            let mut supervisor = isolation_protocol::supervisor_metadata("openshell/supervisor");
            supervisor.required_capabilities.push(capability.to_owned());
            let result = service
                .describe(RpcRequest::new(DescribeIsolationBackendRequest {
                    supervisor: Some(supervisor),
                }))
                .await;
            let error = result
                .err()
                .ok_or_else(|| format!("accepted {capability}"))?;
            assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        }
        Ok(())
    }

    #[tokio::test]
    async fn upstream_client_reaches_the_backend_and_receives_its_errors() -> TestResult {
        let served = serve()?;
        // The fixture's policy file does not exist, so the backend answers
        // with its own error after TLS, bearer, negotiation and routing pass.
        let error = tokio::time::timeout(
            Duration::from_secs(10),
            discover(&served, bearer(&served.bundle)?),
        )
        .await?
        .err()
        .ok_or("discovery of a missing policy succeeded")?;
        assert!(matches!(error, BackendError::Descriptor(_)), "{error}");
        assert!(error.to_string().contains("native asset"), "{error}");
        Ok(())
    }

    #[tokio::test]
    async fn a_bearer_from_another_gateway_is_rejected() -> TestResult {
        let served = serve()?;
        let descriptor = served.boundary.descriptor.clone();
        let foreign = bundle_for(&gateway()?, &descriptor, served.bundle.auth_epoch)?;
        let error = tokio::time::timeout(
            Duration::from_secs(60),
            discover(&served, bearer(&foreign)?),
        )
        .await?
        .err()
        .ok_or("a foreign bearer was accepted")?;
        assert!(!error.to_string().contains("native asset"), "{error}");
        Ok(())
    }

    #[tokio::test]
    async fn a_bearer_for_a_later_epoch_is_rejected() -> TestResult {
        let served = serve()?;
        let later = bundle_for(
            &served.gateway,
            &served.boundary.descriptor,
            CredentialEpoch::new(2)?,
        )?;
        let mut request = RpcRequest::new(());
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", later.sandbox_token.expose_secret()).parse()?,
        );

        let error = served
            .boundary
            .authenticate(SandboxConnectionId::new(), &request)
            .err()
            .ok_or("a bearer for a later epoch was accepted")?;
        assert_eq!(error.code(), tonic::Code::Unauthenticated);
        Ok(())
    }

    #[tokio::test]
    async fn attach_admits_only_the_native_offline_policy() -> TestResult {
        let served = serve()?;
        let client = OpenShellRuntimeBackend::registered(
            BACKEND_NAME.to_owned(),
            served.runtime.clone(),
            served.boundary.driver_descriptor().to_vec(),
            Arc::new(StdMutex::new(None)),
            ProviderCredentialState::from_environment(
                0,
                HashMap::new(),
                HashMap::new(),
                HashMap::new(),
            ),
            bearer(&served.bundle)?,
        )?;
        let proto = openshell_core::proto::SandboxPolicy {
            version: 1,
            filesystem: Some(openshell_core::proto::FilesystemPolicy {
                include_workdir: true,
                read_only: vec!["/".to_owned()],
                read_write: vec!["/private".to_owned(), "/dev".to_owned()],
            }),
            ..Default::default()
        };
        let admitted = openshell_core::policy::SandboxPolicy::try_from(proto)?;
        let mut widened = admitted.clone();
        widened.filesystem.read_write.push(PathBuf::from("/Users"));
        let descriptor = &served.boundary.descriptor;
        let context = |policy| SandboxContext {
            sandbox_id: descriptor.sandbox_id.clone(),
            session_id: descriptor.session_id,
            policy,
            agent: AgentSpec {
                program: "/usr/bin/true".to_owned(),
                args: Vec::new(),
                workdir: None,
                timeout_secs: 0,
                interactive: false,
                otlp_relay_active: false,
            },
            identity: served.boundary.identity.clone(),
        };
        let envelope = BackendDescriptor {
            backend_name: BACKEND_NAME.to_owned(),
            payload: served.boundary.driver_descriptor().to_vec(),
        };
        let attach = |policy| client.attach(envelope.clone(), context(policy));
        let widened = tokio::time::timeout(Duration::from_secs(10), attach(widened))
            .await?
            .err()
            .ok_or("a widened policy attached")?;
        assert!(
            widened
                .to_string()
                .contains("admitted native offline profile"),
            "{widened}"
        );
        // The admitted policy passes; this test process is not the dedicated
        // account, so the credential check refuses the attachment.
        let admitted = tokio::time::timeout(Duration::from_secs(10), attach(admitted))
            .await?
            .err()
            .ok_or("attached outside the dedicated account")?;
        assert!(
            !admitted
                .to_string()
                .contains("admitted native offline profile"),
            "{admitted}"
        );
        assert!(served.boundary.state.lock().await.policy.is_none());
        Ok(())
    }

    struct Output {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit: Option<BoundaryExitStatus>,
    }

    async fn collect(
        stream: &mut tokio::io::ReadHalf<DuplexStream>,
    ) -> Result<Output, BackendError> {
        let mut output = Output {
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit: None,
        };
        while let Some((channel, payload)) = wire::read_stream_frame(stream)
            .await
            .map_err(|error| BackendError::Process(error.to_string()))?
        {
            match channel {
                wire::STREAM_STDOUT => output.stdout.extend(payload),
                wire::STREAM_STDERR => output.stderr.extend(payload),
                wire::STREAM_EXIT => {
                    let status = protobuf::decode::<ExitStatusWire>(&payload)
                        .map_err(|error| BackendError::Process(error.to_string()))?;
                    output.exit = Some(status.into());
                }
                _ => return Err(BackendError::Process("unexpected channel".to_owned())),
            }
        }
        Ok(output)
    }

    #[tokio::test]
    async fn exec_output_ends_with_the_leader_status_despite_a_background_child() -> TestResult {
        let process = Arc::new(test_child(
            "/bin/sh",
            &["-c", "/bin/sleep 30 & echo out; echo err >&2; exit 3"],
        )?);
        let (backend, supervisor) = tokio::io::duplex(64 * 1024);
        let pump = tokio::spawn(pump_process(Arc::clone(&process), true, backend));
        let (mut reader, _writer) = tokio::io::split(supervisor);
        let output = tokio::time::timeout(Duration::from_secs(10), collect(&mut reader)).await??;
        pump.await?;
        assert_eq!(output.stdout, b"out\n");
        assert_eq!(output.stderr, b"err\n");
        assert_eq!(output.exit, Some(BoundaryExitStatus::Exited(3)));
        assert!(
            process.is_reaped().await,
            "the exec's group was not cleaned"
        );
        Ok(())
    }

    #[tokio::test]
    async fn input_reaches_the_process_until_closed_and_a_retry_gets_the_status() -> TestResult {
        let process = Arc::new(test_child("/bin/cat", &[])?);
        let (backend, supervisor) = tokio::io::duplex(64 * 1024);
        let pump = tokio::spawn(pump_process(Arc::clone(&process), false, backend));
        let (mut reader, mut writer) = tokio::io::split(supervisor);
        wire::write_stream_frame(&mut writer, wire::STREAM_STDIN, b"typed").await?;
        wire::write_stream_frame(&mut writer, wire::STREAM_STDIN_CLOSED, &[]).await?;
        let output = tokio::time::timeout(Duration::from_secs(10), collect(&mut reader)).await??;
        pump.await?;
        assert_eq!(output.stdout, b"typed");
        assert_eq!(output.exit, Some(BoundaryExitStatus::Exited(0)));
        // A retried request finds the I/O taken and still gets the status.
        let (backend, supervisor) = tokio::io::duplex(64 * 1024);
        tokio::spawn(pump_process(process, true, backend));
        let (mut reader, _writer) = tokio::io::split(supervisor);
        let retried = tokio::time::timeout(Duration::from_secs(10), collect(&mut reader)).await??;
        assert!(retried.stdout.is_empty());
        assert_eq!(retried.exit, Some(BoundaryExitStatus::Exited(0)));
        Ok(())
    }

    #[test]
    fn exec_admission_requires_a_current_deadline() -> TestResult {
        let now = wire::unix_time_millis()?;
        assert!(check_exec_deadline(None).is_err());
        assert!(check_exec_deadline(Some(now.saturating_sub(1))).is_err());
        assert!(check_exec_deadline(Some(now + 10_000)).is_ok());
        assert!(check_exec_deadline(Some(now + 120_000)).is_err());
        Ok(())
    }

    #[test]
    fn the_ledger_forgets_the_oldest_reply_first() {
        let mut ledger = Ledger::default();
        for index in 0..=LEDGER_CAPACITY {
            ledger.insert(index.to_string(), String::new(), Response::Signaled);
        }
        assert!(ledger.get("0").is_none());
        assert!(ledger.get("1").is_some());
        assert!(ledger.get(&LEDGER_CAPACITY.to_string()).is_some());
        assert_eq!(ledger.entries.len(), LEDGER_CAPACITY);
    }

    #[test]
    fn errors_keep_their_kind_across_the_protocol() {
        for (error, expected) in [
            (
                BackendError::Descriptor(String::new()),
                BoundaryErrorKind::Invalid,
            ),
            (
                BackendError::Denied(String::new()),
                BoundaryErrorKind::Denied,
            ),
            (
                BackendError::Unsupported(String::new()),
                BoundaryErrorKind::Unsupported,
            ),
            (
                BackendError::Terminated(String::new()),
                BoundaryErrorKind::Terminated,
            ),
            (
                BackendError::Confirm(String::new()),
                BoundaryErrorKind::Process,
            ),
        ] {
            assert!(matches!(
                error_response(&error),
                Response::Error { kind, .. } if kind == expected
            ));
        }
    }
}
