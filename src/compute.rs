// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OpenShell compute RPCs backed by a native macOS runtime manager.
//!
//! The adapter checks operator admission before invoking the manager. The
//! manager owns policy validation and process isolation, including the durable
//! metadata needed to reject unsafe restart requests. Platform observations
//! never return provisioning inputs, which may contain launch credentials.

use std::{pin::Pin, sync::Arc};

use futures::{Stream, StreamExt};
use openshell_core::{
    extension_protocol::{
        COMPUTE_ISOLATION_BACKEND, COMPUTE_LAUNCH_AUTHENTICATION, ExtensionFamily,
        extension_metadata, validate_gateway_metadata,
    },
    proto::compute::v1::{
        AuthenticateSandboxRequest, AuthenticateSandboxResponse, CreateSandboxRequest,
        CreateSandboxResponse, DeleteSandboxRequest, DeleteSandboxResponse, DeleteWorkspaceRequest,
        DeleteWorkspaceResponse, DriverSandbox, EnsureWorkspaceRequest, EnsureWorkspaceResponse,
        GetCapabilitiesRequest, GetCapabilitiesResponse, GetSandboxRequest, GetSandboxResponse,
        IsolationBackendRegistration, ListSandboxesRequest, ListSandboxesResponse,
        StartSandboxRequest, StartSandboxResponse, StopSandboxRequest, StopSandboxResponse,
        SuspendSandboxRequest, SuspendSandboxResponse, ValidateSandboxCreateRequest,
        ValidateSandboxCreateResponse, WatchSandboxesEvent, WatchSandboxesRequest,
        compute_driver_server::ComputeDriver, watch_sandboxes_event,
    },
    resource_admission::{
        CONFIG_USED_LABEL, DriverAdmissionConfig, check_config_provenance,
        check_sandbox_driver_config,
    },
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

/// The isolation backend every supervisor of this driver serves. The gateway
/// selects it with `isolation_backend` in the driver's configuration.
pub const ISOLATION_BACKEND: &str = "macos-appsandbox";

/// Paths required by the native runtime, shared with supervisor composition.
pub fn filesystem_baseline() -> openshell_core::filesystem_baseline::FilesystemBaseline {
    openshell_core::filesystem_baseline::FilesystemBaseline {
        read_only: ["/System", "/usr", "/bin", "/sbin"]
            .map(str::to_owned)
            .into(),
        read_write: vec!["/dev".into()],
    }
}

/// Maximum pending observations per gateway watcher.
///
/// Runtime managers should use this capacity when creating their bounded
/// receiver. A watcher that misses events must receive an error and reconnect
/// for a fresh snapshot instead of silently continuing after a gap.
pub const WATCH_CAPACITY: usize = 128;

/// A bounded stream of platform observations, including terminal watch errors.
pub type RuntimeWatch = mpsc::Receiver<Result<WatchSandboxesEvent, Status>>;

/// The resource identity and observed evidence produced by one launch.
///
/// The manager must retain `sandbox` for subsequent get/list/watch calls. Its
/// status carries the resolved workload identity and generation fence evidence;
/// the pinned protocol returns only `runtime_identity` from create/start RPCs.
pub struct RuntimeLaunch {
    /// Stable compute resource identity, never a bearer credential.
    pub runtime_identity: String,
    /// Snapshot whose status describes the newly created runtime generation.
    pub sandbox: DriverSandbox,
}

/// Process lifecycle and policy admission required by the compute adapter.
///
/// Implementations must keep launch credentials out of errors, observations,
/// and logs. They must reject unsupported policy and configuration fields,
/// including unknown fields in either platform or driver configuration. A
/// successful launch means the platform is ready; supervisor authentication
/// still determines OpenShell runtime readiness.
#[tonic::async_trait]
pub trait RuntimeControl: Send + Sync + 'static {
    /// Check every provisioning input without changing runtime state.
    ///
    /// Validation must work before launch credentials are minted. Creating a
    /// runtime must additionally require the credentials needed by its protocol.
    /// Reject policy or configuration that the runtime cannot enforce.
    async fn validate(&self, sandbox: &DriverSandbox) -> Result<(), Status>;

    /// Resolve the immutable forwarding envelope from validated runtime options.
    fn ingress_admission(
        &self,
        _sandbox: &DriverSandbox,
    ) -> Result<openshell_core::proto::SandboxIngressAdmission, Status> {
        Ok(openshell_core::proto::SandboxIngressAdmission {
            scope: openshell_core::proto::IngressScope::Unsupported as i32,
            ..Default::default()
        })
    }

    /// Provision a validated sandbox and retain its observed identity/evidence.
    ///
    /// The adapter sets the reserved admission-provenance label after checking
    /// caller input. Persist it separately from user-controlled configuration.
    /// Isolation or launch failures abort provisioning.
    async fn create(&self, sandbox: DriverSandbox) -> Result<RuntimeLaunch, Status>;

    /// Start a retained sandbox using the exact gateway generation and secrets.
    ///
    /// Retries of one generation must not create multiple workloads. A changed
    /// expected identity must be rejected before launching a process. Recheck
    /// durable policy and admission data under the manager's lifecycle lock.
    /// Invalid retained resources or launch inputs must fail before execution.
    async fn start(&self, request: StartSandboxRequest) -> Result<RuntimeLaunch, Status>;

    /// Stop the named workload and its descendants without deleting its state.
    /// Report incomplete process cleanup as an error.
    async fn stop(&self, request: StopSandboxRequest) -> Result<(), Status>;

    /// Delete a retained resource; report whether this call removed one.
    /// Failure to stop or remove the resource is an error.
    async fn delete(&self, request: DeleteSandboxRequest) -> Result<bool, Status>;

    /// Return an observed snapshot, or `NotFound` for a missing resource.
    ///
    /// Internal snapshots must retain the template's reserved provenance label.
    /// The adapter removes the entire spec before returning a snapshot over RPC.
    async fn get(&self, request: GetSandboxRequest) -> Result<DriverSandbox, Status>;

    /// Return current platform snapshots, propagating enumeration failures.
    async fn list(&self) -> Result<Vec<DriverSandbox>, Status>;

    /// Ensure the named workspace exists without accepting arbitrary host paths.
    /// Invalid names and filesystem failures are errors.
    async fn ensure_workspace(&self, workspace: String) -> Result<(), Status>;

    /// Delete an empty workspace while preserving any live sandbox resources.
    /// Returns an error when the workspace is occupied or cannot be removed.
    async fn delete_workspace(&self, workspace: String) -> Result<(), Status>;

    /// Subscribe to a bounded observation stream, with an initial snapshot.
    ///
    /// Register the subscription before reading the snapshot to prevent missed
    /// transitions. Send an error on lag or observation failure, then close the
    /// sender. Returns an error if a consistent subscription cannot be created.
    async fn watch(&self) -> Result<RuntimeWatch, Status>;
}

/// Compute-driver service that delegates native lifecycle operations.
pub struct AppSandboxComputeDriver<R> {
    runtime: Arc<R>,
    admission: DriverAdmissionConfig,
}

impl<R> Clone for AppSandboxComputeDriver<R> {
    fn clone(&self) -> Self {
        Self {
            runtime: Arc::clone(&self.runtime),
            admission: self.admission.clone(),
        }
    }
}

impl<R: RuntimeControl> AppSandboxComputeDriver<R> {
    /// Construct the service with the operator policy acknowledged to OpenShell.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument` if the admission policy is malformed.
    pub fn new(runtime: Arc<R>, admission: DriverAdmissionConfig) -> Result<Self, Status> {
        admission.validate().map_err(Status::invalid_argument)?;
        Ok(Self { runtime, admission })
    }

    fn capabilities(&self) -> GetCapabilitiesResponse {
        let mut extension = extension_metadata(
            ExtensionFamily::Compute,
            "openshell-driver-appsandbox",
            env!("CARGO_PKG_VERSION"),
            [
                COMPUTE_LAUNCH_AUTHENTICATION.to_owned(),
                COMPUTE_ISOLATION_BACKEND.to_owned(),
                openshell_core::extension_protocol::COMPUTE_LAUNCH_POLICY.to_owned(),
                openshell_core::extension_protocol::COMPUTE_PROXY_FILESYSTEM_BASELINE.to_owned(),
                openshell_core::extension_protocol::COMPUTE_INGRESS_ADMISSION.to_owned(),
                openshell_core::extension_protocol::COMPUTE_RESOURCE_CONTRACT.to_owned(),
            ],
        );
        // Every launch needs the gateway-signed credentials; the gateway
        // refuses to start without a signing key instead of launching blind.
        extension.required_capabilities.extend([
            COMPUTE_LAUNCH_AUTHENTICATION.to_owned(),
            openshell_core::extension_protocol::COMPUTE_LAUNCH_POLICY.to_owned(),
            openshell_core::extension_protocol::COMPUTE_PROXY_FILESYSTEM_BASELINE.to_owned(),
            openshell_core::extension_protocol::COMPUTE_INGRESS_ADMISSION.to_owned(),
            openshell_core::extension_protocol::COMPUTE_RESOURCE_CONTRACT.to_owned(),
        ]);
        GetCapabilitiesResponse {
            driver_name: "appsandbox".into(),
            driver_version: env!("CARGO_PKG_VERSION").into(),
            default_image: "appsandbox:native".into(),
            // The root helper owns compute independently of the gateway.
            // Opting into VM-style shutdown/start sweeps would stop a live
            // generation and then attempt to replay its consumed launch epoch.
            gateway_manages_lifecycle: false,
            supports_sandbox_authentication: false,
            driver_reports_runtime_readiness: false,
            resource_capabilities: Some(crate::resources::capabilities()),
            proxy_filesystem_baseline: Some(filesystem_baseline().into()),
            rootfs_tar_staging_dir: String::new(),
            rootfs_tar_max_bytes: 0,
            extension: Some(extension),
            resource_admission_policy: self.admission.acknowledgement(),
        }
    }

    async fn validate_create(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        require_isolation_backend(
            sandbox
                .spec
                .as_ref()
                .and_then(|spec| spec.isolation_backend.as_ref()),
        )?;
        check_sandbox_driver_config(self.admission.allow_driver_config, sandbox)?;
        if sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .is_some_and(|template| template.labels.contains_key(CONFIG_USED_LABEL))
        {
            return Err(Status::invalid_argument(
                "caller labels contain reserved admission provenance",
            ));
        }
        openshell_core::resource_contract::validate_request(
            sandbox,
            Some(&crate::resources::capabilities()),
            true,
        )
        .map_err(Status::invalid_argument)?;
        self.runtime.validate(sandbox).await
    }

    async fn validate_start_provenance(&self, request: &StartSandboxRequest) -> Result<(), Status> {
        let sandbox = self
            .runtime
            .get(GetSandboxRequest {
                sandbox_id: request.sandbox_id.clone(),
                name: request.name.clone(),
            })
            .await?;
        check_observed_identifier(&request.sandbox_id, &request.name, &sandbox)?;
        let recorded = sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .and_then(|template| template.labels.get(CONFIG_USED_LABEL))
            .map(String::as_str);
        check_config_provenance(self.admission.allow_driver_config, recorded)
    }
}

#[tonic::async_trait]
impl<R: RuntimeControl> ComputeDriver for AppSandboxComputeDriver<R> {
    type WatchSandboxesStream =
        Pin<Box<dyn Stream<Item = Result<WatchSandboxesEvent, Status>> + Send + 'static>>;

    async fn get_capabilities(
        &self,
        request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<GetCapabilitiesResponse>, Status> {
        let capabilities = self.capabilities();
        validate_gateway_metadata(
            ExtensionFamily::Compute,
            "appsandbox",
            capabilities.extension.as_ref(),
            request.into_inner().gateway,
        )
        .map_err(|error| Status::failed_precondition(error.to_string()))?;
        Ok(Response::new(capabilities))
    }

    async fn authenticate_sandbox(
        &self,
        _request: Request<AuthenticateSandboxRequest>,
    ) -> Result<Response<AuthenticateSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "appsandbox uses gateway-issued launch credentials",
        ))
    }

    async fn validate_sandbox_create(
        &self,
        request: Request<ValidateSandboxCreateRequest>,
    ) -> Result<Response<ValidateSandboxCreateResponse>, Status> {
        let sandbox = required_sandbox(request.into_inner().sandbox)?;
        self.validate_create(&sandbox).await?;
        Ok(Response::new(ValidateSandboxCreateResponse {
            ingress_admission: Some(self.runtime.ingress_admission(&sandbox)?),
        }))
    }

    async fn create_sandbox(
        &self,
        request: Request<CreateSandboxRequest>,
    ) -> Result<Response<CreateSandboxResponse>, Status> {
        let mut sandbox = required_sandbox(request.into_inner().sandbox)?;
        // Direct callers can skip ValidateSandboxCreate. Revalidate here before
        // any provisioning call so that the preflight RPC is never a bypass.
        self.validate_create(&sandbox).await?;
        let template = sandbox
            .spec
            .as_mut()
            .and_then(|spec| spec.template.as_mut())
            .ok_or_else(|| Status::invalid_argument("sandbox template is required"))?;
        let config_used = template
            .driver_config
            .as_ref()
            .is_some_and(|config| !config.fields.is_empty());
        template
            .labels
            .insert(CONFIG_USED_LABEL.into(), config_used.to_string());
        let launched = self.runtime.create(sandbox).await?;
        Ok(Response::new(CreateSandboxResponse {
            runtime_identity: launched.runtime_identity,
        }))
    }

    async fn start_sandbox(
        &self,
        request: Request<StartSandboxRequest>,
    ) -> Result<Response<StartSandboxResponse>, Status> {
        let request = request.into_inner();
        if request.resume || request.restart_if_restore_fails {
            return Err(Status::unimplemented(
                "appsandbox does not resume saved memory",
            ));
        }
        require_identifier(&request.sandbox_id, &request.name)?;
        require_isolation_backend(request.isolation_backend.as_ref())?;
        self.validate_start_provenance(&request).await?;
        let launched = self.runtime.start(request).await?;
        Ok(Response::new(StartSandboxResponse {
            runtime_identity: launched.runtime_identity,
        }))
    }

    async fn stop_sandbox(
        &self,
        request: Request<StopSandboxRequest>,
    ) -> Result<Response<StopSandboxResponse>, Status> {
        let request = request.into_inner();
        require_identifier(&request.sandbox_id, &request.name)?;
        self.runtime.stop(request).await?;
        Ok(Response::new(StopSandboxResponse {}))
    }

    async fn suspend_sandbox(
        &self,
        _request: Request<SuspendSandboxRequest>,
    ) -> Result<Response<SuspendSandboxResponse>, Status> {
        Err(Status::unimplemented("appsandbox does not suspend memory"))
    }

    async fn delete_sandbox(
        &self,
        request: Request<DeleteSandboxRequest>,
    ) -> Result<Response<DeleteSandboxResponse>, Status> {
        let request = request.into_inner();
        require_identifier(&request.sandbox_id, &request.name)?;
        let deleted = self.runtime.delete(request).await?;
        Ok(Response::new(DeleteSandboxResponse { deleted }))
    }

    async fn get_sandbox(
        &self,
        request: Request<GetSandboxRequest>,
    ) -> Result<Response<GetSandboxResponse>, Status> {
        let request = request.into_inner();
        require_identifier(&request.sandbox_id, &request.name)?;
        let sandbox = self.runtime.get(request.clone()).await?;
        check_observed_identifier(&request.sandbox_id, &request.name, &sandbox)?;
        Ok(Response::new(GetSandboxResponse {
            sandbox: Some(observation(sandbox)),
        }))
    }

    async fn list_sandboxes(
        &self,
        _request: Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        Ok(Response::new(ListSandboxesResponse {
            sandboxes: self
                .runtime
                .list()
                .await?
                .into_iter()
                .map(observation)
                .collect(),
        }))
    }

    async fn watch_sandboxes(
        &self,
        _request: Request<WatchSandboxesRequest>,
    ) -> Result<Response<Self::WatchSandboxesStream>, Status> {
        let receiver = self.runtime.watch().await?;
        let stream = ReceiverStream::new(receiver).map(|event| {
            event.map(|mut event| {
                if let Some(watch_sandboxes_event::Payload::Sandbox(snapshot)) = &mut event.payload
                    && let Some(sandbox) = snapshot.sandbox.take()
                {
                    snapshot.sandbox = Some(observation(sandbox));
                }
                event
            })
        });
        Ok(Response::new(Box::pin(stream)))
    }

    async fn ensure_workspace(
        &self,
        request: Request<EnsureWorkspaceRequest>,
    ) -> Result<Response<EnsureWorkspaceResponse>, Status> {
        let workspace = request.into_inner().workspace;
        require_workspace(&workspace)?;
        self.runtime.ensure_workspace(workspace).await?;
        Ok(Response::new(EnsureWorkspaceResponse {}))
    }

    async fn delete_workspace(
        &self,
        request: Request<DeleteWorkspaceRequest>,
    ) -> Result<Response<DeleteWorkspaceResponse>, Status> {
        let workspace = request.into_inner().workspace;
        require_workspace(&workspace)?;
        self.runtime.delete_workspace(workspace).await?;
        Ok(Response::new(DeleteWorkspaceResponse {}))
    }
}

/// Require the gateway to select this driver's isolation backend.
///
/// Each supervisor serves the backend itself on a private socket in its own
/// runtime directory, so the route in the gateway's registration is never
/// dialed and its endpoint is not checked here.
fn require_isolation_backend(
    registration: Option<&IsolationBackendRegistration>,
) -> Result<(), Status> {
    match registration {
        Some(registration) if registration.name == ISOLATION_BACKEND => Ok(()),
        Some(registration) => Err(Status::failed_precondition(format!(
            "the gateway selected isolation backend {:?}; this driver serves only {ISOLATION_BACKEND:?}",
            registration.name
        ))),
        None => Err(Status::failed_precondition(format!(
            "set isolation_backend = {ISOLATION_BACKEND:?} for this driver in the gateway configuration and register that backend"
        ))),
    }
}

fn required_sandbox(sandbox: Option<DriverSandbox>) -> Result<DriverSandbox, Status> {
    sandbox.ok_or_else(|| Status::invalid_argument("sandbox is required"))
}

fn require_identifier(sandbox_id: &str, name: &str) -> Result<(), Status> {
    if sandbox_id.is_empty() && name.is_empty() {
        return Err(Status::invalid_argument("sandbox_id or name is required"));
    }
    Ok(())
}

fn require_workspace(workspace: &str) -> Result<(), Status> {
    if workspace.is_empty() {
        return Err(Status::invalid_argument("workspace is required"));
    }
    Ok(())
}

fn check_observed_identifier(
    sandbox_id: &str,
    name: &str,
    sandbox: &DriverSandbox,
) -> Result<(), Status> {
    if (!sandbox_id.is_empty() && sandbox_id != sandbox.id)
        || (!name.is_empty() && name != sandbox.name)
    {
        return Err(Status::failed_precondition(
            "runtime observation does not match the requested sandbox",
        ));
    }
    Ok(())
}

fn observation(mut sandbox: DriverSandbox) -> DriverSandbox {
    // Provisioning fields include both supervisor and workload bearer tokens.
    // A whitelist of individual secrets would miss credentials added upstream.
    sandbox.spec = None;
    sandbox
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use openshell_core::{
        extension_protocol::gateway_metadata,
        proto::compute::v1::{
            DriverFenceEvidence, DriverSandboxSpec, DriverSandboxStatus, DriverSandboxTemplate,
            WatchSandboxesSandboxEvent,
        },
    };
    use tonic::Code;

    use super::*;

    struct FakeRuntime {
        reject_validation: AtomicBool,
        validations: AtomicUsize,
        creates: Mutex<Vec<DriverSandbox>>,
        starts: Mutex<Vec<StartSandboxRequest>>,
        snapshot: Mutex<DriverSandbox>,
        watcher: Mutex<Option<RuntimeWatch>>,
    }

    impl FakeRuntime {
        fn new() -> Self {
            Self {
                reject_validation: AtomicBool::new(false),
                validations: AtomicUsize::new(0),
                creates: Mutex::new(Vec::new()),
                starts: Mutex::new(Vec::new()),
                snapshot: Mutex::new(sandbox()),
                watcher: Mutex::new(None),
            }
        }

        fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, Status> {
            mutex
                .lock()
                .map_err(|_| Status::internal("test mutex poisoned"))
        }
    }

    #[tonic::async_trait]
    impl RuntimeControl for FakeRuntime {
        async fn validate(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
            self.validations.fetch_add(1, Ordering::Relaxed);
            if self.reject_validation.load(Ordering::Relaxed) {
                return Err(Status::invalid_argument("unsupported policy"));
            }
            let template = sandbox
                .spec
                .as_ref()
                .and_then(|spec| spec.template.as_ref());
            if template.is_some_and(|template| {
                template
                    .driver_config
                    .as_ref()
                    .is_some_and(|config| !config.fields.is_empty())
                    || template
                        .platform_config
                        .as_ref()
                        .is_some_and(|config| !config.fields.is_empty())
            }) {
                return Err(Status::invalid_argument("unknown runtime configuration"));
            }
            Ok(())
        }

        async fn create(&self, sandbox: DriverSandbox) -> Result<RuntimeLaunch, Status> {
            Self::lock(&self.creates)?.push(sandbox.clone());
            *Self::lock(&self.snapshot)? = sandbox.clone();
            Ok(RuntimeLaunch {
                runtime_identity: "runtime-one".into(),
                sandbox,
            })
        }

        async fn start(&self, request: StartSandboxRequest) -> Result<RuntimeLaunch, Status> {
            Self::lock(&self.starts)?.push(request);
            Ok(RuntimeLaunch {
                runtime_identity: "runtime-one".into(),
                sandbox: Self::lock(&self.snapshot)?.clone(),
            })
        }

        async fn stop(&self, _request: StopSandboxRequest) -> Result<(), Status> {
            Ok(())
        }

        async fn delete(&self, _request: DeleteSandboxRequest) -> Result<bool, Status> {
            Ok(true)
        }

        async fn get(&self, _request: GetSandboxRequest) -> Result<DriverSandbox, Status> {
            Ok(Self::lock(&self.snapshot)?.clone())
        }

        async fn list(&self) -> Result<Vec<DriverSandbox>, Status> {
            Ok(vec![Self::lock(&self.snapshot)?.clone()])
        }

        async fn ensure_workspace(&self, _workspace: String) -> Result<(), Status> {
            Ok(())
        }

        async fn delete_workspace(&self, _workspace: String) -> Result<(), Status> {
            Ok(())
        }

        async fn watch(&self) -> Result<RuntimeWatch, Status> {
            Self::lock(&self.watcher)?
                .take()
                .ok_or_else(|| Status::unavailable("no test watcher"))
        }
    }

    fn sandbox() -> DriverSandbox {
        DriverSandbox {
            id: "sandbox-one".into(),
            name: "sandbox-one".into(),
            workspace: "default".into(),
            spec: Some(DriverSandboxSpec {
                template: Some(DriverSandboxTemplate {
                    image: "appsandbox:offline".into(),
                    ..Default::default()
                }),
                sandbox_token: "workload-bearer-test-fixture".into(),
                launch_authentication: b"opaque-launch-test-fixture".to_vec(),
                isolation_backend: Some(registration()),
                ..Default::default()
            }),
            status: Some(DriverSandboxStatus {
                fence_evidence: Some(DriverFenceEvidence {
                    generation: "generation-one".into(),
                    evidence_digest: "test-digest".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn registration() -> IsolationBackendRegistration {
        IsolationBackendRegistration {
            name: ISOLATION_BACKEND.into(),
            endpoint: Some(
                openshell_core::proto::compute::v1::isolation_backend_registration::Endpoint::UnixSocketPath(
                    "/var/empty/appsandbox-per-supervisor.sock".into(),
                ),
            ),
        }
    }

    fn service(runtime: Arc<FakeRuntime>) -> Result<AppSandboxComputeDriver<FakeRuntime>, Status> {
        AppSandboxComputeDriver::new(runtime, DriverAdmissionConfig::default())
    }

    fn mutable_template(sandbox: &mut DriverSandbox) -> Result<&mut DriverSandboxTemplate, Status> {
        sandbox
            .spec
            .as_mut()
            .and_then(|spec| spec.template.as_mut())
            .ok_or_else(|| Status::internal("test fixture has no template"))
    }

    #[tokio::test]
    async fn capabilities_require_compatible_gateway_metadata() -> Result<(), Status> {
        let driver = service(Arc::new(FakeRuntime::new()))?;
        let result = driver
            .get_capabilities(Request::new(GetCapabilitiesRequest::default()))
            .await;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(Code::FailedPrecondition)
        );

        let mut gateway = gateway_metadata(ExtensionFamily::Compute);
        let version = gateway
            .protocol_version
            .as_mut()
            .ok_or_else(|| Status::internal("test gateway has no version"))?;
        version.major += 1;
        let result = driver
            .get_capabilities(Request::new(GetCapabilitiesRequest {
                gateway: Some(gateway),
            }))
            .await;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(Code::FailedPrecondition)
        );

        let mut gateway = gateway_metadata(ExtensionFamily::Compute);
        gateway
            .required_capabilities
            .push("openshell.compute.unknown-required".into());
        let result = driver
            .get_capabilities(Request::new(GetCapabilitiesRequest {
                gateway: Some(gateway),
            }))
            .await;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(Code::FailedPrecondition)
        );
        Ok(())
    }

    #[tokio::test]
    async fn capabilities_acknowledge_admission_without_claiming_runtime_readiness()
    -> Result<(), Status> {
        let driver = service(Arc::new(FakeRuntime::new()))?;
        let capabilities = driver
            .get_capabilities(Request::new(GetCapabilitiesRequest {
                gateway: Some(gateway_metadata(ExtensionFamily::Compute)),
            }))
            .await?
            .into_inner();
        assert_eq!(capabilities.default_image, "appsandbox:native");
        assert_eq!(capabilities.driver_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            capabilities
                .extension
                .as_ref()
                .map(|extension| extension.implementation_version.as_str()),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert!(!capabilities.gateway_manages_lifecycle);
        assert!(!capabilities.supports_sandbox_authentication);
        assert!(!capabilities.driver_reports_runtime_readiness);
        assert_eq!(
            capabilities.resource_capabilities,
            Some(crate::resources::capabilities())
        );
        assert_eq!(capabilities.rootfs_tar_max_bytes, 0);
        assert!(capabilities.rootfs_tar_staging_dir.is_empty());
        DriverAdmissionConfig::default()
            .verify_acknowledgement(&capabilities.resource_admission_policy)
            .map_err(Status::internal)?;
        Ok(())
    }

    #[tokio::test]
    async fn create_revalidates_before_runtime_side_effects() -> Result<(), Status> {
        let runtime = Arc::new(FakeRuntime::new());
        let driver = service(Arc::clone(&runtime))?;
        driver
            .validate_sandbox_create(Request::new(ValidateSandboxCreateRequest {
                sandbox: Some(sandbox()),
            }))
            .await?;
        runtime.reject_validation.store(true, Ordering::Relaxed);

        let result = driver
            .create_sandbox(Request::new(CreateSandboxRequest {
                sandbox: Some(sandbox()),
            }))
            .await;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(Code::InvalidArgument)
        );
        assert_eq!(runtime.validations.load(Ordering::Relaxed), 2);
        assert!(FakeRuntime::lock(&runtime.creates)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn operator_config_gate_precedes_runtime_validation() -> Result<(), Status> {
        let runtime = Arc::new(FakeRuntime::new());
        let driver = service(Arc::clone(&runtime))?;
        let mut input = sandbox();
        mutable_template(&mut input)?.driver_config = Some(prost_types::Struct {
            fields: [("unknown".into(), prost_types::Value::default())].into(),
        });
        let result = driver
            .create_sandbox(Request::new(CreateSandboxRequest {
                sandbox: Some(input),
            }))
            .await;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(Code::FailedPrecondition)
        );
        assert_eq!(runtime.validations.load(Ordering::Relaxed), 0);
        assert!(FakeRuntime::lock(&runtime.creates)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn enabled_driver_config_still_requires_runtime_schema_validation() -> Result<(), Status>
    {
        let runtime = Arc::new(FakeRuntime::new());
        let driver = AppSandboxComputeDriver::new(
            Arc::clone(&runtime),
            DriverAdmissionConfig {
                allow_driver_config: true,
                ..Default::default()
            },
        )?;
        for is_driver_config in [true, false] {
            let mut input = sandbox();
            let template = mutable_template(&mut input)?;
            let config = Some(prost_types::Struct {
                fields: [("unknown".into(), prost_types::Value::default())].into(),
            });
            if is_driver_config {
                template.driver_config = config;
            } else {
                template.platform_config = config;
            }
            let result = driver
                .create_sandbox(Request::new(CreateSandboxRequest {
                    sandbox: Some(input),
                }))
                .await;
            assert_eq!(
                result.err().map(|error| error.code()),
                Some(Code::InvalidArgument)
            );
        }
        assert_eq!(runtime.validations.load(Ordering::Relaxed), 2);
        assert!(FakeRuntime::lock(&runtime.creates)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn create_records_provenance_without_changing_launch_material() -> Result<(), Status> {
        let runtime = Arc::new(FakeRuntime::new());
        let driver = service(Arc::clone(&runtime))?;
        let input = sandbox();
        let expected_spec = input
            .spec
            .clone()
            .ok_or_else(|| Status::internal("fixture spec absent"))?;
        let response = driver
            .create_sandbox(Request::new(CreateSandboxRequest {
                sandbox: Some(input),
            }))
            .await?
            .into_inner();
        assert_eq!(response.runtime_identity, "runtime-one");
        let creates = FakeRuntime::lock(&runtime.creates)?;
        let created = creates
            .first()
            .ok_or_else(|| Status::internal("create was not recorded"))?;
        let spec = created
            .spec
            .as_ref()
            .ok_or_else(|| Status::internal("created spec absent"))?;
        assert_eq!(
            spec.launch_authentication,
            expected_spec.launch_authentication
        );
        assert_eq!(spec.sandbox_token, expected_spec.sandbox_token);
        assert_eq!(
            spec.template
                .as_ref()
                .and_then(|template| template.labels.get(CONFIG_USED_LABEL))
                .map(String::as_str),
            Some("false")
        );
        Ok(())
    }

    #[tokio::test]
    async fn caller_cannot_supply_admission_provenance() -> Result<(), Status> {
        let runtime = Arc::new(FakeRuntime::new());
        let driver = service(Arc::clone(&runtime))?;
        let mut input = sandbox();
        mutable_template(&mut input)?
            .labels
            .insert(CONFIG_USED_LABEL.into(), "false".into());
        let result = driver
            .create_sandbox(Request::new(CreateSandboxRequest {
                sandbox: Some(input),
            }))
            .await;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(Code::InvalidArgument)
        );
        assert!(FakeRuntime::lock(&runtime.creates)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn start_preserves_generation_credentials_and_expected_identity() -> Result<(), Status> {
        let runtime = Arc::new(FakeRuntime::new());
        let driver = service(Arc::clone(&runtime))?;
        driver
            .create_sandbox(Request::new(CreateSandboxRequest {
                sandbox: Some(sandbox()),
            }))
            .await?;
        let request = StartSandboxRequest {
            sandbox_id: "sandbox-one".into(),
            name: "sandbox-one".into(),
            generation_id: "generation-two".into(),
            launch_authentication: b"replacement-launch-test-fixture".to_vec(),
            expected_runtime_identity: "runtime-one".into(),
            isolation_backend: Some(registration()),
            ..Default::default()
        };
        let response = driver
            .start_sandbox(Request::new(request.clone()))
            .await?
            .into_inner();
        assert_eq!(response.runtime_identity, "runtime-one");
        assert_eq!(FakeRuntime::lock(&runtime.starts)?.as_slice(), &[request]);
        Ok(())
    }

    #[tokio::test]
    async fn start_rejects_missing_or_disabled_config_provenance() -> Result<(), Status> {
        let runtime = Arc::new(FakeRuntime::new());
        let driver = service(Arc::clone(&runtime))?;
        let request = StartSandboxRequest {
            sandbox_id: "sandbox-one".into(),
            ..Default::default()
        };
        let result = driver.start_sandbox(Request::new(request.clone())).await;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(Code::FailedPrecondition)
        );
        {
            let mut snapshot = FakeRuntime::lock(&runtime.snapshot)?;
            mutable_template(&mut snapshot)?
                .labels
                .insert(CONFIG_USED_LABEL.into(), "true".into());
        }
        let result = driver.start_sandbox(Request::new(request)).await;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(Code::FailedPrecondition)
        );
        assert!(FakeRuntime::lock(&runtime.starts)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn start_rejects_memory_resume_before_launch() -> Result<(), Status> {
        let runtime = Arc::new(FakeRuntime::new());
        let driver = service(Arc::clone(&runtime))?;
        let request = StartSandboxRequest {
            sandbox_id: "sandbox-one".into(),
            resume: true,
            ..Default::default()
        };
        let result = driver.start_sandbox(Request::new(request)).await;
        assert_eq!(
            result.err().map(|error| error.code()),
            Some(Code::Unimplemented)
        );
        assert!(FakeRuntime::lock(&runtime.starts)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn observations_omit_secrets_preserve_fence_and_propagate_watch_errors()
    -> Result<(), Status> {
        let runtime = Arc::new(FakeRuntime::new());
        let driver = service(Arc::clone(&runtime))?;
        let get = driver
            .get_sandbox(Request::new(GetSandboxRequest {
                sandbox_id: "sandbox-one".into(),
                name: "sandbox-one".into(),
            }))
            .await?
            .into_inner()
            .sandbox
            .ok_or_else(|| Status::internal("get omitted sandbox"))?;
        assert!(get.spec.is_none());
        assert_eq!(get.status, sandbox().status);
        let listed = driver
            .list_sandboxes(Request::new(ListSandboxesRequest {}))
            .await?
            .into_inner();
        assert!(
            listed
                .sandboxes
                .iter()
                .all(|sandbox| sandbox.spec.is_none())
        );

        let (sender, receiver) = mpsc::channel(2);
        *FakeRuntime::lock(&runtime.watcher)? = Some(receiver);
        sender
            .send(Ok(WatchSandboxesEvent {
                payload: Some(watch_sandboxes_event::Payload::Sandbox(
                    WatchSandboxesSandboxEvent {
                        sandbox: Some(sandbox()),
                    },
                )),
            }))
            .await
            .map_err(|_| Status::internal("test watch closed"))?;
        sender
            .send(Err(Status::resource_exhausted("watcher lagged")))
            .await
            .map_err(|_| Status::internal("test watch closed"))?;
        drop(sender);
        let mut stream = driver
            .watch_sandboxes(Request::new(WatchSandboxesRequest {}))
            .await?
            .into_inner();
        let event = stream
            .next()
            .await
            .ok_or_else(|| Status::internal("test event missing"))??;
        let Some(watch_sandboxes_event::Payload::Sandbox(event)) = event.payload else {
            return Err(Status::internal("test snapshot missing"));
        };
        let observed = event
            .sandbox
            .ok_or_else(|| Status::internal("test sandbox missing"))?;
        assert!(observed.spec.is_none());
        assert_eq!(observed.status, sandbox().status);
        let failure = stream
            .next()
            .await
            .ok_or_else(|| Status::internal("test failure missing"))?;
        assert_eq!(
            failure.err().map(|error| error.code()),
            Some(Code::ResourceExhausted)
        );
        assert!(stream.next().await.is_none());
        Ok(())
    }
}
