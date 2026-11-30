// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Runs the upstream supervisor under a dedicated macOS account.
//!
//! The privileged helper passes a protected launch document, an immutable root
//! proof, and a liveness pipe. This process serves the App Sandbox isolation
//! backend on a private socket and runs the upstream supervisor against it as
//! a registered backend. Workload commands reach only the backend's signed App
//! Sandbox runner; this executable never invokes a host shell.

#[cfg(target_os = "macos")]
mod platform {
    use std::fs::{File, Metadata};
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
    use std::path::{Component, Path};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use clap::Parser;
    use miette::{IntoDiagnostic as _, Result, WrapErr as _, miette};
    use openshell_core::grpc_client::{GatewayCredentials, GatewayEndpoint};
    use openshell_core::isolation_registration::SandboxTransport;
    use openshell_core::sandbox_env;
    use openshell_driver_appsandbox::backend::qualify_host;
    use openshell_driver_appsandbox::boundary::{self, AppSandboxBoundary, BoundaryInputs};
    use openshell_driver_appsandbox::descriptor::BACKEND_NAME;
    use openshell_driver_appsandbox::helper::{
        self, LAUNCH_VERSION, LaunchMode, QualificationReport, SupervisorLaunchConfig,
    };
    use openshell_driver_appsandbox::launch_proof::{
        AuthenticatedNativeLaunchProof, SUPERVISOR_PROOF_FD,
    };
    use openshell_driver_appsandbox::preflight::{
        HelperAuthenticatedAssurance, InstalledNetworkCollector, LocalPreflightCollector,
    };
    use openshell_driver_appsandbox::uid::{
        DedicatedUid, kill_own_uid_peers, verify_current_credentials,
    };
    use openshell_isolation_interface::contract::BackendDescriptor;
    use openshell_ocsf::{OcsfJsonSettings, OcsfJsonlLayer, OcsfShorthandLayer};
    use openshell_sandbox_backend::boundary_protocol::{
        SandboxTlsClientConfig, generate_sandbox_tls_material,
    };
    use openshell_supervisor::backend_setup::{BackendRegistration, BackendRegistrations};
    use openshell_supervisor::{SandboxInstanceBindings, SandboxInstanceConfig};
    use openshell_supervisor_network::run::{PolicyDnsIpv6Egress, ProxyTlsFiles};
    use openshell_supervisor_network::upstream_proxy::UpstreamProxyArgs;
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::{
        EnvFilter, Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _,
    };

    const MAX_LAUNCH_BYTES: u64 = 1024 * 1024;
    const MAX_COMMAND_BYTES: usize = 128 * 1024;
    fn launch_mode(config: &SupervisorLaunchConfig) -> LaunchMode {
        config.mode
    }

    #[derive(Parser)]
    #[command(about = "OpenShell native App Sandbox supervisor")]
    struct Args {
        /// Inherited root-owned, unlinked, read-only regular launch file.
        #[arg(long)]
        launch_fd: RawFd,
        /// Inherited read end of the root helper's private liveness pipe.
        #[arg(long)]
        parent_liveness_fd: RawFd,
    }

    /// Take ownership only after checking the numeric descriptor and mode.
    /// The helper transfers each descriptor once; neither may name stdio.
    fn inherited_file(fd: RawFd) -> Result<File> {
        if fd <= 2 {
            return Err(miette!("inherited descriptor must be greater than two"));
        }
        // SAFETY: F_GETFL reads flags from a numeric descriptor and has no
        // pointer argument. Failure leaves ownership with the caller.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(miette!("inherited descriptor is not open"));
        }
        if flags & libc::O_ACCMODE != libc::O_RDONLY {
            return Err(miette!("inherited descriptor must be read-only"));
        }
        // SAFETY: ownership transfers exactly once from the helper. Both
        // descriptor numbers are checked for equality before either is taken.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: F_SETFD accepts only flags. Closing on exec prevents the
        // workload from retaining the control pipe or launch credentials.
        if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(miette!("cannot protect inherited descriptor from exec"));
        }
        Ok(File::from(owned))
    }

    fn validate_launch_metadata(metadata: &Metadata) -> Result<()> {
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 0
            || metadata.len() == 0
            || metadata.len() > MAX_LAUNCH_BYTES
        {
            return Err(miette!(
                "launch descriptor must be an unlinked root-owned private regular file"
            ));
        }
        Ok(())
    }

    fn read_launch(file: File) -> Result<SupervisorLaunchConfig> {
        validate_launch_metadata(&file.metadata().into_diagnostic()?)?;
        let mut bytes = Vec::new();
        file.take(MAX_LAUNCH_BYTES + 1)
            .read_to_end(&mut bytes)
            .into_diagnostic()
            .wrap_err("read protected launch document")?;
        if bytes.len() as u64 > MAX_LAUNCH_BYTES {
            bytes.fill(0);
            return Err(miette!("launch document exceeds its size limit"));
        }
        // Do not return serde's input-bearing diagnostics for a document that
        // contains JWTs. Only typed launch fields survive parsing.
        let parsed = serde_json::from_slice(&bytes)
            .map_err(|_| miette!("protected launch document is invalid"));
        bytes.fill(0);
        parsed
    }

    fn validate_pipe(file: &File) -> Result<()> {
        let metadata = file.metadata().into_diagnostic()?;
        // Darwin fills anonymous-pipe ownership from the inspecting caller.
        // The protected launch file authenticates the launch; this FD only
        // transports lifetime, and must remain a read-only pipe after the drop.
        // SAFETY: F_GETFL reads flags from this live borrowed descriptor.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if !metadata.file_type().is_fifo() || flags < 0 || flags & libc::O_ACCMODE != libc::O_RDONLY
        {
            return Err(miette!(
                "parent liveness descriptor must be a read-only pipe"
            ));
        }
        Ok(())
    }

    fn validate_parent(config: &SupervisorLaunchConfig) -> Result<()> {
        // SAFETY: getppid has no arguments and only reads process metadata.
        let parent = unsafe { libc::getppid() };
        if config.helper_pid <= 1 || parent != config.helper_pid {
            return Err(miette!(
                "supervisor was not launched directly by its owning helper"
            ));
        }
        let mut identity = std::mem::MaybeUninit::<libc::proc_bsdshortinfo>::zeroed();
        let size =
            i32::try_from(std::mem::size_of::<libc::proc_bsdshortinfo>()).into_diagnostic()?;
        // Full BSD records are restricted across UIDs after permanent drop.
        // SHORTBSDINFO exposes credentials without requiring that access.
        // SAFETY: identity is aligned output storage of the exact public ABI
        // size. The initialized result is read only after a complete response.
        let received = unsafe {
            libc::proc_pidinfo(
                parent,
                libc::PROC_PIDT_SHORTBSDINFO,
                0,
                identity.as_mut_ptr().cast(),
                size,
            )
        };
        if received != size {
            return Err(miette!(
                "owning helper identity is unavailable or incomplete"
            ));
        }
        // SAFETY: proc_pidinfo returned the complete scalar-only ABI record.
        let identity = unsafe { identity.assume_init() };
        // SAFETY: getppid reads only this process's current direct ancestry.
        let current_parent = unsafe { libc::getppid() };
        validate_parent_observation(config.helper_pid, parent, current_parent, &identity)
    }

    fn validate_parent_observation(
        expected: i32,
        before: i32,
        after: i32,
        identity: &libc::proc_bsdshortinfo,
    ) -> Result<()> {
        // The privileged launcher wrote expected into the protected document
        // while still root and retains its child for reaping. A departed parent
        // cannot become this child's parent again when its PID is reused, so
        // matching ancestry around the read binds this record without a birth
        // timestamp. The independent liveness pipe covers subsequent loss.
        if expected <= 1
            || before != expected
            || after != expected
            || i32::try_from(identity.pbsi_pid).ok() != Some(expected)
        {
            return Err(miette!("owning helper ancestry changed"));
        }
        if identity.pbsi_ruid != 0 || identity.pbsi_uid != 0 || identity.pbsi_svuid != 0 {
            return Err(miette!(
                "owning helper does not retain permanent root credentials"
            ));
        }
        Ok(())
    }

    fn clean_absolute(path: &Path) -> bool {
        path.is_absolute()
            && path
                .components()
                .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
    }

    /// Every ancestor is immutable to the dedicated account. Symlink aliases,
    /// including `/var`, must be resolved by the helper before it serializes
    /// paths; following them here would hide a writable intermediate directory.
    fn protected_directory(path: &Path) -> Result<()> {
        if !clean_absolute(path) {
            return Err(miette!(
                "protected directory must have a canonical absolute path"
            ));
        }
        for ancestor in path.ancestors() {
            let metadata = std::fs::symlink_metadata(ancestor)
                .into_diagnostic()
                .wrap_err("inspect protected directory")?;
            if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(miette!(
                    "protected directory is writable by an untrusted account"
                ));
            }
        }
        Ok(())
    }

    fn protected_file(path: &Path, gid: u32) -> Result<()> {
        if !clean_absolute(path) {
            return Err(miette!(
                "protected file must have a canonical absolute path"
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| miette!("protected file has no parent"))?;
        protected_directory(parent)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .into_diagnostic()
            .wrap_err("open protected supervisor input")?;
        let metadata = file.metadata().into_diagnostic()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.gid() != gid
            || metadata.mode() & 0o7777 != 0o640
            || metadata.nlink() != 1
        {
            return Err(miette!(
                "supervisor input has unsafe ownership or permissions"
            ));
        }
        Ok(())
    }

    fn runtime_output(path: &Path, uid: u32, gid: u32) -> Result<()> {
        if !clean_absolute(path) {
            return Err(miette!(
                "runtime output must have a canonical absolute path"
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| miette!("runtime output has no parent"))?;
        let ancestor = parent
            .parent()
            .ok_or_else(|| miette!("runtime output has no protected ancestor"))?;
        protected_directory(ancestor)?;
        let metadata = std::fs::symlink_metadata(parent).into_diagnostic()?;
        if !metadata.is_dir()
            || metadata.uid() != uid
            || metadata.gid() != gid
            || metadata.mode() & 0o7777 != 0o700
        {
            return Err(miette!(
                "runtime output directory is not private to the dedicated account"
            ));
        }
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(miette!(
                "runtime output already exists or cannot be inspected"
            )),
        }
    }

    fn validate_cleanup_source(config: &SupervisorLaunchConfig) -> Result<()> {
        let cleanup = &config.cleanup;
        let generation_directory = config
            .health_socket_path
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| miette!("supervisor launch has no protected generation directory"))?;
        if !clean_absolute(&cleanup.socket) || cleanup.socket.parent() != Some(generation_directory)
        {
            return Err(miette!(
                "cleanup assurance socket is outside the protected generation directory"
            ));
        }
        protected_directory(generation_directory)?;
        let directory = std::fs::symlink_metadata(generation_directory).into_diagnostic()?;
        if directory.gid() != config.expected_gid || directory.mode() & 0o7777 != 0o750 {
            return Err(miette!(
                "cleanup assurance directory has unexpected group access"
            ));
        }
        let socket = std::fs::symlink_metadata(&cleanup.socket).into_diagnostic()?;
        if !socket.file_type().is_socket()
            || socket.uid() != 0
            || socket.gid() != config.expected_gid
            || socket.mode() & 0o7777 != 0o660
        {
            return Err(miette!(
                "cleanup assurance socket has unsafe ownership or permissions"
            ));
        }
        // These expected values came from the protected launch document. The
        // daemon can differ from the direct launchctl parent, so ancestry does
        // not authenticate it. Collection compares its complete audit token,
        // including PID generation, with the connected kernel peer before and
        // after the challenge. No readiness proof exists before that succeeds.
        cleanup
            .validate_helper_identity()
            .map_err(|_| miette!("cleanup helper identity is inconsistent"))?;
        cleanup
            .validate_receipt(&config.descriptor, config.mode)
            .map_err(|_| miette!("cleanup qualification does not match this launch"))?;
        Ok(())
    }

    fn validate_launch(config: &SupervisorLaunchConfig) -> Result<DedicatedUid> {
        if config.version != LAUNCH_VERSION {
            return Err(miette!("unsupported supervisor launch version"));
        }
        if !config.system_taskgated_authenticated {
            return Err(miette!(
                "protected launch document has no authenticated system taskgated origin"
            ));
        }
        let uid = DedicatedUid::new(config.expected_uid, config.operator_uid).into_diagnostic()?;
        verify_current_credentials(uid, config.expected_gid).into_diagnostic()?;
        validate_parent(config)?;
        validate_cleanup_source(config)?;
        for path in [
            &config.health_socket_path,
            &config.main_exit_marker,
            &backend_socket(config)?,
        ] {
            runtime_output(path, config.expected_uid, config.expected_gid)?;
        }
        match launch_mode(config) {
            // Qualification never contacts the gateway, so it gets no credentials.
            LaunchMode::Qualify => {
                if config.tls_ca.is_some()
                    || config.tls_cert.is_some()
                    || config.tls_key.is_some()
                    || config.gateway.is_some()
                {
                    return Err(miette!(
                        "host qualification must not receive gateway credentials"
                    ));
                }
            }
            LaunchMode::Sandbox => validate_gateway_launch(config)?,
        }
        Ok(uid)
    }

    fn validate_main_command(command: &[String]) -> Result<()> {
        let command_bytes = command.iter().try_fold(0usize, |total, argument| {
            total
                .checked_add(argument.len())
                .and_then(|size| size.checked_add(1))
        });
        // Empty is the versioned scratch sentinel, not an empty program name.
        if command.first().is_some_and(String::is_empty)
            || command.iter().any(|argument| argument.contains('\0'))
            || command_bytes.is_none_or(|bytes| bytes > MAX_COMMAND_BYTES)
        {
            return Err(miette!(
                "native supervisor requires a bounded command or scratch sentinel"
            ));
        }
        Ok(())
    }

    fn main_process_config(
        command: Vec<String>,
        interactive: bool,
        await_attachment: bool,
    ) -> sandbox_env::MainProcessConfig {
        let mut main = sandbox_env::MainProcessConfig::scratch();
        if !command.is_empty() {
            main.command = command;
            main.tty = interactive;
            main.await_main_process_attachment = await_attachment;
        }
        main
    }

    fn validate_gateway_launch(config: &SupervisorLaunchConfig) -> Result<()> {
        if !config.endpoint.starts_with("https://") {
            return Err(miette!(
                "native supervisor requires an HTTPS gateway endpoint"
            ));
        }
        validate_main_command(&config.command)?;
        if !clean_absolute(Path::new(&config.workdir)) {
            return Err(miette!("native workdir must be a canonical absolute path"));
        }
        if config.sandbox_id.is_empty() || config.sandbox_name.is_empty() {
            return Err(miette!("sandbox launch identity is missing"));
        }
        config
            .auth_bundle
            .validate()
            .map_err(|_| miette!("invalid supervisor authentication bundle"))?;
        if config.gateway.as_ref().is_none_or(|gateway| {
            gateway.gateway_id.is_empty() || gateway.verification_keys.is_empty()
        }) {
            return Err(miette!("sandbox launch has no gateway verification keys"));
        }
        for path in [&config.tls_ca, &config.tls_cert, &config.tls_key] {
            let path = path
                .as_ref()
                .ok_or_else(|| miette!("gateway mTLS files are required"))?;
            protected_file(path, config.expected_gid)?;
        }
        if config
            .tls_server_name
            .as_ref()
            .is_none_or(|name| name.is_empty() || name.contains('\0'))
        {
            return Err(miette!("gateway TLS server name is required"));
        }
        for path in [&config.policy_rules, &config.policy_data]
            .into_iter()
            .flatten()
        {
            protected_file(path, config.expected_gid)?;
        }
        if let Some(path) = &config.ssh_socket_path {
            runtime_output(path, config.expected_uid, config.expected_gid)?;
        }
        Ok(())
    }

    /// Discard ambient supervisor settings before any other thread exists.
    /// The upstream gRPC client requires these TLS path variables, but all
    /// workload processes receive a separate environment from NativeExecutor.
    fn install_environment(config: &SupervisorLaunchConfig) {
        let names: Vec<_> = std::env::vars_os().map(|(name, _)| name).collect();
        // SAFETY: this runs before Tokio, tracing, or the liveness thread starts.
        // No thread can concurrently inspect or modify the process environment.
        unsafe {
            for name in names {
                std::env::remove_var(name);
            }
            std::env::set_var("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
            std::env::set_var("LANG", "C");
            for (name, path) in [
                (sandbox_env::TLS_CA, &config.tls_ca),
                (sandbox_env::TLS_CERT, &config.tls_cert),
                (sandbox_env::TLS_KEY, &config.tls_key),
            ] {
                if let Some(path) = path {
                    std::env::set_var(name, path);
                }
            }
            if let Some(name) = &config.tls_server_name {
                std::env::set_var(sandbox_env::GATEWAY_TLS_SERVER_NAME, name);
            }
            // The supervisor's proxy writes its CA here instead of
            // /etc/openshell-tls. The workload has no network, so nothing
            // ever trusts this CA, but a failed write is logged as an error.
            if let Some(runtime) = config.health_socket_path.parent() {
                std::env::set_var(sandbox_env::PROXY_TLS_DIR, runtime.join("proxy-tls"));
            }
        }
    }

    fn close_unexpected_descriptors(retained: &[RawFd]) -> Result<()> {
        // Collect before closing: read_dir briefly owns a descriptor of its
        // own. Its stale entry can produce EBADF after the iterator is dropped.
        let descriptors: Vec<RawFd> = std::fs::read_dir("/dev/fd")
            .into_diagnostic()?
            .map(|entry| {
                entry.map(|entry| entry.file_name().to_string_lossy().parse::<RawFd>().ok())
            })
            .collect::<std::result::Result<Vec<_>, _>>()
            .into_diagnostic()?
            .into_iter()
            .flatten()
            .filter(|fd| *fd > 2 && !retained.contains(fd))
            .collect();
        for fd in descriptors {
            // SAFETY: no secondary threads exist and the descriptor list is
            // owned by this process. The liveness pipe and proof are excluded.
            if unsafe { libc::close(fd) } < 0
                && io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
            {
                return Err(miette!("cannot close unexpected inherited descriptor"));
            }
        }
        Ok(())
    }

    /// The isolation backend listens next to the health socket, in the
    /// runtime directory that only this account can enter.
    fn backend_socket(config: &SupervisorLaunchConfig) -> Result<std::path::PathBuf> {
        config
            .health_socket_path
            .parent()
            .map(boundary::socket_path)
            .ok_or_else(|| miette!("supervisor health socket has no runtime directory"))
    }

    fn path_string(path: Option<std::path::PathBuf>) -> Result<Option<String>> {
        path.map(|path| {
            path.into_os_string()
                .into_string()
                .map_err(|_| miette!("supervisor input path is not UTF-8"))
        })
        .transpose()
    }

    fn preflight_collector(
        config: &SupervisorLaunchConfig,
        launch_proof: &AuthenticatedNativeLaunchProof,
    ) -> Result<Arc<LocalPreflightCollector>> {
        let runtime_directory = config
            .health_socket_path
            .parent()
            .ok_or_else(|| miette!("supervisor health socket has no runtime directory"))?
            .to_owned();
        let assurance = Arc::new(HelperAuthenticatedAssurance::new(
            config.cleanup.clone(),
            Arc::new(InstalledNetworkCollector::new(
                config.operator_uid,
                runtime_directory.clone(),
                launch_proof.clone(),
            )),
            runtime_directory.clone(),
        ));
        Ok(Arc::new(
            LocalPreflightCollector::new(
                config.operator_uid,
                runtime_directory,
                assurance,
                launch_proof.clone(),
            )
            .map_err(|error| miette!(error.to_string()))?,
        ))
    }

    /// Run the full assurance suite, hand the evidence to the helper and exit.
    /// This mode never contacts the gateway and never starts a workload.
    async fn qualify(
        config: SupervisorLaunchConfig,
        launch_proof: AuthenticatedNativeLaunchProof,
    ) -> Result<i32> {
        let collector = preflight_collector(&config, &launch_proof)?;
        let report = match qualify_host(
            collector.as_ref(),
            &config.descriptor,
            config.operator_uid,
            &launch_proof,
        )
        .await
        {
            Ok(evidence) => QualificationReport::Passed(Box::new(evidence)),
            // The helper records the reason; `appsandbox-helper qualify` prints it.
            Err(error) => QualificationReport::Failed {
                stage: "supervisor".to_owned(),
                message: error.to_string(),
            },
        };
        helper::submit_qualification(&config.cleanup, &config.descriptor, &report)
            .await
            .map_err(|error| miette!("helper rejected host qualification: {}", error.message()))?;
        Ok(i32::from(matches!(
            report,
            QualificationReport::Failed { .. }
        )))
    }

    async fn supervise(
        config: SupervisorLaunchConfig,
        launch_proof: AuthenticatedNativeLaunchProof,
        proxy_listener: Option<Arc<std::net::TcpListener>>,
    ) -> Result<i32> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        if config.descriptor.sandbox_id != config.sandbox_id
            || config.descriptor.uid != config.expected_uid
            || config.descriptor.gid != config.expected_gid
        {
            return Err(miette!(
                "native descriptor does not match the authenticated launch"
            ));
        }
        let gateway = config
            .gateway
            .clone()
            .ok_or_else(|| miette!("sandbox launch has no gateway verification keys"))?;
        let proxy_token = uuid::Uuid::new_v4().simple().to_string();
        let proxy = openshell_driver_appsandbox::network::proxy_config(
            proxy_listener,
            config.expected_uid,
            &proxy_token,
        )
        .map_err(|error| miette!(error.to_string()))?;
        let mut managed_environment = std::collections::BTreeMap::new();
        if proxy.is_some() {
            let endpoint = config
                .proxy_addr
                .ok_or_else(|| miette!("native proxy endpoint missing"))?;
            let url = format!("http://openshell:{proxy_token}@{endpoint}");
            for name in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ] {
                managed_environment.insert(name.to_owned(), url.clone());
            }
            for name in ["NO_PROXY", "no_proxy"] {
                managed_environment.insert(name.to_owned(), String::new());
            }
        }
        let boundary = AppSandboxBoundary::new(BoundaryInputs {
            managed_environment,
            descriptor: config.descriptor.clone(),
            operator_uid: config.operator_uid,
            collector: preflight_collector(&config, &launch_proof)?,
            launch_proof,
            auth: config.auth_bundle.clone(),
            gateway,
            workload_environment: config.workload_environment.clone(),
        })
        .map_err(|error| miette!(error.to_string()))?;
        // The supervisor reaches this process's backend like any registered
        // one: over a TLS socket whose identity exists only for this launch.
        let socket = backend_socket(&config)?;
        let tls = generate_sandbox_tls_material(config.auth_bundle.session_id)
            .map_err(|error| miette!(error.to_string()))?;
        let server = boundary
            .serve(&socket, &tls)
            .map_err(|error| miette!(error.to_string()))?;
        let setup = BackendRegistrations {
            backends: vec![BackendRegistration {
                name: BACKEND_NAME.to_owned(),
                endpoint: SandboxTransport::Unix {
                    socket_path: socket,
                },
            }],
        }
        .resolve(
            BACKEND_NAME,
            boundary.delegated_launch(SandboxTlsClientConfig {
                server_name: tls.server_name.clone(),
                trust_anchor_pem: tls.trust_anchor_pem.clone(),
            }),
        )?;
        let setup = openshell_driver_appsandbox::network::NativeBackendSetup {
            inner: setup,
            proxy,
        };
        let gateway_credentials = GatewayCredentials::from_auth_bundle(&config.auth_bundle)?;
        tokio::spawn(report_gateway_attachment(
            config.health_socket_path.clone(),
            config.cleanup.clone(),
            config.descriptor.clone(),
        ));
        let (tx, _log_push) = openshell_supervisor_process::log_push::spawn_log_push_task(
            GatewayEndpoint::new(config.endpoint.as_str(), gateway_credentials.clone()),
            config.sandbox_id.clone(),
        );
        let push_layer = openshell_supervisor_process::log_push::LogPushLayer::new(
            config.sandbox_id.clone(),
            tx,
        );
        let ocsf_enabled = Arc::new(AtomicBool::new(config.ocsf_enabled));
        let filter = EnvFilter::try_new(&config.log_level)
            .into_diagnostic()
            .wrap_err("invalid supervisor log level")?;
        tracing_subscriber::registry()
            .with(
                OcsfShorthandLayer::new(std::io::stderr())
                    .with_non_ocsf(true)
                    .with_filter(filter),
            )
            .with(
                OcsfJsonlLayer::new(std::io::stdout())
                    .with_enabled_flag(ocsf_enabled.clone())
                    .with_filter(LevelFilter::INFO),
            )
            .with(push_layer)
            .try_init()
            .into_diagnostic()?;
        let limits = config
            .descriptor
            .execution
            .as_ref()
            .map(|profile| profile.options.limits.clone())
            .unwrap_or_default();
        let dedicated_uid =
            DedicatedUid::new(config.expected_uid, config.operator_uid).into_diagnostic()?;
        let main = main_process_config(
            config.command,
            config.interactive,
            config.await_main_process_attachment,
        );
        let instance = SandboxInstanceConfig {
            app_router: None,
            command: main.command,
            workdir: Some(config.workdir),
            timeout_secs: config.timeout_secs,
            interactive: main.tty,
            await_main_process_attachment: main.await_main_process_attachment,
            sandbox_id: Some(config.sandbox_id),
            sandbox: Some(config.sandbox_name),
            container_image: String::new(),
            container_image_uid: None,
            openshell_endpoint: Some(config.endpoint),
            gateway_home: None,
            policy_rules: path_string(config.policy_rules)?,
            policy_data: path_string(config.policy_data)?,
            ssh_socket_path: path_string(config.ssh_socket_path)?,
            shared_ssh_socket: false,
            upstream_proxy_args: UpstreamProxyArgs::default(),
            additional_ca_bundle: None,
            policy_dns_ipv6_egress: PolicyDnsIpv6Egress::Disabled,
            nat64_prefixes: Vec::new(),
            backend_descriptor: BackendDescriptor {
                backend_name: BACKEND_NAME.to_owned(),
                payload: boundary.driver_descriptor().to_vec(),
            },
            auth_bundle: config.auth_bundle,
            admitted_isolation_backend: Some(BACKEND_NAME.to_owned()),
            main_exit_marker: Some(config.main_exit_marker),
            // Match the upstream dedicated supervisor's startup timeout.
            attach_request_timeout: std::time::Duration::from_secs(300),
            trace_context: None,
            provider_identity: Default::default(),
            proxy_tls: ProxyTlsFiles::from_environment(),
            takeover: None,
            supervisor_recovery_timeout_secs: None,
            otlp_agent_endpoint: None,
            otlp_agent_protocol: Default::default(),
        };
        let bindings = SandboxInstanceBindings::dedicated(
            &instance,
            gateway_credentials,
            OcsfJsonSettings {
                enabled: ocsf_enabled,
            },
        );
        let run = openshell_supervisor::run_sandbox_with_backend(
            &setup,
            instance,
            bindings,
            Some(config.health_socket_path),
            None,
        );
        let result = tokio::select! {
            result = run => result,
            result = async {
                while !boundary.workload_started().await {tokio::time::sleep(std::time::Duration::from_millis(10)).await;}
                openshell_driver_appsandbox::resources::watch(dedicated_uid,limits).await
            } => Err(miette!(result.err().unwrap_or_else(||"native resource watchdog stopped".to_owned()))),
        };
        server.abort();
        result
    }

    /// The upstream supervisor binds its readiness socket only once its
    /// gateway session is up. Tell the helper then, so a later exit counts as
    /// a stop rather than a startup failure.
    async fn report_gateway_attachment(
        readiness: std::path::PathBuf,
        cleanup: helper::HelperCleanupConfig,
        descriptor: openshell_driver_appsandbox::descriptor::NativeDescriptor,
    ) {
        while tokio::net::UnixStream::connect(&readiness).await.is_err() {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        if let Err(error) = helper::report_gateway_attachment(&cleanup, &descriptor).await {
            tracing::warn!(
                message = error.message(),
                "root helper did not record the gateway attachment"
            );
        }
    }

    pub(super) fn run() -> Result<i32> {
        let args = Args::parse();
        validate_transport_descriptors(args.launch_fd, args.parent_liveness_fd)?;
        let config = read_launch(inherited_file(args.launch_fd)?)?;
        let pipe = inherited_file(args.parent_liveness_fd)?;
        validate_pipe(&pipe)?;
        let uid = validate_launch(&config)?;
        let expected_proof = config
            .task_access_proof_sha256
            .as_deref()
            .ok_or_else(|| miette!("protected launch document has no root proof digest"))?;
        // This check runs before Tokio or any liveness thread exists. The
        // reader consumes fixed FD6, authenticates its root vnode and launch
        // identity, then retains a high CLOEXEC descriptor for explicit clones.
        let launch_proof = AuthenticatedNativeLaunchProof::read_supervisor(
            inherited_file(SUPERVISOR_PROOF_FD)?.into(),
            &config.descriptor,
            config.cleanup.helper_audit_token,
            expected_proof,
        )
        .map_err(|error| miette!(error.to_string()))?;
        install_environment(&config);
        let proxy_listener =
            openshell_driver_appsandbox::network::inherited_listener(config.proxy_addr)
                .map_err(|error| miette!(error.to_string()))?;
        if config
            .descriptor
            .execution
            .as_ref()
            .and_then(|profile| profile.proxy_addr)
            != config.proxy_addr
        {
            return Err(miette!(
                "native proxy differs from signed execution profile"
            ));
        }
        let mut retained = vec![pipe.as_raw_fd(), launch_proof.as_raw_fd()];
        if let Some(listener) = &proxy_listener {
            retained.push(listener.as_raw_fd());
        }
        close_unexpected_descriptors(&retained)?;
        helper::arm_parent_liveness(pipe, uid).into_diagnostic()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .into_diagnostic()?;
        let result = match launch_mode(&config) {
            LaunchMode::Sandbox => {
                runtime.block_on(supervise(config, launch_proof, proxy_listener))
            }
            LaunchMode::Qualify => runtime.block_on(qualify(config, launch_proof)),
        };
        // A finished main process can leave detached descendants. Terminate
        // the dedicated account on every supervisor exit, including errors.
        kill_own_uid_peers(uid).into_diagnostic()?;
        result
    }

    fn validate_transport_descriptors(launch: RawFd, liveness: RawFd) -> Result<()> {
        // Reject aliases before taking ownership. FD6 belongs exclusively to
        // the proof; treating it as a pipe or launch document could close it.
        if launch <= 2
            || liveness <= 2
            || launch == liveness
            || launch == SUPERVISOR_PROOF_FD
            || liveness == SUPERVISOR_PROOF_FD
        {
            return Err(miette!(
                "launch, liveness, and proof descriptors must be distinct nonstdio descriptors"
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn standard_descriptors_are_rejected_without_taking_ownership() {
            for fd in [-1, 0, 1, 2] {
                assert!(inherited_file(fd).is_err());
            }
        }

        #[test]
        fn scratch_sentinel_matches_upstream_and_explicit_commands_keep_attachment() -> Result<()> {
            validate_main_command(&[])?;
            let scratch = main_process_config(Vec::new(), false, true);
            let expected = sandbox_env::MainProcessConfig::scratch();
            assert_eq!(scratch.command, expected.command);
            assert_eq!(scratch.tty, expected.tty);
            assert_eq!(
                scratch.await_main_process_attachment,
                expected.await_main_process_attachment
            );
            let command = vec!["/bin/sh".to_owned(), "-c".to_owned(), "exit 7".to_owned()];
            validate_main_command(&command)?;
            let explicit = main_process_config(command.clone(), false, true);
            assert_eq!(explicit.command, command);
            assert!(!explicit.tty);
            assert!(explicit.await_main_process_attachment);
            for invalid in [
                vec![String::new()],
                vec!["/bin/sh\0".to_owned()],
                vec!["x".repeat(MAX_COMMAND_BYTES)],
            ] {
                assert!(validate_main_command(&invalid).is_err());
            }
            Ok(())
        }

        #[test]
        fn launch_transport_rejects_proof_aliases_before_taking_ownership() {
            assert!(validate_transport_descriptors(3, 4).is_ok());
            for (launch, liveness) in [(3, 3), (6, 4), (3, 6), (6, 6), (0, 4), (3, 2), (-1, 4)] {
                assert!(validate_transport_descriptors(launch, liveness).is_err());
            }
        }

        #[test]
        fn absolute_paths_reject_relative_and_parent_components() {
            assert!(clean_absolute(Path::new("/private/var/db/openshell/lease")));
            assert!(!clean_absolute(Path::new("relative/lease")));
            assert!(!clean_absolute(Path::new("/private/var/../tmp/lease")));
        }

        #[test]
        fn launch_files_require_root_owned_unlinked_metadata() {
            let file = tempfile::tempfile().expect("create private launch fixture");
            assert!(validate_launch_metadata(&file.metadata().expect("fixture metadata")).is_err());
        }

        #[test]
        fn liveness_requires_a_read_pipe_without_trusting_its_reported_owner() {
            let mut descriptors = [-1; 2];
            // SAFETY: pipe receives writable storage for its two distinct FDs.
            assert_eq!(unsafe { libc::pipe(descriptors.as_mut_ptr()) }, 0);
            // SAFETY: each new descriptor transfers to exactly one File owner.
            let (read, write) = unsafe {
                (
                    File::from_raw_fd(descriptors[0]),
                    File::from_raw_fd(descriptors[1]),
                )
            };
            assert!(validate_pipe(&read).is_ok());
            assert!(validate_pipe(&write).is_err());
            let regular = tempfile::tempfile().expect("create regular pipe impostor");
            assert!(validate_pipe(&regular).is_err());
            let (socket, _peer) =
                std::os::unix::net::UnixStream::pair().expect("create socket pair");
            let socket = File::from(OwnedFd::from(socket));
            assert!(validate_pipe(&socket).is_err());
        }

        #[test]
        fn parent_observation_rejects_reparenting_pid_mismatch_and_nonroot_credentials() {
            // SAFETY: the fixture contains only scalar fields; all-zero is a
            // valid short BSD record representation before setting its PID.
            let mut identity: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
            identity.pbsi_pid = 123;
            assert!(validate_parent_observation(123, 123, 123, &identity).is_ok());
            for (expected, before, after) in [
                (0, 0, 0),
                (1, 1, 1),
                (123, 1, 123),
                (123, 123, 1),
                (123, 122, 123),
                (123, 123, 124),
                (124, 124, 124),
            ] {
                assert!(validate_parent_observation(expected, before, after, &identity).is_err());
            }
            for field in 0..3 {
                identity.pbsi_ruid = u32::from(field == 0) * 62000;
                identity.pbsi_uid = u32::from(field == 1) * 62000;
                identity.pbsi_svuid = u32::from(field == 2) * 62000;
                assert!(validate_parent_observation(123, 123, 123, &identity).is_err());
            }
        }

        #[test]
        fn cli_accepts_only_descriptor_transport() {
            assert!(
                Args::try_parse_from([
                    "supervisor",
                    "--launch-fd",
                    "3",
                    "--parent-liveness-fd",
                    "4"
                ])
                .is_ok()
            );
            assert!(Args::try_parse_from(["supervisor", "--auth-token", "secret"]).is_err());
            assert!(
                Args::try_parse_from([
                    "supervisor",
                    "--launch-fd",
                    "3",
                    "--parent-liveness-fd",
                    "4",
                    "/bin/sh"
                ])
                .is_err()
            );
        }
    }
}

fn main() {
    #[cfg(target_os = "macos")]
    match platform::run() {
        Ok(exit) => std::process::exit(exit),
        Err(error) => {
            eprintln!("App Sandbox supervisor failed: {error}");
            std::process::exit(1);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("App Sandbox supervisor requires macOS");
        std::process::exit(1);
    }
}
