// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Private local ComputeDriver service for the native macOS runtime.
//!
//! Only the operator's UID can reach this service. Privileged account and
//! process operations use a separate root helper with a fixed launch contract.

use std::{io, path::PathBuf, sync::Arc, time::Duration};

use clap::Parser;
use openshell_core::{
    external_driver_socket::{SameUidUnixIncoming, SocketCleanup, bind_private},
    proto::compute::v1::compute_driver_server::ComputeDriverServer,
    resource_admission::DriverAdmissionConfig,
};
use openshell_driver_appsandbox::{
    compute::AppSandboxComputeDriver, helper::HelperClient, manager::RuntimeManager,
};

/// Serve compute lifecycle RPCs through an authenticated local Unix socket.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Private socket used by the OpenShell gateway.
    #[arg(long)]
    bind_socket: PathBuf,
    /// Socket of the installed root helper.
    #[arg(long)]
    helper_socket: PathBuf,
    /// Operator-owned private directory for durable sandbox metadata.
    #[arg(long)]
    state_dir: PathBuf,
    /// Exact resource admission configuration acknowledged to the gateway.
    #[arg(long, default_value = "{}")]
    resource_admission_config: DriverAdmissionConfig,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    if !cfg!(target_os = "macos") {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "macOS is required").into());
    }
    // Running this network-facing adapter as root would enlarge the helper's
    // privilege boundary and give metadata mistakes unnecessary authority.
    if unsafe { libc::geteuid() } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "run the compute driver as the operator, not root",
        )
        .into());
    }
    for path in [&args.bind_socket, &args.helper_socket, &args.state_dir] {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "driver socket, helper socket, and state paths must be absolute",
            )
            .into());
        }
    }
    let runtime = RuntimeManager::open(
        args.state_dir,
        Arc::new(HelperClient::new(args.helper_socket)),
        args.resource_admission_config.clone(),
    )
    .await?;
    ensure_no_listener(&args.bind_socket).await?;
    let listener = bind_private(&args.bind_socket).map_err(io::Error::other)?;
    let _cleanup = SocketCleanup::new(args.bind_socket);
    let driver = AppSandboxComputeDriver::new(runtime, args.resource_admission_config)?;
    tracing::info!("App Sandbox compute driver listening on its private socket");
    tonic::transport::Server::builder()
        .add_service(
            ComputeDriverServer::new(driver)
                .max_decoding_message_size(1024 * 1024)
                .max_encoding_message_size(4 * 1024 * 1024),
        )
        .serve_with_incoming_shutdown(SameUidUnixIncoming::new(listener), shutdown_signal())
        .await?;
    Ok(())
}

/// Preserve a running service instead of unlinking its listening socket.
async fn ensure_no_listener(path: &std::path::Path) -> io::Result<()> {
    match tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::UnixStream::connect(path),
    )
    .await
    {
        Ok(Ok(_)) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "driver socket already has a listener",
        )),
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(())
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "cannot establish whether driver socket has a listener",
        )),
    }
}

async fn shutdown_signal() {
    let terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
    match terminate {
        Ok(mut signal) => {
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    if let Err(error) = result {
                        tracing::error!(%error, "failed to receive interrupt signal");
                    }
                }
                _ = signal.recv() => {}
            }
        }
        Err(error) => tracing::error!(%error, "failed to install termination handler"),
    }
}
