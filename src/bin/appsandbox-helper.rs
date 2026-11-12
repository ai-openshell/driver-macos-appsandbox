// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Root helper entry point; credential-changing modes run before Tokio exists.

use clap::{Parser, Subcommand};
use openshell_driver_appsandbox::helper::{self, HelperConfig};

#[derive(Parser)]
#[command(about = "Dedicated-account host helper for the native OpenShell driver")]
struct Arguments {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Validate the installed root configuration and run the control service.
    Serve,
    /// Validate installed paths, file ownership, signatures, and pinned hashes.
    CheckConfig,
    /// Print current qualification and account capacity without changing state.
    Status,
    /// Qualify this host now, as the operator, and print the result.
    Qualify,
    /// Remove the host-qualification lease and account, as root, with the
    /// helper service stopped.
    RetireQualification,
    /// Pin an installation without creating accounts or starting services.
    Configure {
        #[arg(long)]
        operator_uid: u32,
        /// Gateway URL the sandboxes connect to, such as https://localhost:18780.
        #[arg(long)]
        gateway_endpoint: String,
    },
    #[command(hide = true)]
    LaunchChild,
    #[command(hide = true)]
    Cleanup {
        #[arg(long)]
        sandbox_id: String,
        #[arg(long)]
        generation: String,
        #[arg(long)]
        test_nonce: Option<String>,
    },
    #[command(hide = true)]
    CleanupSelfTest {
        #[arg(long)]
        mode: String,
        #[arg(long)]
        sandbox_id: String,
        #[arg(long)]
        nonce: String,
    },
}

fn main() -> std::process::ExitCode {
    // Parsing happens in one thread. Hidden modes must never enter the async
    // runtime before permanently adopting their dedicated account identity.
    let result = match Arguments::parse().command {
        Operation::LaunchChild => helper::launch_child(),
        Operation::Cleanup {
            sandbox_id,
            generation,
            test_nonce,
        } => helper::cleanup(&sandbox_id, &generation, test_nonce.as_deref()),
        Operation::CleanupSelfTest {
            mode,
            sandbox_id,
            nonce,
        } => openshell_driver_appsandbox::cleanup_test::run_mode(&mode, &sandbox_id, &nonce),
        Operation::Configure {
            operator_uid,
            gateway_endpoint,
        } => helper::configure(operator_uid, &gateway_endpoint),
        Operation::CheckConfig => HelperConfig::load_installed().map(|_| ()),
        Operation::Status => helper::request_host_status(),
        Operation::Qualify => helper::request_host_qualification(),
        Operation::RetireQualification => helper::retire_qualification(),
        Operation::Serve => run_service(),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // Helper errors exclude request documents, command arguments and
            // bearer credentials. Never print serde's raw input diagnostics.
            eprintln!("appsandbox-helper: {}: {}", error.code(), error.message());
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_service() -> Result<(), tonic::Status> {
    let config = HelperConfig::load_installed()?;
    tracing_subscriber::fmt()
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| tonic::Status::internal("build helper async runtime"))?;
    runtime.block_on(helper::serve(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualification_commands_accept_no_arguments() -> Result<(), clap::Error> {
        let parsed = Arguments::try_parse_from(["appsandbox-helper", "qualify"])?;
        assert!(matches!(parsed.command, Operation::Qualify));
        let parsed = Arguments::try_parse_from(["appsandbox-helper", "retire-qualification"])?;
        assert!(matches!(parsed.command, Operation::RetireQualification));
        let parsed = Arguments::try_parse_from(["appsandbox-helper", "status"])?;
        assert!(matches!(parsed.command, Operation::Status));
        for command in ["qualify", "retire-qualification", "status"] {
            for extra in ["serve", "--operator-uid", "--config"] {
                assert!(Arguments::try_parse_from(["appsandbox-helper", command, extra]).is_err());
            }
        }
        assert!(Arguments::try_parse_from(["appsandbox-helper", "check-signing-service"]).is_err());
        Ok(())
    }

    #[test]
    fn cleanup_self_test_builder_matches_actual_cli_parser() -> Result<(), clap::Error> {
        for mode in ["supervisor-watch", "helper-watch", "canary"] {
            let parsed = Arguments::try_parse_from(std::iter::once("appsandbox-helper").chain(
                openshell_driver_appsandbox::cleanup_test::self_test_arguments(
                    mode,
                    "sandbox",
                    "0123456789abcdef0123456789abcdef",
                ),
            ))?;
            assert!(
                matches!(parsed.command, Operation::CleanupSelfTest { mode: actual, sandbox_id, nonce }
                if actual == mode && sandbox_id == "sandbox" && nonce == "0123456789abcdef0123456789abcdef")
            );
        }
        assert!(
            Arguments::try_parse_from([
                "appsandbox-helper",
                "cleanup-self-test",
                "canary",
                "sandbox",
                "nonce"
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn configure_requires_gateway_endpoint() -> Result<(), clap::Error> {
        assert!(
            Arguments::try_parse_from(["appsandbox-helper", "configure", "--operator-uid", "501"])
                .is_err()
        );
        let parsed = Arguments::try_parse_from([
            "appsandbox-helper",
            "configure",
            "--operator-uid",
            "501",
            "--gateway-endpoint",
            "https://127.0.0.1:8443",
        ])?;
        assert!(
            matches!(parsed.command, Operation::Configure { operator_uid: 501, gateway_endpoint }
            if gateway_endpoint == "https://127.0.0.1:8443")
        );
        Ok(())
    }

    #[test]
    fn cleanup_requires_explicit_generation() {
        assert!(
            Arguments::try_parse_from(["appsandbox-helper", "cleanup", "--sandbox-id", "sandbox"])
                .is_err()
        );
        assert!(
            Arguments::try_parse_from([
                "appsandbox-helper",
                "cleanup",
                "--sandbox-id",
                "sandbox",
                "--generation",
                "g0000000000000001"
            ])
            .is_ok()
        );
    }
}
