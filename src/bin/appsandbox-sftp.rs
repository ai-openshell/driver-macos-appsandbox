// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A workload process: the signed runner supplies isolation and pipe stdio.

use miette::IntoDiagnostic;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let result = async {
        let root = std::env::current_dir().into_diagnostic()?;
        openshell_driver_appsandbox::sftp::serve(
            tokio::io::join(tokio::io::stdin(), tokio::io::stdout()),
            root,
        )
        .await
    }
    .await;
    if let Err(error) = result {
        eprintln!("appsandbox-sftp: {error}");
        std::process::exit(1);
    }
}
