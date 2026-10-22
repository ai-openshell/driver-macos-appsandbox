// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "runtime")]

use std::io;
use std::process::Stdio;
use std::time::Duration;

use russh_sftp::client::SftpSession;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Exercise the actual shipped entry point, with stdout used solely by SFTP.
#[tokio::test]
async fn bundled_server_round_trips_over_process_stdio() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_appsandbox-sftp"))
        .env_clear()
        .current_dir(root.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let input = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing server stdin"))?;
    let output = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing server stdout"))?;
    let client = tokio::time::timeout(
        Duration::from_secs(5),
        SftpSession::new(tokio::io::join(output, input)),
    )
    .await??;
    assert_eq!(client.canonicalize(".").await?, "/");
    let mut file = client.create("message.bin").await?;
    file.write_all(b"native\0sftp\n").await?;
    file.flush().await?;
    drop(file);
    let mut file = client.open("message.bin").await?;
    let mut data = Vec::new();
    file.read_to_end(&mut data).await?;
    assert_eq!(data, b"native\0sftp\n");
    drop(file);
    assert!(client.open("../escape").await.is_err());
    client.close().await?;
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await??;
    assert!(status.success());
    Ok(())
}
