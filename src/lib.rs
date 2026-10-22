// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Native macOS compute-driver and isolation integration for OpenShell.
//!
//! Policy admission and runtime enforcement remain separate checks: accepting
//! a request never marks the workload ready before its supervisor is attached.

pub mod compute;
pub mod environment;
pub mod launch_proof;
pub mod process;
pub mod resources;
pub mod toolchain;
pub mod uid;

#[cfg(feature = "runtime")]
pub mod account;
#[cfg(feature = "runtime")]
pub mod backend;
#[cfg(feature = "runtime")]
pub(crate) mod backoff;
#[cfg(feature = "runtime")]
pub mod boundary;
#[cfg(feature = "runtime")]
pub mod cleanup_test;
#[cfg(feature = "runtime")]
pub mod descriptor;
#[cfg(feature = "runtime")]
pub mod helper;
#[cfg(feature = "runtime")]
pub mod manager;
#[cfg(all(feature = "runtime", target_os = "macos"))]
pub mod network;
#[cfg(feature = "runtime")]
pub mod preflight;
#[cfg(feature = "runtime")]
pub mod profile;
#[cfg(feature = "runtime")]
pub mod sftp;

#[cfg(feature = "runtime")]
pub mod workspace;
