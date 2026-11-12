// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Deterministic, root-signed per-generation restrictions. Policy strings
//! never become executable SBPL: paths are validated and encoded as literals.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use openshell_core::proto::SandboxPolicy;
use openshell_isolation_interface::contract::BackendError;
use serde::{Deserialize, Serialize};

use crate::descriptor::{NativeMainEntitlements, STRICT_SBPL_FORMS};

pub const PROXY_LISTENER_FD: i32 = 7;
const MAX_PATHS: usize = 64;
pub(crate) const ALPHA8_SUPERVISOR_READ: &str =
    "/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-supervisor";
const CONTROL_ROOTS: [&str; 4] = [
    "/private/var/lib/os-asb",
    "/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox",
    "/Library/Application Support/OpenShellAppSandbox",
    "/private/var/lib/openshell-appsandbox/homes",
];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRuntimeOptions {
    #[serde(default)]
    pub service_ports: BTreeSet<u16>,
    /// macOS has no guest loopback namespace. Explicit operator opt-in is
    /// required because configured service ports may bind host interfaces.
    #[serde(default)]
    pub allow_host_network_services: bool,
    #[serde(default)]
    pub mounts: Vec<NativeMount>,
    #[serde(default)]
    pub limits: NativeLimits,
}

pub use crate::resources::NativeLimits;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeMount {
    pub source: PathBuf,
    /// Relative to the app container. Host mounting syscalls remain denied.
    pub destination: PathBuf,
    #[serde(default = "read_only_default")]
    pub read_only: bool,
}

fn read_only_default() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeExecutionProfile {
    pub template_root: PathBuf,
    pub state_root: PathBuf,
    pub read_only: Vec<PathBuf>,
    pub read_write: Vec<PathBuf>,
    pub include_workdir: bool,
    pub proxy_addr: Option<SocketAddr>,
    pub options: NativeRuntimeOptions,
}

fn invalid(message: &str) -> BackendError {
    BackendError::Descriptor(message.to_owned())
}

pub fn validate_path(path: &Path) -> Result<(), BackendError> {
    let text = path
        .to_str()
        .ok_or_else(|| invalid("native policy paths must be UTF-8"))?;
    if !path.is_absolute()
        || text.len() > 2048
        || text.chars().any(char::is_control)
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(invalid(
            "native policy requires bounded absolute paths without traversal or control characters",
        ));
    }
    Ok(())
}

pub fn validate_policy(policy: &SandboxPolicy) -> Result<(), BackendError> {
    if policy.version != 1
        || policy
            .process
            .as_ref()
            .is_some_and(|p| !p.run_as_user.is_empty() || !p.run_as_group.is_empty())
        || policy
            .landlock
            .as_ref()
            .is_some_and(|l| !matches!(l.compatibility.as_str(), "" | "best_effort"))
        || !policy.network_middlewares.is_empty()
    {
        return Err(invalid(
            "native policy requires version 1, helper-assigned identity, best-effort Landlock and no unregistered middleware",
        ));
    }
    let fs = policy
        .filesystem
        .as_ref()
        .ok_or_else(|| invalid("native filesystem policy is required"))?;
    if fs.read_only.len() + fs.read_write.len() > MAX_PATHS {
        return Err(invalid("native filesystem policy has too many paths"));
    }
    if fs
        .read_only
        .iter()
        .chain(&fs.read_write)
        .map(String::len)
        .sum::<usize>()
        > 8192
    {
        return Err(invalid("native policy paths exceed their byte limit"));
    }
    for path in fs.read_only.iter().chain(&fs.read_write) {
        validate_path(Path::new(path))?;
    }
    Ok(())
}

/// New-launch admission is stricter than historical record decoding. Old
/// unqualified policies must remain readable for stop/delete after an upgrade.
pub fn validate_launch_policy(policy: &SandboxPolicy) -> Result<(), BackendError> {
    validate_policy(policy)?;
    let fs = policy
        .filesystem
        .as_ref()
        .ok_or_else(|| invalid("native filesystem policy is required"))?;
    // The runner's positive control proves writable container access. Read
    // grants are compiled separately, so they need not inherit all base reads.
    if !fs.include_workdir {
        return Err(invalid(
            "native launch requires filesystem_policy.include_workdir: true for its writable container proof",
        ));
    }
    Ok(())
}

impl NativeRuntimeOptions {
    pub fn validate(&self) -> Result<(), BackendError> {
        if self.service_ports.len() > 32
            || self.service_ports.contains(&0)
            || self.mounts.len() > 32
        {
            return Err(invalid(
                "native runtime has too many services/mounts or an invalid port",
            ));
        }
        if !self.service_ports.is_empty() && !self.allow_host_network_services {
            return Err(invalid(
                "native service ports require explicit allow_host_network_services because host networking is shared",
            ));
        }
        let mut destinations = BTreeSet::new();
        if self
            .mounts
            .iter()
            .map(|m| m.source.as_os_str().len() + m.destination.as_os_str().len())
            .sum::<usize>()
            > 8192
        {
            return Err(invalid("native mount paths exceed their byte limit"));
        }
        for mount in &self.mounts {
            validate_path(&mount.source)?;
            if CONTROL_ROOTS.iter().any(|root| {
                mount.source.starts_with(root) || Path::new(root).starts_with(&mount.source)
            }) {
                return Err(invalid("native mounts cannot overlap control-plane paths"));
            }
            let text = mount
                .destination
                .to_str()
                .ok_or_else(|| invalid("mount destination must be UTF-8"))?;
            if text.is_empty()
                || text.len() > 1024
                || text.chars().any(char::is_control)
                || mount.destination.is_absolute()
                || mount
                    .destination
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_)))
                || self.mounts.iter().any(|other| {
                    other.destination != mount.destination
                        && (other.destination.starts_with(&mount.destination)
                            || mount.destination.starts_with(&other.destination))
                })
                || !destinations.insert(mount.destination.clone())
            {
                return Err(invalid(
                    "native mount destinations must be distinct nonoverlapping relative paths",
                ));
            }
        }
        let l = &self.limits;
        if l.max_processes
            .is_some_and(|value| !(8..=4096).contains(&value))
            || l.max_open_files
                .is_some_and(|value| !(32..=65536).contains(&value))
            || l.max_resident_bytes
                .is_some_and(|value| value < 1024 * 1024)
            || l.max_cpu_time_millis == Some(0)
        {
            return Err(invalid(
                "native resource budgets are zero, too small or exceed host bounds",
            ));
        }
        Ok(())
    }
}

pub(crate) fn legacy_filesystem(read_only: &[PathBuf], read_write: &[PathBuf]) -> bool {
    let baseline = crate::compute::filesystem_baseline();
    read_only.iter().any(|path| path == Path::new("/"))
        && read_only.iter().all(|path| {
            path == Path::new("/")
                // Retained Alpha8 policies must keep the legacy write envelope.
                || path == Path::new(ALPHA8_SUPERVISOR_READ)
                || baseline
                    .read_only
                    .iter()
                    .any(|base| path == Path::new(base))
        })
        && read_write.len() == 2
        && read_write.contains(&PathBuf::from("/private"))
        && read_write.contains(&PathBuf::from("/dev"))
}

// Resolve the nearest existing ancestor too, so a missing suffix cannot hide
// an escaping symlink. The helper prepares profiles after proving the UID idle.
fn existing_prefix(path: &Path) -> Result<PathBuf, BackendError> {
    let mut ancestor = path;
    let mut suffix = Vec::new();
    loop {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) => {
                let mut resolved = std::fs::canonicalize(ancestor)
                    .map_err(|_| invalid("native policy path cannot be resolved"))?;
                for part in suffix.iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                suffix.push(
                    ancestor
                        .file_name()
                        .ok_or_else(|| invalid("native path has no existing root"))?,
                );
                ancestor = ancestor
                    .parent()
                    .ok_or_else(|| invalid("native path has no existing root"))?;
            }
            Err(_) => return Err(invalid("native policy path cannot be inspected")),
        }
    }
}

fn resolve_profile_path(path: &Path, container: &Path) -> Result<PathBuf, BackendError> {
    if let Ok(relative) = path.strip_prefix("/sandbox") {
        let root = existing_prefix(container)?;
        let resolved = existing_prefix(&container.join(relative))?;
        if !resolved.starts_with(&root) {
            return Err(invalid("virtual sandbox policy path escapes its container"));
        }
        Ok(resolved)
    } else {
        Ok(std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()))
    }
}

impl NativeExecutionProfile {
    pub fn from_policy(
        policy: &SandboxPolicy,
        template_root: PathBuf,
        state_root: PathBuf,
        proxy_addr: Option<SocketAddr>,
        options: NativeRuntimeOptions,
    ) -> Result<Self, BackendError> {
        validate_launch_policy(policy)?;
        options.validate()?;
        let fs = policy
            .filesystem
            .as_ref()
            .ok_or_else(|| invalid("filesystem policy missing"))?;
        let value = Self {
            template_root,
            state_root,
            read_only: fs.read_only.iter().map(PathBuf::from).collect(),
            read_write: fs.read_write.iter().map(PathBuf::from).collect(),
            include_workdir: fs.include_workdir,
            proxy_addr,
            options,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), BackendError> {
        self.options.validate()?;
        validate_path(&self.template_root)?;
        validate_path(&self.state_root)?;
        if self.read_only.len() + self.read_write.len() > MAX_PATHS {
            return Err(invalid("too many native execution paths"));
        }
        if self
            .read_only
            .iter()
            .chain(&self.read_write)
            .map(|p| p.as_os_str().len())
            .sum::<usize>()
            > 8192
        {
            return Err(invalid("native policy paths exceed their byte limit"));
        }
        for path in self.read_only.iter().chain(&self.read_write) {
            validate_path(path)?;
        }
        if self.proxy_addr.is_some_and(|address| {
            address.ip() != std::net::Ipv4Addr::LOCALHOST || address.port() == 0
        }) {
            return Err(invalid(
                "native proxy must use an assigned IPv4 loopback port",
            ));
        }
        Ok(())
    }

    pub fn entitlements(
        &self,
        container: &Path,
        bundle: &Path,
    ) -> Result<NativeMainEntitlements, BackendError> {
        self.validate()?;
        validate_path(container)?;
        validate_path(bundle)?;
        let literal = |path: &Path| -> Result<String, BackendError> {
            serde_json::to_string(
                path.to_str()
                    .ok_or_else(|| invalid("non-UTF8 profile path"))?,
            )
            .map_err(|_| invalid("encode native profile path"))
        };
        let filter = |paths: &BTreeSet<PathBuf>| -> Result<String, BackendError> {
            if paths.is_empty() {
                return Ok("(subpath \"/nonexistent-native-deny-root\")".into());
            }
            let parts = paths
                .iter()
                .map(|path| Ok(format!("(subpath {})", literal(path)?)))
                .collect::<Result<Vec<_>, BackendError>>()?;
            Ok(format!("(require-any {})", parts.join(" ")))
        };
        let mut forms = STRICT_SBPL_FORMS
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>();
        // Replace the fixed write envelope with the admitted per-sandbox set.
        forms.remove(6);
        let mut readable: BTreeSet<PathBuf> = ["/System", "/usr", "/bin", "/sbin", "/dev"]
            .map(PathBuf::from)
            .into();
        readable.insert(bundle.to_path_buf());
        let mut writable = BTreeSet::new();
        let inherit_base_reads = self.read_only.iter().any(|path| path == Path::new("/"));
        for path in &self.read_only {
            if path != Path::new("/") {
                readable.insert(resolve_profile_path(path, container)?);
            }
        }
        let legacy_writes = legacy_filesystem(&self.read_only, &self.read_write);
        for path in &self.read_write {
            writable.insert(resolve_profile_path(path, container)?);
            if !legacy_writes || path != Path::new("/private") {
                readable.insert(resolve_profile_path(path, container)?);
            }
        }
        if self.include_workdir {
            readable.insert(container.to_path_buf());
            writable.insert(container.to_path_buf());
        }
        // Device access is still narrowed by the base App Sandbox and DAC.
        if !self.read_only.iter().any(|path| path == Path::new("/dev")) {
            writable.insert(PathBuf::from("/dev"));
        }
        for mount in &self.options.mounts {
            readable.insert(mount.source.clone());
            if !mount.read_only {
                writable.insert(mount.source.clone());
            }
        }
        for path in &readable {
            if path != Path::new("/dev") {
                forms.push(format!(
                    "(allow file-read* process-exec (subpath {}))",
                    literal(path)?
                ));
            }
        }
        for path in &writable {
            if path != Path::new("/dev") && !(legacy_writes && path == Path::new("/private")) {
                forms.push(format!(
                    "(allow file-read* file-write* file-link process-exec (subpath {}))",
                    literal(path)?
                ));
                forms.push(format!(
                    "(allow qtn-exec-no-quarantine (subpath {}))",
                    literal(path)?
                ));
            }
        }
        forms.push(format!(
            "(deny file-write* file-link (require-all (subpath \"/\") (require-not {})))",
            filter(&writable)?
        ));
        if !inherit_base_reads {
            // dyld's libignition opens the root directory for openat; preserve
            // that literal base-profile grant without admitting its descendants.
            forms.push("(allow file-read* (literal \"/\"))".into());
            forms.push(format!("(deny file-read-data file-map-executable process-exec (require-all (subpath \"/\") (require-not (require-any (literal \"/\") {}))))", filter(&readable)?));
        }
        // A policy path cannot expose same-UID supervisor credentials or let
        // the workload replace installed code, even when '/' was requested.
        forms.push(format!("(deny file-read* file-write* file-link process-exec (require-all (subpath {}) (require-not (require-any (subpath {}) (subpath {})))))",
                           literal(&self.state_root)?, literal(container)?, literal(bundle)?));
        forms.push(format!(
            "(deny file-write* file-link (subpath {}))",
            literal(&self.template_root)?
        ));
        forms.push(format!(
            "(deny file-read* process-exec (literal {}))",
            literal(&self.template_root.join("appsandbox-supervisor"))?
        ));
        forms.push("(deny file-read* file-write* file-link process-exec (subpath \"/Library/Application Support/OpenShellAppSandbox\"))".into());
        forms.push(format!("(deny file-read* file-write* file-link process-exec (require-all (subpath \"/private/var/lib/openshell-appsandbox/homes\") (require-not (subpath {}))))",literal(container)?));
        if let Some(address) = self.proxy_addr {
            forms.remove(0);
            let remote = format!(
                "(require-all (socket-domain AF_INET) (socket-type SOCK_STREAM) (remote ip \"localhost:{}\"))",
                address.port()
            );
            forms.push(format!("(allow network-outbound {remote})"));
            forms.push(format!("(deny network-outbound (require-not {remote}))"));
            let mut local = Vec::new();
            for port in &self.options.service_ports {
                local.push(format!("(local ip \"localhost:{port}\")"));
            }
            if local.is_empty() {
                forms.push("(deny network-bind network-inbound)".into());
            } else {
                let local = format!(
                    "(require-all (socket-domain AF_INET) (socket-type SOCK_STREAM) (require-any {}))",
                    local.join(" ")
                );
                forms.push(format!("(allow network-bind network-inbound {local})"));
                forms.push(format!(
                    "(deny network-bind network-inbound (require-not {local}))"
                ));
            }
        } else if !self.options.service_ports.is_empty() {
            return Err(invalid(
                "native services require the mediated network profile",
            ));
        }
        // Keep source write denials after every enclosing filesystem grant.
        // App Sandbox rule precedence must not turn a read-only source inside
        // the writable workspace into a writable alias.
        for mount in &self.options.mounts {
            if mount.read_only {
                forms.push(format!(
                    "(deny file-write* file-link (subpath {}))",
                    literal(&mount.source)?
                ));
            }
        }
        Ok(NativeMainEntitlements {
            app_sandbox: true,
            sbpl: forms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_reject_control_paths_and_mount_destination_escapes() {
        for source in [
            "/",
            "/private",
            "/private/var/lib/os-asb",
            "/Library/PrivilegedHelperTools",
        ] {
            let options = NativeRuntimeOptions {
                mounts: vec![NativeMount {
                    source: source.into(),
                    destination: "data".into(),
                    read_only: true,
                }],
                ..Default::default()
            };
            assert!(options.validate().is_err(), "{source}");
        }
        for destination in ["", "../escape", "/absolute", "a/../escape"] {
            let options = NativeRuntimeOptions {
                mounts: vec![NativeMount {
                    source: "/Users/Shared/project".into(),
                    destination: destination.into(),
                    read_only: true,
                }],
                ..Default::default()
            };
            assert!(options.validate().is_err(), "{destination}");
        }
    }

    #[test]
    fn network_and_filesystem_forms_are_narrow_and_deterministic() -> Result<(), BackendError> {
        validate_launch_policy(&SandboxPolicy {
            version: 1,
            filesystem: Some(openshell_core::proto::FilesystemPolicy {
                include_workdir: true,
                read_only: vec!["/usr".into()],
                read_write: vec!["/sandbox".into()],
            }),
            ..Default::default()
        })?;
        let value = NativeExecutionProfile {
            template_root: "/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox".into(),
            state_root: "/private/var/lib/os-asb".into(),
            read_only: vec!["/usr".into()],
            read_write: vec!["/sandbox".into()],
            include_workdir: true,
            proxy_addr: Some(
                "127.0.0.1:24567"
                    .parse()
                    .map_err(|_| invalid("test address"))?,
            ),
            options: Default::default(),
        };
        let container = Path::new("/private/var/lib/os-asb/homes/test/Data");
        let bundle = Path::new("/private/var/lib/os-asb/runtime/test/AppSandboxRunner.app");
        let entitlements = value.entitlements(container, bundle)?;
        let forms = entitlements.sbpl.join("\n");
        assert!(forms.contains("(remote ip \"localhost:24567\")"));
        assert!(forms.contains("(deny network-bind network-inbound)"));
        assert!(forms.contains("(deny file-read-data file-map-executable process-exec"));
        assert!(!forms.contains("(allow network*)"));
        assert_eq!(entitlements, value.entitlements(container, bundle)?);
        let mut legacy = value.clone();
        legacy.proxy_addr = None;
        legacy.read_only = vec!["/".into()];
        legacy.read_write = vec!["/private".into(), "/dev".into()];
        let before = legacy.entitlements(container, bundle)?;
        legacy.read_only.extend(
            crate::compute::filesystem_baseline()
                .read_only
                .into_iter()
                .map(PathBuf::from),
        );
        assert_eq!(
            before,
            legacy.entitlements(container, bundle)?,
            "composing native prerequisites cannot widen the legacy write envelope"
        );
        legacy.read_write.reverse();
        assert_eq!(
            before,
            legacy.entitlements(container, bundle)?,
            "reordering legacy paths cannot widen permissions"
        );
        legacy.read_only.push(ALPHA8_SUPERVISOR_READ.into());
        for profile in [before, legacy.entitlements(container, bundle)?] {
            assert!(
                !profile.sbpl.iter().any(|s| s
                    == "(allow file-read* file-write* file-link process-exec (subpath \"/private\"))"),
                "retaining Alpha8's supervisor path cannot widen legacy writes"
            );
        }
        Ok(())
    }
}
