// SPDX-License-Identifier: Apache-2.0
//! Descriptor-relative publication into an untrusted workload directory.
use openshell_isolation_interface::contract::BackendError;
use rustix::fs::{self, Mode, OFlags};
use std::io::Write as _;
use std::{
    collections::BTreeMap,
    path::{Component, Path},
};

fn denied() -> BackendError {
    BackendError::Denied("cannot publish native workload files safely".into())
}

pub fn directory(root: &Path, relative: &Path) -> Result<std::os::fd::OwnedFd, BackendError> {
    let mut parent = fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| denied())?;
    for part in relative.components() {
        let Component::Normal(part) = part else {
            return Err(denied());
        };
        match fs::mkdirat(&parent, part, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(_) => return Err(denied()),
        }
        parent = fs::openat(
            &parent,
            part,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| denied())?;
    }
    Ok(parent)
}

pub fn publish(root: &Path, relative: &Path, bytes: &[u8]) -> Result<(), BackendError> {
    let parent = directory(root, relative.parent().ok_or_else(denied)?)?;
    let name = relative.file_name().ok_or_else(denied)?;
    let temporary = format!(".publish-{}", uuid::Uuid::new_v4());
    let file = fs::openat(
        &parent,
        &temporary,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| denied())?;
    let result = (|| {
        let mut file = std::fs::File::from(file);
        file.write_all(bytes).map_err(|_| denied())?;
        file.sync_all().map_err(|_| denied())?;
        fs::renameat(&parent, &temporary, &parent, name).map_err(|_| denied())
    })();
    if result.is_err() {
        let _ = fs::unlinkat(&parent, &temporary, fs::AtFlags::empty());
    }
    result
}

pub fn install_mounts(
    root: &Path,
    mounts: &[crate::profile::NativeMount],
) -> Result<(), BackendError> {
    for mount in mounts {
        let parent = directory(root, mount.destination.parent().ok_or_else(denied)?)?;
        let name = mount.destination.file_name().ok_or_else(denied)?;
        match fs::symlinkat(&mount.source, &parent, name) {
            Ok(()) => {}
            Err(rustix::io::Errno::EXIST) => {
                let target = fs::readlinkat(&parent, name, Vec::new()).map_err(|_| denied())?;
                if target.to_bytes() != mount.source.as_os_str().as_encoded_bytes() {
                    return Err(denied());
                }
            }
            Err(_) => return Err(denied()),
        }
    }
    Ok(())
}

/// Provider file paths are Linux-shaped upstream. Publish only that explicit
/// namespace under the app container and translate matching environment paths.
pub fn provider_snapshot(
    root: &Path,
    environment: &std::collections::HashMap<String, String>,
    files: &std::collections::HashMap<String, String>,
) -> Result<BTreeMap<String, String>, BackendError> {
    crate::environment::validate_workload_environment(
        environment.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    )?;
    if files.len() > 32 || files.values().map(String::len).sum::<usize>() > 256 * 1024 {
        return Err(denied());
    }
    let prefix = "/run/openshell/providers/";
    let publication =
        Path::new(".openshell/providers").join(uuid::Uuid::new_v4().simple().to_string());
    let native = root.join(&publication);
    for (path, content) in files {
        let suffix = path.strip_prefix(prefix).ok_or_else(denied)?;
        let relative = Path::new(suffix);
        if relative
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
            || suffix.is_empty()
        {
            return Err(denied());
        }
        publish(
            root,
            &publication.join(relative),
            content
                .replace(prefix, &format!("{}/", native.display()))
                .as_bytes(),
        )?;
    }
    Ok(environment
        .iter()
        .map(|(key, value)| {
            (
                key.clone(),
                value.replace(prefix, &format!("{}/", native.display())),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_updates_keep_old_snapshot_files_and_translate_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let key = "/run/openshell/providers/acme/client.toml";
        let environment = [("CLIENT_CONFIG".to_owned(), key.to_owned())].into();
        let first = provider_snapshot(
            root.path(),
            &environment,
            &[(key.to_owned(), "first".to_owned())].into(),
        )?;
        let second = provider_snapshot(
            root.path(),
            &environment,
            &[(key.to_owned(), "second".to_owned())].into(),
        )?;
        let first = first.get("CLIENT_CONFIG").ok_or("missing first path")?;
        let second = second.get("CLIENT_CONFIG").ok_or("missing second path")?;
        assert_ne!(first, second);
        assert_eq!(std::fs::read(first)?, b"first");
        assert_eq!(std::fs::read(second)?, b"second");
        for invalid in ["/etc/credential", "/run/openshell/providers/../escape"] {
            assert!(
                provider_snapshot(
                    root.path(),
                    &environment,
                    &[(invalid.to_owned(), "bad".to_owned())].into()
                )
                .is_err()
            );
        }
        Ok(())
    }
    #[test]
    fn publication_never_follows_workload_symlinks() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::os::unix::fs::symlink(outside.path(), root.path().join(".openshell"))?;
        assert!(publish(root.path(), Path::new(".openshell/ca.pem"), b"public").is_err());
        assert!(!outside.path().join("ca.pem").exists());
        std::fs::remove_file(root.path().join(".openshell"))?;
        publish(root.path(), Path::new(".openshell/ca.pem"), b"public")?;
        assert_eq!(
            std::fs::read(root.path().join(".openshell/ca.pem"))?,
            b"public"
        );
        Ok(())
    }
}
