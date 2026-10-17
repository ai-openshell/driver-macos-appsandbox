// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Apple Command Line Tools for workloads inside App Sandbox.
//!
//! The developer shims in `/usr/bin` (`clang`, `git`, `python3`, `swift`) run
//! `xcrun`, which refuses to run inside App Sandbox. The Command Line Tools
//! binaries run directly, and clang finds the SDK through `SDKROOT` instead of
//! `xcrun`. The helper adds them to the baseline environment only after it
//! checks that no account except root can change the directories a workload
//! resolves programs from, so one sandbox account can't plant a program that a
//! later workload runs.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Executable directories every workload gets.
pub const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
/// The only admitted developer directory. The `xcode-select` choice is not
/// followed: an Xcode app bundle can be installed or replaced by an admin
/// user, and its toolchain lives outside `Contents/Developer/usr/bin`.
pub const DEVELOPER_DIR: &str = "/Library/Developer/CommandLineTools";
/// The SDK clang and swift use without `xcrun`.
pub const SDKROOT: &str = "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk";
/// The baseline PATH with the Command Line Tools ahead of the `/usr/bin` shims.
/// `src/runner.c` keeps an inherited PATH only when it equals this value.
pub const TOOLCHAIN_PATH: &str =
    "/Library/Developer/CommandLineTools/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// Whether `name` is a platform key that only the toolchain sets.
pub fn toolchain_key(name: &str) -> bool {
    matches!(name, "DEVELOPER_DIR" | "SDKROOT")
}

/// Whether the baseline PATH and toolchain keys form one of the two admitted
/// shapes: the system PATH alone, or the toolchain PATH with exactly the
/// fixed developer directory and SDK.
pub fn baseline_consistent(environment: &BTreeMap<String, String>) -> bool {
    let developer = environment.get("DEVELOPER_DIR").map(String::as_str);
    let sdk = environment.get("SDKROOT").map(String::as_str);
    match environment.get("PATH").map(String::as_str) {
        Some(SYSTEM_PATH) => developer.is_none() && sdk.is_none(),
        Some(TOOLCHAIN_PATH) => developer == Some(DEVELOPER_DIR) && sdk == Some(SDKROOT),
        _ => false,
    }
}

/// Add the Command Line Tools to a baseline environment that has the system
/// PATH, when [`command_line_tools_protected`] admits them.
pub fn add_to(environment: &mut BTreeMap<String, String>) {
    environment.insert("PATH".to_owned(), TOOLCHAIN_PATH.to_owned());
    environment.insert("DEVELOPER_DIR".to_owned(), DEVELOPER_DIR.to_owned());
    environment.insert("SDKROOT".to_owned(), SDKROOT.to_owned());
}

/// Check the installed Command Line Tools. `Ok(false)` means they aren't
/// installed; an error names the path that another account could change.
pub fn command_line_tools_protected() -> Result<bool, String> {
    protected(Path::new(DEVELOPER_DIR), Path::new(SDKROOT))
}

/// Require root ownership and no group or other write permission on:
///
/// - every ancestor of `developer_dir`, and `developer_dir` itself;
/// - `usr`, `usr/bin` and every entry of `usr/bin`;
/// - for each symbolic link there, the file it resolves to and every ancestor
///   of that file, or, for a dangling link, its nearest existing ancestor;
/// - the SDK directory that `sdk_root` resolves to, within `developer_dir/SDKs`.
///
/// Deeper files, such as clang's resource directory, Python's standard
/// library or SDK headers, are left to the Command Line Tools installer. A
/// full walk of the roughly 100,000 entries takes seconds, too long for every
/// launch.
pub fn protected(developer_dir: &Path, sdk_root: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(developer_dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("inspect {}: {error}", developer_dir.display())),
        Ok(_) => {}
    }
    for ancestor in developer_dir.ancestors() {
        protected_directory(ancestor)?;
    }
    let bin = developer_dir.join("usr/bin");
    protected_directory(&developer_dir.join("usr"))?;
    protected_directory(&bin)?;
    let entries = fs::read_dir(&bin).map_err(|error| format!("list {}: {error}", bin.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|error| format!("list {}: {error}", bin.display()))?
            .path();
        let metadata = inspect(&path)?;
        if metadata.file_type().is_symlink() {
            protected_link_target(&path)?;
        } else {
            protected_entry(&path, &metadata)?;
        }
    }
    let sdks = developer_dir.join("SDKs");
    protected_directory(&sdks)?;
    let sdk = contained(&sdks, sdk_root)?;
    protected_directory(&sdk)?;
    Ok(true)
}

/// Require that only root can change what a symbolic link runs. A dangling
/// link, such as `crashlog` pointing into an LLDB framework that isn't
/// installed, passes when only root can create its target.
fn protected_link_target(link: &Path) -> Result<(), String> {
    let existing = match fs::canonicalize(link) {
        Ok(target) => {
            protected_entry(&target, &inspect(&target)?)?;
            target
                .parent()
                .map(Path::to_path_buf)
                .ok_or_else(|| format!("{} resolves to /", link.display()))?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let destination = fs::read_link(link)
                .map_err(|error| format!("read link {}: {error}", link.display()))?;
            let lexical = link
                .parent()
                .map_or_else(|| destination.clone(), |parent| parent.join(&destination));
            let nearest = lexical
                .ancestors()
                .skip(1)
                .find(|ancestor| fs::symlink_metadata(ancestor).is_ok())
                .ok_or_else(|| format!("{} has no existing ancestor", lexical.display()))?;
            fs::canonicalize(nearest)
                .map_err(|error| format!("resolve {}: {error}", nearest.display()))?
        }
        Err(error) => return Err(format!("resolve {}: {error}", link.display())),
    };
    for ancestor in existing.ancestors() {
        protected_directory(ancestor)?;
    }
    Ok(())
}

fn inspect(path: &Path) -> Result<fs::Metadata, String> {
    fs::symlink_metadata(path).map_err(|error| format!("inspect {}: {error}", path.display()))
}

fn protected_directory(path: &Path) -> Result<(), String> {
    let metadata = inspect(path)?;
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    protected_entry(path, &metadata)
}

fn protected_entry(path: &Path, metadata: &fs::Metadata) -> Result<(), String> {
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "{} must be owned by root and not writable by group or others",
            path.display()
        ));
    }
    Ok(())
}

/// Resolve `path` and require the result to stay within `root`.
fn contained(root: &Path, path: &Path) -> Result<PathBuf, String> {
    let resolved =
        fs::canonicalize(path).map_err(|error| format!("resolve {}: {error}", path.display()))?;
    if resolved.starts_with(root) {
        Ok(resolved)
    } else {
        Err(format!(
            "{} resolves outside {}",
            path.display(),
            root.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn baseline(path: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("PATH".to_owned(), path.to_owned())])
    }

    #[test]
    fn toolchain_path_puts_the_tools_before_the_shims() {
        assert_eq!(
            TOOLCHAIN_PATH,
            format!("{DEVELOPER_DIR}/usr/bin:{SYSTEM_PATH}")
        );
        assert!(SDKROOT.starts_with(&format!("{DEVELOPER_DIR}/SDKs/")));
        // The runner keeps an inherited PATH only when it equals its own
        // constant, so the two definitions must stay identical.
        let runner = include_str!("runner.c");
        assert!(runner.contains(&format!("#define SYSTEM_PATH \"{SYSTEM_PATH}\"")));
        assert!(runner.contains(&format!(
            "#define TOOLCHAIN_PATH \"{DEVELOPER_DIR}/usr/bin:\" SYSTEM_PATH"
        )));
    }

    #[test]
    fn admits_only_the_two_baseline_shapes() {
        assert!(baseline_consistent(&baseline(SYSTEM_PATH)));
        let mut toolchain = baseline(SYSTEM_PATH);
        add_to(&mut toolchain);
        assert!(baseline_consistent(&toolchain));

        let mut partial = baseline(TOOLCHAIN_PATH);
        assert!(!baseline_consistent(&partial));
        partial.insert("DEVELOPER_DIR".into(), DEVELOPER_DIR.into());
        assert!(!baseline_consistent(&partial));

        let mut stray = baseline(SYSTEM_PATH);
        stray.insert("SDKROOT".into(), SDKROOT.into());
        assert!(!baseline_consistent(&stray));

        let mut moved = toolchain.clone();
        moved.insert("SDKROOT".into(), "/private/var/sdk".into());
        assert!(!baseline_consistent(&moved));
        let mut developer = toolchain;
        developer.insert(
            "DEVELOPER_DIR".into(),
            "/Applications/Xcode.app/Contents/Developer".into(),
        );
        assert!(!baseline_consistent(&developer));

        for path in [
            "/tmp:/usr/bin:/bin:/usr/sbin:/sbin",
            "/Library/Developer/CommandLineTools/usr/bin",
            "",
        ] {
            assert!(!baseline_consistent(&baseline(path)), "{path}");
        }
        assert!(!baseline_consistent(&BTreeMap::new()));
    }

    #[test]
    fn missing_tools_leave_the_system_path() -> Result<(), String> {
        assert!(!protected(
            Path::new("/Library/Developer/OpenShellAbsentTools"),
            Path::new("/Library/Developer/OpenShellAbsentTools/SDKs/MacOSX.sdk"),
        )?);
        Ok(())
    }

    #[test]
    fn rejects_tools_another_account_can_change() -> Result<(), Box<dyn std::error::Error>> {
        // A directory the test user owns stands in for tools installed or
        // replaced by a non-root account.
        let root = tempfile::tempdir()?;
        let developer = root.path().join("CommandLineTools");
        fs::create_dir_all(developer.join("usr/bin"))?;
        fs::create_dir_all(developer.join("SDKs/MacOSX26.sdk"))?;
        symlink("MacOSX26.sdk", developer.join("SDKs/MacOSX.sdk"))?;
        fs::write(developer.join("usr/bin/clang"), b"")?;
        fs::set_permissions(
            developer.join("usr/bin/clang"),
            fs::Permissions::from_mode(0o755),
        )?;
        let error = protected(&developer, &developer.join("SDKs/MacOSX.sdk"))
            .err()
            .ok_or("accepted user-owned tools")?;
        assert!(error.contains("owned by root"), "{error}");
        Ok(())
    }

    #[test]
    fn link_targets_must_be_changeable_only_by_root() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let link = |name: &str, target: &Path| -> Result<PathBuf, std::io::Error> {
            let path = root.path().join(name);
            symlink(target, &path)?;
            Ok(path)
        };
        // Resolved and dangling targets under root-owned directories pass.
        protected_link_target(&link("true", Path::new("/usr/bin/true"))?)?;
        protected_link_target(&link(
            "absent",
            Path::new("/usr/openshell-absent-framework/tool"),
        )?)?;
        // A target or a dangling target's nearest directory that the test
        // user owns fails.
        let owned = root.path().join("owned");
        fs::write(&owned, b"")?;
        assert!(protected_link_target(&link("owned-link", &owned)?).is_err());
        assert!(
            protected_link_target(&link("owned-absent", &root.path().join("absent/tool"))?)
                .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "needs the Command Line Tools installed by root on the test host"]
    fn host_command_line_tools_are_protected() -> Result<(), String> {
        assert!(command_line_tools_protected()?);
        Ok(())
    }

    #[test]
    fn checks_root_owned_system_directories() -> Result<(), String> {
        // /usr/bin and its entries are root-owned on every supported macOS,
        // so the walk itself accepts a protected tree.
        for ancestor in Path::new("/usr/bin").ancestors() {
            protected_directory(ancestor)?;
        }
        assert!(contained(Path::new("/usr"), Path::new("/usr/bin")).is_ok());
        assert!(contained(Path::new("/usr/bin"), Path::new("/bin")).is_err());
        Ok(())
    }
}
