// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Admission shared by create, the root helper, and each workload exec.

use openshell_isolation_interface::contract::BackendError;

/// Bound environment storage and exec argument space before provisioning.
pub const MAX_ENVIRONMENT_ENTRIES: usize = 128;
pub const MAX_ENVIRONMENT_BYTES: usize = 32 * 1024;

/// Validate caller environment without exposing its values in errors.
pub fn validate_workload_environment<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), BackendError> {
    let mut count = 0;
    let mut bytes = 0;
    for (name, value) in entries {
        validate_entry(name, value)?;
        if reserved_name(name) {
            return Err(BackendError::Denied(format!(
                "caller cannot replace platform environment key {name}"
            )));
        }
        count += 1;
        bytes += name.len() + value.len() + 2;
        if count > MAX_ENVIRONMENT_ENTRIES || bytes > MAX_ENVIRONMENT_BYTES {
            return Err(BackendError::Denied(
                "workload environment exceeds its entry or byte limit".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_entry(name: &str, value: &str) -> Result<(), BackendError> {
    if name.is_empty() || name.contains(['\0', '=']) || value.contains('\0') {
        return Err(BackendError::Denied(
            "environment keys and values must be valid process environment entries".into(),
        ));
    }
    Ok(())
}

fn reserved_name(name: &str) -> bool {
    matches!(
        name,
        "HOME"
            | "PATH"
            | "TMPDIR"
            | "USER"
            | "LOGNAME"
            | "SHELL"
            | "SECURITYSESSIONID"
            | "CFFIXED_USER_HOME"
            | "APP_SANDBOX_CONTAINER_ID"
    ) || [
        "LD_",
        "DYLD_",
        "OPENSHELL_",
        "SUPERVISOR_",
        "GATEWAY_",
        "SSH_",
        "XPC_",
        "__XPC_",
        "__CF_",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
        || crate::toolchain::toolchain_key(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_workload_settings_and_rejects_platform_controls() {
        assert!(
            validate_workload_environment([("PROJECT", "a=b"), ("TERM", "vt100"), ("LANG", "C")])
                .is_ok()
        );
        for name in [
            "HOME",
            "PATH",
            "TMPDIR",
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "OPENSHELL_TOKEN",
            "SSH_AUTH_SOCK",
            "SDKROOT",
            "CFFIXED_USER_HOME",
            "APP_SANDBOX_CONTAINER_ID",
            "bad=key",
            "bad\0key",
            "",
        ] {
            assert!(
                validate_workload_environment([(name, "secret")]).is_err(),
                "{name:?}"
            );
        }
        assert!(validate_workload_environment([("PROJECT", "bad\0value")]).is_err());
    }

    #[test]
    fn bounds_the_environment_and_does_not_disclose_values() {
        let value = "s".repeat(MAX_ENVIRONMENT_BYTES);
        let error = validate_workload_environment([("PROJECT", value.as_str())]).err();
        assert!(error.is_some_and(|error| !error.to_string().contains(&value)));
        assert!(
            validate_workload_environment(std::iter::repeat_n(
                ("A", "b"),
                MAX_ENVIRONMENT_ENTRIES + 1
            ))
            .is_err()
        );
    }
}
