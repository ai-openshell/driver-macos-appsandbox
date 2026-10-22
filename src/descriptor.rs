// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Protected launch inputs and the policy supported by the native backend.
//!
//! This descriptor binds a gateway generation to one dedicated account and one
//! immutable signed executable. Numeric identities in JSON do not authenticate
//! the launcher: the supervisor independently verifies its root helper and
//! operator before calling `validate`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use openshell_core::SandboxSessionId;
use openshell_core::proto::sandbox::v1::SandboxPolicy;
use openshell_core::sandbox_generation::SandboxGenerationId;
use openshell_isolation_interface::contract::{
    BackendDescriptor, BackendError, ResolvedWorkloadIdentity,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::uid::{DedicatedUid, MAX_DEDICATED_ID, MIN_DEDICATED_ID};

/// Registry identity of the separately maintained macOS isolation backend.
pub const BACKEND_NAME: &str = crate::compute::ISOLATION_BACKEND;
/// Native descriptor format accepted by this release.
pub const DESCRIPTOR_VERSION: u32 = 6;
/// macOS major versions whose `application.sb` was reviewed against the strict
/// forms. Adding one takes a reviewed profile diff and a recorded passing e2e run.
#[cfg(not(feature = "unqualified-macos-majors"))]
pub const SUPPORTED_MACOS_MAJORS: &[u32] = &[26];
/// The default majors plus 14 and 15, which the e2e workflow builds with so CI
/// can qualify them. Releases never enable this feature.
#[cfg(feature = "unqualified-macos-majors")]
pub const SUPPORTED_MACOS_MAJORS: &[u32] = &[14, 15, 26];
/// Reserved sandbox ID of the helper's host-qualification lease, the one
/// descriptor ID that is not a gateway UUID.
pub const QUALIFICATION_ID: &str = "host-qualification";
/// Runner location beneath the protected installation directory.
pub const RUNNER_RELATIVE_PATH: &str = "AppSandboxRunner.app/Contents/MacOS/runner";
/// Apple's base profile, measured at host qualification.
pub const APPLICATION_PROFILE_PATH: &str = "/System/Library/Sandbox/Profiles/application.sb";
/// Fixed forms read during the runner's single App Sandbox initialization.
/// Terminal grants are limited to the ioctls needed by a controlling PTY;
/// input injection remains explicitly denied on every device.
pub const STRICT_SBPL_FORMS: [&str; 11] = [
    "(deny network*)",
    "(deny lsopen)",
    "(deny mach-lookup)",
    "(deny mach-register)",
    // The base profile grants container socket paths; match paths to deny those grants.
    "(deny network-bind network-outbound (subpath \"/\"))",
    // Prefix filters also match service names explicitly granted by the base profile.
    "(deny mach-lookup mach-register (global-name-prefix \"\") (local-name-prefix \"\"))",
    // Constrain pathname writes even when the base profile or an extension grants them.
    // File links are a separate operation; file-write* does not cover that name.
    "(deny file-write* file-link (require-all (subpath \"/\") (require-not (require-any (subpath \"/private\") (subpath \"/dev\")))))",
    // A workload must not introduce a mounted alias for a denied path.
    "(deny file-mount file-unmount (subpath \"/\"))",
    // Generated executables still inherit this process's complete sandbox.
    // This does not grant filesystem access or remove existing quarantine.
    "(allow qtn-exec-no-quarantine (subpath \"/private\"))",
    "(allow file-ioctl (require-all (vnode-type TTY) (require-any (ioctl-command 1078490131) (ioctl-command 2152231956) (ioctl-command 2152231957) (ioctl-command 2152231958) (ioctl-command 1074033690) (ioctl-command 1074033783) (ioctl-command 2147775606) (ioctl-command 1074295912) (ioctl-command 2148037735))))",
    "(deny file-ioctl (ioctl-command 2147578994))",
];
/// Exact read-only request shape supported by the signed native profile.
pub(crate) const NATIVE_READ_ONLY_ROOTS: [&str; 1] = ["/"];
/// Exact writable pathname roots; native grants and DAC may restrict them further.
pub(crate) const NATIVE_READ_WRITE_ROOTS: [&str; 2] = ["/private", "/dev"];
const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;
const MAX_POLICY_BYTES: u64 = 1024 * 1024;
const MAX_RUNNER_BYTES: u64 = 64 * 1024 * 1024;

/// The fixed private-SBPL policy implemented by this native driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeProfileMode {
    /// Historical lease evidence only. Validation never admits this profile
    /// for a new launch; recovery must retain its account and generation fence.
    StrictOfflineTaskgatedV1,
    StrictOfflineTaskgatedV2,
}

/// Measured platform identity; another build requires new host qualification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativePlatform {
    pub product_version: String,
    pub build_version: String,
    pub architecture: String,
}

impl NativePlatform {
    /// Read the host identity without trusting descriptor or environment values.
    pub fn current() -> Result<Self, BackendError> {
        #[cfg(target_os = "macos")]
        {
            Ok(Self {
                product_version: system_string(c"kern.osproductversion")?,
                build_version: system_string(c"kern.osversion")?,
                architecture: std::env::consts::ARCH.to_owned(),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(invalid("strict native profiles require macOS"))
        }
    }

    /// Admit arm64 and the reviewed macOS majors; any build within one is
    /// accepted once it passes host qualification.
    pub fn validate(&self) -> Result<(), BackendError> {
        let major = self
            .product_version
            .split('.')
            .next()
            .and_then(|major| major.parse::<u32>().ok());
        if self.architecture != "aarch64"
            || self.build_version.is_empty()
            || !major.is_some_and(|major| SUPPORTED_MACOS_MAJORS.contains(&major))
        {
            return Err(invalid(format!(
                "macOS {} is not supported; this driver supports arm64 macOS majors {SUPPORTED_MACOS_MAJORS:?}",
                self.describe()
            )));
        }
        Ok(())
    }

    /// Format as `26.7.1 (25G241, aarch64)` for qualification errors.
    pub fn describe(&self) -> String {
        format!(
            "{} ({}, {})",
            self.product_version, self.build_version, self.architecture
        )
    }
}

/// Exact signed main entitlements, decoded directly to retain duplicate-key errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeMainEntitlements {
    #[serde(rename = "com.apple.security.app-sandbox")]
    pub app_sandbox: bool,
    #[serde(rename = "com.apple.security.temporary-exception.sbpl")]
    pub sbpl: Vec<String>,
}

impl NativeMainEntitlements {
    /// Construct the only admitted main entitlement dictionary.
    pub fn strict() -> Self {
        Self {
            app_sandbox: true,
            sbpl: STRICT_SBPL_FORMS.map(str::to_owned).to_vec(),
        }
    }

    /// Require the deny-only forms in the order tested on the pinned build.
    pub fn validate(&self) -> Result<(), BackendError> {
        if self != &Self::strict() {
            return Err(invalid(
                "main entitlements differ from the strict native profile",
            ));
        }
        Ok(())
    }

    /// Hash the ordered forms with unambiguous JSON string encoding.
    /// This identifies profile input, not the kernel's compiled sandbox.
    pub fn sbpl_digest(&self) -> Result<String, BackendError> {
        let bytes = serde_json::to_vec(&self.sbpl)
            .map_err(|error| invalid(format!("encode native SBPL forms: {error}")))?;
        Ok(sha256_hex(&bytes))
    }
}

/// The child carries no optional entitlements and preserves kernel inheritance.
///
/// The child must preserve its parent's policy without requesting App Sandbox
/// setup of its own. Accept only an empty dictionary, including when absence of
/// entitlement output was established by successful external signature inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NativeInheritEntitlements {}

impl<'de> Deserialize<'de> for NativeInheritEntitlements {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct EmptyEntitlements;

        impl<'de> serde::de::Visitor<'de> for EmptyEntitlements {
            type Value = NativeInheritEntitlements;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an empty optional-entitlement dictionary")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom(
                        "child optional-entitlement dictionary must be empty",
                    ));
                }
                Ok(NativeInheritEntitlements {})
            }
        }

        // deserialize_map rejects an empty sequence, unlike a derived empty struct.
        deserializer.deserialize_map(EmptyEntitlements)
    }
}

/// Expected bytes for the fixed probes used to authorize native readiness.
///
/// These hashes originate in the protected installation configuration. A fresh
/// measurement alone cannot establish that a probe belongs to that installation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAssuranceHashes {
    pub native_probe: String,
    pub native_ls: String,
    pub native_capabilities: String,
    pub inherited_probe: String,
    pub inherited_ls: String,
    pub inherited_capabilities: String,
    pub handler_executable: String,
    pub handler_info_plist: String,
    pub handler_code_resources: String,
}

impl NativeAssuranceHashes {
    /// Reject a missing or malformed artifact identity before accessing its path.
    pub fn validate(&self) -> Result<(), BackendError> {
        for (_, digest, _) in self.installed_files() {
            validate_digest(digest)?;
        }
        Ok(())
    }

    /// Fixed installation-relative paths, expected hashes, and executable flags.
    ///
    /// The handler's plist and sealed-resource index affect URL dispatch, so
    /// they belong to the same identity check as its executable.
    pub(crate) fn installed_files(&self) -> [(&'static str, &str, bool); 9] {
        [
            ("assurance-probe", &self.native_probe, true),
            ("assurance-ls", &self.native_ls, true),
            ("assurance-capabilities", &self.native_capabilities, true),
            (
                "AppSandboxRunner.app/Contents/MacOS/AssuranceProbe",
                &self.inherited_probe,
                true,
            ),
            (
                "AppSandboxRunner.app/Contents/MacOS/AssuranceLS",
                &self.inherited_ls,
                true,
            ),
            (
                "AppSandboxRunner.app/Contents/MacOS/AssuranceCapabilities",
                &self.inherited_capabilities,
                true,
            ),
            (
                "AssuranceHandler.app/Contents/MacOS/AssuranceHandler",
                &self.handler_executable,
                true,
            ),
            (
                "AssuranceHandler.app/Contents/Info.plist",
                &self.handler_info_plist,
                false,
            ),
            (
                "AssuranceHandler.app/Contents/_CodeSignature/CodeResources",
                &self.handler_code_resources,
                false,
            ),
        ]
    }
}

/// Non-root response required from one fixed Taskgated request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTaskgatedRpc {
    pub message_id: u32,
    pub nonroot_status: i32,
}

/// Signature-validation behavior required of the pinned platform responder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeTaskgatedValidation {
    /// Flags-zero validation by this platform binary disables network fetches.
    PlatformFlagsZeroWithoutNetwork,
}

/// Exact system service permitted to remain in the task-access slot.
///
/// This is a requirement, not an endpoint observation. The root launcher must
/// authenticate the inherited endpoint against the system service, and fixed
/// child stages must verify the protected launch proof and their ancestry.
/// It names no file hash: on a sealed system volume, an Apple-anchored
/// platform signature with this identifier can only be Apple's taskgated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTaskgatedContract {
    pub version: u32,
    pub service_name: String,
    pub executable_path: String,
    pub designated_requirement: String,
    pub require_platform_responder: bool,
    pub replies_carry_no_rights: bool,
    pub validation: NativeTaskgatedValidation,
    pub protocol: [NativeTaskgatedRpc; 3],
}

impl NativeTaskgatedContract {
    /// Return the version-independent service and protocol requirements.
    pub fn pinned() -> Self {
        Self {
            version: 1,
            service_name: "com.apple.taskgated".to_owned(),
            executable_path: "/usr/libexec/taskgated".to_owned(),
            designated_requirement: "identifier com.apple.taskgated and anchor apple".to_owned(),
            require_platform_responder: true,
            replies_carry_no_rights: true,
            validation: NativeTaskgatedValidation::PlatformFlagsZeroWithoutNetwork,
            protocol: [
                NativeTaskgatedRpc {
                    message_id: 27000,
                    nonroot_status: 5,
                },
                NativeTaskgatedRpc {
                    message_id: 27002,
                    nonroot_status: 5,
                },
                NativeTaskgatedRpc {
                    message_id: 27001,
                    nonroot_status: 0,
                },
            ],
        }
    }

    /// Reject any service, executable, or protocol outside the fixed contract.
    pub fn validate(&self) -> Result<(), BackendError> {
        if self != &Self::pinned() {
            return Err(invalid("taskgated service contract is not qualified"));
        }
        Ok(())
    }

    /// Commit the complete service requirement to launch proofs and evidence.
    pub fn digest(&self) -> Result<String, BackendError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|error| invalid(format!("encode taskgated contract: {error}")))?;
        Ok(sha256_hex(&bytes))
    }
}

/// Inputs that select Apple's native profile and its qualified OS behavior.
///
/// Host qualification measures these values and binds them to the OS build
/// and boot it ran on. The base-profile hash and exact signed forms bind local
/// inputs; neither is an effective compiled-profile hash. Live denial
/// measurements remain a readiness gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeProfileIdentity {
    pub mode: NativeProfileMode,
    pub platform: NativePlatform,
    pub application_profile_sha256: String,
    pub sbpl_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_sbpl_sha256: Option<String>,
    pub taskgated: NativeTaskgatedContract,
}

impl NativeProfileIdentity {
    /// Build the strict profile for a platform and base-profile hash that a
    /// host qualification measured. This claims no measurement by itself.
    pub fn strict(
        platform: NativePlatform,
        application_profile_sha256: String,
    ) -> Result<Self, BackendError> {
        Ok(Self {
            mode: NativeProfileMode::StrictOfflineTaskgatedV2,
            platform,
            application_profile_sha256,
            sbpl_sha256: NativeMainEntitlements::strict().sbpl_digest()?,
            execution_sbpl_sha256: None,
            taskgated: NativeTaskgatedContract::pinned(),
        })
    }

    /// Measure profile inputs while carrying the fixed service requirement.
    /// The caller obtains entitlements from a verified signature. Root endpoint
    /// authentication and inherited launch-proof checks remain separate gates.
    pub fn measure(entitlements: &NativeMainEntitlements) -> Result<Self, BackendError> {
        let profile =
            read_protected_file(Path::new(APPLICATION_PROFILE_PATH), MAX_POLICY_BYTES, false)?;
        Ok(Self {
            mode: NativeProfileMode::StrictOfflineTaskgatedV2,
            platform: NativePlatform::current()?,
            application_profile_sha256: sha256_hex(&profile),
            sbpl_sha256: NativeMainEntitlements::strict().sbpl_digest()?,
            execution_sbpl_sha256: if entitlements == &NativeMainEntitlements::strict() {
                None
            } else {
                Some(entitlements.sbpl_digest()?)
            },
            taskgated: NativeTaskgatedContract::pinned(),
        })
    }

    /// Reject an unsupported platform and any change to the fixed policy inputs.
    /// The measured values themselves are bound by the host qualification.
    pub fn validate(&self) -> Result<(), BackendError> {
        if self.mode != NativeProfileMode::StrictOfflineTaskgatedV2 {
            return Err(invalid(
                "historical native profile cannot authorize a launch",
            ));
        }
        self.platform.validate()?;
        validate_digest(&self.application_profile_sha256)?;
        if let Some(digest) = &self.execution_sbpl_sha256 {
            validate_digest(digest)?;
        }
        if self.sbpl_sha256 != NativeMainEntitlements::strict().sbpl_digest()? {
            return Err(invalid("strict SBPL forms differ from this driver"));
        }
        self.taskgated.validate()
    }

    /// Name each field that differs from `expected`, with both values.
    fn difference(&self, expected: &Self) -> Option<String> {
        if self == expected {
            return None;
        }
        let mut fields = Vec::new();
        if self.platform != expected.platform {
            fields.push(format!(
                "macOS {} is not the qualified {}",
                self.platform.describe(),
                expected.platform.describe()
            ));
        }
        for (name, value, pinned) in [
            (
                APPLICATION_PROFILE_PATH,
                &self.application_profile_sha256,
                &expected.application_profile_sha256,
            ),
            (
                "strict SBPL forms",
                &self.sbpl_sha256,
                &expected.sbpl_sha256,
            ),
        ] {
            if value != pinned {
                fields.push(format!("{name} is {value}, expected {pinned}"));
            }
        }
        if fields.is_empty() {
            fields.push("profile mode or taskgated contract differs".to_owned());
        }
        Some(format!(
            "{}; run appsandbox-helper qualify",
            fields.join("; ")
        ))
    }

    /// Bind all profile inputs into helper receipts and launch evidence.
    pub fn digest(&self) -> Result<String, BackendError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|error| invalid(format!("encode native profile identity: {error}")))?;
        Ok(sha256_hex(&bytes))
    }
}

/// Read `kern.bootsessionuuid`, which changes on every boot.
pub fn current_boot_session() -> Result<String, BackendError> {
    #[cfg(target_os = "macos")]
    {
        system_string(c"kern.bootsessionuuid")
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(invalid("strict native profiles require macOS"))
    }
}

/// The host qualification record a launch relies on.
///
/// The root helper writes `state/qualification.json` once per qualifying
/// event. Each launch names that record and the boot it describes, so a
/// supervisor can reject a descriptor from another boot or OS build.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostQualificationRef {
    /// SHA-256 of the record bytes. A qualification launch has no record yet;
    /// there it is the digest of the record inputs being measured.
    pub sha256: String,
    pub os_build: String,
    pub boot_session_uuid: String,
    /// Digest of the qualification's cleanup receipt. A qualification launch
    /// carries [`RECEIPT_MEASURED_BY_THIS_LAUNCH`]: its own receipt binds this
    /// descriptor, so the descriptor cannot name it.
    pub cleanup_receipt_sha256: String,
}

/// `cleanup_receipt_sha256` of a qualification launch's own descriptor.
pub const RECEIPT_MEASURED_BY_THIS_LAUNCH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

impl HostQualificationRef {
    /// Require well-formed digests and the OS build of the descriptor's
    /// profile. The supervisor compares the live boot session and build.
    pub fn validate(&self, platform: &NativePlatform) -> Result<(), BackendError> {
        validate_digest(&self.sha256)?;
        validate_digest(&self.cleanup_receipt_sha256)?;
        if self.os_build != platform.build_version || self.boot_session_uuid.is_empty() {
            return Err(invalid(
                "host qualification does not name the profile's OS build and a boot session",
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn system_string(name: &std::ffi::CStr) -> Result<String, BackendError> {
    let mut bytes = [0_u8; 256];
    let mut length = bytes.len();
    // SAFETY: the name is NUL-terminated; bytes and length are valid writable
    // buffers. Null newp requests a read, and the buffer bounds are rechecked.
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(invalid("cannot measure native OS identity"));
    }
    let value = bytes
        .get(..length)
        .ok_or_else(|| invalid("native OS identity exceeds its size limit"))?;
    let value = std::ffi::CStr::from_bytes_with_nul(value)
        .map_err(|_| invalid("native OS identity is malformed"))?;
    value
        .to_str()
        .map(str::to_owned)
        .map_err(|_| invalid("native OS identity is not UTF-8"))
}

/// Root-helper-owned launch coordinates, without authentication credentials.
///
/// Environment values deliberately have no `Debug` implementation. The
/// supervisor validates the file and live account before decoding this data.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeDescriptor {
    pub version: u32,
    pub sandbox_id: String,
    pub generation: SandboxGenerationId,
    pub session_id: SandboxSessionId,
    pub uid: u32,
    pub gid: u32,
    pub runner: PathBuf,
    pub runner_sha256: String,
    pub inherit_helper_sha256: String,
    pub helper_sha256: String,
    pub supervisor_sha256: String,
    pub preflight_control_sha256: String,
    pub assurance: NativeAssuranceHashes,
    pub profile: NativeProfileIdentity,
    pub qualification: HostQualificationRef,
    pub container_dir: PathBuf,
    pub policy_path: PathBuf,
    pub policy_sha256: String,
    pub environment: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<crate::profile::NativeExecutionProfile>,
}

impl NativeDescriptor {
    /// Derive the protected installation root from the fixed runner location.
    pub fn installation_root(&self) -> Result<&Path, BackendError> {
        validate_canonical_path(&self.runner)?;
        if let Some(execution) = &self.execution {
            execution.validate()?;
            validate_canonical_path(&execution.template_root)?;
            let bundle = self.bundle_path()?;
            if !bundle.starts_with(
                execution
                    .state_root
                    .join("run/leases")
                    .join(self.uid.to_string()),
            ) {
                return Err(invalid(
                    "generated runner is outside the protected runtime root",
                ));
            }
            return Ok(&execution.template_root);
        }
        let root = self
            .runner
            .ancestors()
            .nth(4)
            .ok_or_else(|| invalid("runner has no installation directory"))?;
        if root.join(RUNNER_RELATIVE_PATH) != self.runner {
            return Err(invalid("runner differs from the fixed installation path"));
        }
        Ok(root)
    }

    pub fn bundle_path(&self) -> Result<&Path, BackendError> {
        let bundle = self
            .runner
            .ancestors()
            .nth(3)
            .ok_or_else(|| invalid("runner bundle missing"))?;
        if bundle.file_name().and_then(|s| s.to_str()) != Some("AppSandboxRunner.app")
            || bundle.join("Contents/MacOS/runner") != self.runner
        {
            return Err(invalid("invalid native runner bundle layout"));
        }
        Ok(bundle)
    }

    pub fn main_entitlements(&self) -> Result<NativeMainEntitlements, BackendError> {
        match &self.execution {
            Some(execution) => execution.entitlements(&self.container_dir, self.bundle_path()?),
            None => Ok(NativeMainEntitlements::strict()),
        }
    }

    /// Encode the common backend envelope. Validation still requires a trusted
    /// operator identity and live filesystem checks at the receiving process.
    pub fn encode(&self) -> Result<BackendDescriptor, BackendError> {
        let payload = serde_json::to_vec(self)
            .map_err(|error| invalid(format!("encode native descriptor: {error}")))?;
        if payload.len() > MAX_DESCRIPTOR_BYTES {
            return Err(invalid("native descriptor exceeds its size limit"));
        }
        Ok(BackendDescriptor {
            backend_name: BACKEND_NAME.to_owned(),
            payload,
        })
    }

    /// Decode bounded data for the exact admitted backend, without trusting it.
    pub fn decode(descriptor: &BackendDescriptor) -> Result<Self, BackendError> {
        if descriptor.backend_name != BACKEND_NAME
            || descriptor.payload.len() > MAX_DESCRIPTOR_BYTES
        {
            return Err(invalid("native descriptor envelope is invalid"));
        }
        serde_json::from_slice(&descriptor.payload)
            .map_err(|error| invalid(format!("decode native descriptor: {error}")))
    }

    /// Validate the assigned account, immutable assets, and workload environment.
    ///
    /// The operator UID must come from authenticated helper configuration. A
    /// value from this descriptor or an unverified peer message is not valid.
    pub fn validate(&self, independently_verified_operator_uid: u32) -> Result<(), BackendError> {
        if self.version != DESCRIPTOR_VERSION {
            return Err(invalid("unsupported native descriptor version"));
        }
        if self.sandbox_id != QUALIFICATION_ID && !canonical_sandbox_id(&self.sandbox_id) {
            return Err(invalid("sandbox ID must be a canonical non-nil UUID"));
        }
        // SandboxGenerationId's serde wrapper does not run its parser.
        SandboxGenerationId::parse(self.generation.as_str())
            .map_err(|error| invalid(format!("native generation: {error}")))?;
        DedicatedUid::new(self.uid, independently_verified_operator_uid)
            .map_err(|error| invalid(error.to_string()))?;
        if !(MIN_DEDICATED_ID..=MAX_DEDICATED_ID).contains(&self.gid) || self.gid != self.uid {
            return Err(invalid(
                "native account requires a matching dedicated UID and GID",
            ));
        }
        validate_digest(&self.runner_sha256)?;
        validate_digest(&self.inherit_helper_sha256)?;
        validate_digest(&self.helper_sha256)?;
        validate_digest(&self.supervisor_sha256)?;
        validate_digest(&self.preflight_control_sha256)?;
        self.assurance.validate()?;
        validate_digest(&self.policy_sha256)?;
        self.installation_root()?;
        self.profile.validate()?;
        if let Some(difference) =
            NativeProfileIdentity::measure(&self.main_entitlements()?)?.difference(&self.profile)
        {
            return Err(invalid(format!(
                "current native platform differs from the launch descriptor: {difference}"
            )));
        }
        self.qualification.validate(&self.profile.platform)?;
        let runner = read_protected_file(&self.runner, MAX_RUNNER_BYTES, true)?;
        if sha256_hex(&runner) != self.runner_sha256 {
            return Err(invalid(
                "signed runner digest differs from the launch descriptor",
            ));
        }
        let inherit_helper = read_protected_file(
            &self.runner.with_file_name("helper"),
            MAX_RUNNER_BYTES,
            true,
        )?;
        if sha256_hex(&inherit_helper) != self.inherit_helper_sha256 {
            return Err(invalid(
                "inheriting helper digest differs from the launch descriptor",
            ));
        }
        let policy = self.read_policy()?;
        if policy.is_empty() {
            return Err(invalid("native policy is empty"));
        }
        validate_canonical_path(&self.container_dir)?;
        let container = fs::symlink_metadata(&self.container_dir)
            .map_err(|error| invalid(format!("inspect native container: {error}")))?;
        if !container.is_dir()
            || container.uid() != self.uid
            || container.gid() != self.gid
            || container.mode() & 0o077 != 0
        {
            return Err(invalid(
                "native container must be private to its dedicated account",
            ));
        }
        validate_platform_environment(&self.environment, &self.container_dir)?;
        if self.environment.get("PATH").map(String::as_str)
            == Some(crate::toolchain::TOOLCHAIN_PATH)
        {
            // The helper checked the tools before it wrote this descriptor.
            // Check again here, as this account, before any workload runs them.
            if !crate::toolchain::command_line_tools_protected().map_err(invalid)? {
                return Err(invalid(
                    "native environment names Command Line Tools that are not installed",
                ));
            }
        }
        Ok(())
    }

    /// Read the root-owned policy through a non-following descriptor and verify
    /// its content digest before the supervisor parses it.
    pub fn read_policy(&self) -> Result<Vec<u8>, BackendError> {
        validate_digest(&self.policy_sha256)?;
        let bytes = read_protected_file(&self.policy_path, MAX_POLICY_BYTES, false)?;
        if sha256_hex(&bytes) != self.policy_sha256 {
            return Err(invalid(
                "native policy digest differs from the launch descriptor",
            ));
        }
        Ok(bytes)
    }

    /// Bind every immutable descriptor field into the resolved workload identity.
    pub fn identity(&self) -> Result<ResolvedWorkloadIdentity, BackendError> {
        let bytes = self.encode()?.payload;
        ResolvedWorkloadIdentity::new(
            self.uid,
            self.gid,
            Vec::new(),
            "native-dedicated-account".to_owned(),
            format!("sha256:{}", sha256_hex(&bytes)),
        )
    }
}

/// Admit only the platform keys the helper sets, the assigned container as
/// HOME, and either the system PATH alone or the protected toolchain PATH with
/// its fixed developer directory and SDK.
fn validate_platform_environment(
    environment: &BTreeMap<String, String>,
    container_dir: &Path,
) -> Result<(), BackendError> {
    if environment.len() > 32 {
        return Err(invalid("too many native platform environment entries"));
    }
    for (name, value) in environment {
        if !(matches!(
            name.as_str(),
            "HOME"
                | "PATH"
                | "TMPDIR"
                | "USER"
                | "LOGNAME"
                | "LANG"
                | "LC_ALL"
                | "LC_CTYPE"
                | "TERM"
        ) || crate::toolchain::toolchain_key(name))
            || value.len() > 4096
            || value.contains('\0')
        {
            return Err(invalid("unsupported native platform environment entry"));
        }
    }
    if environment.get("HOME").map(Path::new) != Some(container_dir)
        || !crate::toolchain::baseline_consistent(environment)
    {
        return Err(invalid(
            "native environment requires the assigned container HOME and the system or toolchain PATH",
        ));
    }
    Ok(())
}

/// Admit only the fixed native profile with all workload networking disabled.
///
/// The signed profile denies pathname writes outside `/private` and `/dev`.
/// It retains the base App Sandbox restrictions within those roots and adds no
/// read grant. Other allowlists are unsupported because this backend does not
/// translate caller paths into profile rules. The workdir is the assigned
/// container below `/private`, and Linux Landlock requirements remain invalid.
pub fn validate_offline_policy(policy: &SandboxPolicy) -> Result<(), BackendError> {
    crate::profile::validate_policy(policy)
}

#[cfg(test)]
fn validate_legacy_offline_policy(policy: &SandboxPolicy) -> Result<(), BackendError> {
    let filesystem_supported = policy.filesystem.as_ref().is_some_and(|filesystem| {
        filesystem.include_workdir
            && filesystem.read_only == NATIVE_READ_ONLY_ROOTS
            && filesystem.read_write == NATIVE_READ_WRITE_ROOTS
    });
    let process_supported = policy
        .process
        .as_ref()
        .is_none_or(|process| process.run_as_user.is_empty() && process.run_as_group.is_empty());
    let landlock_supported = policy
        .landlock
        .as_ref()
        .is_none_or(|landlock| matches!(landlock.compatibility.as_str(), "" | "best_effort"));
    if policy.version != 1
        || !filesystem_supported
        || !process_supported
        || !landlock_supported
        || !policy.network_policies.is_empty()
        || !policy.network_middlewares.is_empty()
    {
        return Err(BackendError::Unsupported(
            "native policy requires version 1, filesystem read_only ['/'] and read_write ['/private', '/dev'] with include_workdir, no other path lists, no identity overrides, no Landlock requirement, and no network rules or middleware".to_owned(),
        ));
    }
    Ok(())
}

fn validate_digest(value: &str) -> Result<(), BackendError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid(
            "asset digest must be 64 lowercase hexadecimal characters",
        ));
    }
    Ok(())
}

/// Whether `value` is a gateway sandbox ID: a canonical lowercase non-nil UUID.
pub fn canonical_sandbox_id(value: &str) -> bool {
    uuid::Uuid::parse_str(value)
        .is_ok_and(|id| !id.is_nil() && id.hyphenated().to_string() == value)
}

fn validate_canonical_path(path: &Path) -> Result<(), BackendError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
        || fs::canonicalize(path)
            .map_err(|error| invalid(format!("resolve native asset: {error}")))?
            != path
    {
        return Err(invalid(
            "native asset path must be absolute, canonical, and free of symlinks",
        ));
    }
    Ok(())
}

fn read_protected_file(
    path: &Path,
    maximum: u64,
    executable: bool,
) -> Result<Vec<u8>, BackendError> {
    validate_canonical_path(path)?;
    // Root ownership and non-writable ancestors prevent an account from
    // replacing a path between canonicalization, open, and the later exec.
    for ancestor in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(ancestor)
            .map_err(|error| invalid(format!("inspect native asset ancestor: {error}")))?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(invalid(
                "native executable and policy require protected root-owned ancestors",
            ));
        }
    }
    let file: File = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| invalid(format!("open native asset: {error}")))?;
    let metadata = file
        .metadata()
        .map_err(|error| invalid(format!("inspect native asset: {error}")))?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o6000 != 0
        || (executable && metadata.mode() & 0o111 == 0)
        || metadata.len() > maximum
    {
        return Err(invalid(
            "native asset must be a protected root-owned regular file within its size limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| invalid(format!("read native asset: {error}")))?;
    if bytes.len() as u64 > maximum {
        return Err(invalid("native asset grew beyond its size limit"));
    }
    Ok(bytes)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn invalid(message: impl Into<String>) -> BackendError {
    BackendError::Descriptor(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::sandbox::v1::{
        FilesystemPolicy, LandlockPolicy, NetworkPolicyRule, ProcessPolicy,
    };

    fn supported_policy() -> SandboxPolicy {
        SandboxPolicy {
            version: 1,
            filesystem: Some(FilesystemPolicy {
                include_workdir: true,
                read_only: vec!["/".to_owned()],
                read_write: vec!["/private".to_owned(), "/dev".to_owned()],
            }),
            ..SandboxPolicy::default()
        }
    }

    #[test]
    fn platform_environment_admits_the_system_or_toolchain_path() {
        let container = Path::new("/private/var/lib/test/homes/_osasb62000/Data");
        let mut environment = BTreeMap::from([
            ("HOME".to_owned(), container.to_string_lossy().into_owned()),
            ("PATH".to_owned(), crate::toolchain::SYSTEM_PATH.to_owned()),
            ("LANG".to_owned(), "en_US.UTF-8".to_owned()),
        ]);
        assert!(validate_platform_environment(&environment, container).is_ok());
        crate::toolchain::add_to(&mut environment);
        assert!(validate_platform_environment(&environment, container).is_ok());

        let mut moved = environment.clone();
        moved.insert("SDKROOT".into(), "/private/var/folders/sdk".into());
        assert!(validate_platform_environment(&moved, container).is_err());
        let mut partial = environment.clone();
        partial.remove("DEVELOPER_DIR");
        assert!(validate_platform_environment(&partial, container).is_err());
        let mut prefixed = environment.clone();
        prefixed.insert("PATH".into(), "/private/tmp:/usr/bin:/bin".into());
        assert!(validate_platform_environment(&prefixed, container).is_err());
        let mut foreign = environment.clone();
        foreign.insert("DYLD_LIBRARY_PATH".into(), "/private/tmp".into());
        assert!(validate_platform_environment(&foreign, container).is_err());
        assert!(validate_platform_environment(&environment, Path::new("/Users/operator")).is_err());
    }

    #[test]
    fn fixed_filesystem_policy_passes_released_gateway_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let yaml = r#"version: 1
filesystem_policy:
  include_workdir: true
  read_only:
    - /
  read_write:
    - /private
    - /dev
landlock:
  compatibility: best_effort
network_policies: {}
network_middlewares: {}
"#;
        let policy = openshell_policy::parse_sandbox_policy(yaml)?;
        assert_eq!(policy.filesystem, supported_policy().filesystem);
        let canonical = openshell_policy::validate_and_canonicalize_sandbox_policy(policy)?;
        validate_legacy_offline_policy(&canonical)?;
        Ok(())
    }

    #[test]
    fn offline_profile_requires_exact_fixed_filesystem_policy() {
        let supported = supported_policy();
        assert!(validate_legacy_offline_policy(&supported).is_ok());
        for (read_only, read_write, include_workdir) in [
            (vec![], vec!["/"], true),
            (vec![], vec!["/private", "/dev"], true),
            (vec!["/etc"], vec!["/private", "/dev"], true),
            (vec!["/", "/tmp"], vec!["/private", "/dev"], true),
            (vec!["/"], vec!["/"], true),
            (vec!["/"], vec!["/private"], true),
            (vec!["/"], vec!["/private/tmp", "/dev"], true),
            (vec!["/"], vec!["/private", "/dev", "/tmp"], true),
            (vec!["/"], vec!["/private", "/dev", "/dev"], true),
            (vec!["/"], vec!["/dev", "/private"], true),
            (vec!["/"], vec!["/private/", "/dev"], true),
            (vec!["/"], vec!["/private", "/dev"], false),
        ] {
            let mut policy = supported.clone();
            policy.filesystem = Some(FilesystemPolicy {
                read_only: read_only.into_iter().map(str::to_owned).collect(),
                read_write: read_write.into_iter().map(str::to_owned).collect(),
                include_workdir,
            });
            assert!(
                validate_legacy_offline_policy(&policy).is_err(),
                "accepted {policy:?}"
            );
        }
        let mut missing = supported;
        missing.filesystem = None;
        assert!(validate_legacy_offline_policy(&missing).is_err());
    }

    #[test]
    fn offline_profile_rejects_network_identity_and_landlock_overrides() {
        let mut policy = supported_policy();
        assert!(validate_legacy_offline_policy(&policy).is_ok());
        policy
            .network_policies
            .insert("provider".to_owned(), NetworkPolicyRule::default());
        assert!(validate_legacy_offline_policy(&policy).is_err());
        policy.network_policies.clear();
        policy
            .network_middlewares
            .insert("unused".to_owned(), Default::default());
        assert!(validate_legacy_offline_policy(&policy).is_err());
        policy.network_middlewares.clear();
        for (user, group) in [("root", ""), ("", "wheel")] {
            policy.process = Some(ProcessPolicy {
                run_as_user: user.to_owned(),
                run_as_group: group.to_owned(),
            });
            assert!(validate_legacy_offline_policy(&policy).is_err());
        }
        policy.process = None;
        policy.landlock = Some(LandlockPolicy {
            compatibility: "hard_requirement".to_owned(),
        });
        assert!(validate_legacy_offline_policy(&policy).is_err());
        policy.landlock = Some(LandlockPolicy {
            compatibility: "best_effort".to_owned(),
        });
        assert!(validate_legacy_offline_policy(&policy).is_ok());
        policy.version = 2;
        assert!(validate_legacy_offline_policy(&policy).is_err());
    }

    #[test]
    fn descriptor_envelope_rejects_another_backend_before_payload_decode() {
        let descriptor = BackendDescriptor {
            backend_name: "openshell-sandbox".to_owned(),
            payload: b"not json".to_vec(),
        };
        assert!(NativeDescriptor::decode(&descriptor).is_err());
    }

    #[test]
    fn strict_entitlements_reject_omitted_reordered_or_permissive_forms()
    -> Result<(), Box<dyn std::error::Error>> {
        let expected = NativeMainEntitlements::strict();
        expected.validate()?;
        let expected_digest = expected.sbpl_digest()?;
        // The ordered forms identify the signed input that denial evidence covers.
        // A profile change must invalidate receipts for the preceding input.
        assert_eq!(
            expected_digest,
            "0b35347c7c28037f4132a06d16c52632024eecb91753190f213514889076704e"
        );

        let mut former_profile = expected.clone();
        former_profile.sbpl.truncate(6);
        assert!(former_profile.validate().is_err());
        assert_ne!(former_profile.sbpl_digest()?, expected_digest);

        let mut missing = expected.clone();
        missing.sbpl.pop();
        assert!(missing.validate().is_err());
        assert_ne!(missing.sbpl_digest()?, expected_digest);

        let mut reordered = expected.clone();
        reordered.sbpl.swap(0, 1);
        assert!(reordered.validate().is_err());

        let mut permissive = expected.clone();
        permissive.sbpl.push("(allow default)".to_owned());
        assert!(permissive.validate().is_err());

        let mut disabled = expected;
        disabled.app_sandbox = false;
        assert!(disabled.validate().is_err());
        Ok(())
    }

    #[test]
    fn typed_entitlements_reject_extra_duplicate_or_wrong_type_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let encoded = serde_json::to_value(NativeMainEntitlements::strict())?;
        let mut extra = encoded.clone();
        extra
            .as_object_mut()
            .ok_or("entitlement fixture is not an object")?
            .insert("com.apple.security.network.client".to_owned(), true.into());
        assert!(serde_json::from_value::<NativeMainEntitlements>(extra).is_err());

        let mut wrong_type = encoded;
        wrong_type
            .as_object_mut()
            .ok_or("entitlement fixture is not an object")?
            .insert(
                "com.apple.security.temporary-exception.sbpl".to_owned(),
                true.into(),
            );
        assert!(serde_json::from_value::<NativeMainEntitlements>(wrong_type).is_err());

        let duplicate = br#"{"com.apple.security.app-sandbox":true,"com.apple.security.app-sandbox":false,"com.apple.security.temporary-exception.sbpl":[]}"#;
        assert!(serde_json::from_slice::<NativeMainEntitlements>(duplicate).is_err());
        let helper_with_profile = br#"{"com.apple.security.app-sandbox":true,"com.apple.security.inherit":true,"com.apple.security.temporary-exception.sbpl":[]}"#;
        assert!(serde_json::from_slice::<NativeInheritEntitlements>(helper_with_profile).is_err());
        Ok(())
    }

    #[test]
    fn empty_child_entitlements_reject_non_maps_and_any_optional_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let empty: NativeInheritEntitlements = serde_json::from_slice(b"{}")?;
        assert_eq!(serde_json::to_vec(&empty)?, b"{}");
        for rejected in [
            b"[]".as_slice(),
            b"null".as_slice(),
            b"true".as_slice(),
            br#"{"com.apple.security.app-sandbox":true,"com.apple.security.inherit":true}"#,
            br#"{"com.apple.security.temporary-exception.sbpl":[]}"#,
            br#"{"unknown":false}"#,
        ] {
            assert!(serde_json::from_slice::<NativeInheritEntitlements>(rejected).is_err());
        }
        Ok(())
    }

    fn qualified_profile() -> Result<NativeProfileIdentity, BackendError> {
        NativeProfileIdentity::strict(
            NativePlatform {
                product_version: "26.7.1".to_owned(),
                build_version: "25G241".to_owned(),
                architecture: "aarch64".to_owned(),
            },
            "a".repeat(64),
        )
    }

    #[test]
    fn platform_admits_only_arm64_on_allowlisted_majors() {
        let platform = |version: &str, architecture: &str| NativePlatform {
            product_version: version.to_owned(),
            build_version: "25G241".to_owned(),
            architecture: architecture.to_owned(),
        };
        for version in ["26", "26.7.1"] {
            assert!(platform(version, "aarch64").validate().is_ok(), "{version}");
        }
        for version in ["14.0", "14.7.6", "15.6.1"] {
            assert_eq!(
                platform(version, "aarch64").validate().is_ok(),
                cfg!(feature = "unqualified-macos-majors"),
                "{version}"
            );
        }
        let expected = format!("arm64 macOS majors {SUPPORTED_MACOS_MAJORS:?}");
        for (version, architecture) in [
            ("13.7.1", "aarch64"),
            ("16.0", "aarch64"),
            ("27.0", "aarch64"),
            ("11.7", "aarch64"),
            ("", "aarch64"),
            ("x.1", "aarch64"),
            ("26.7.1", "x86_64"),
            ("15.6.1", "x86_64"),
        ] {
            let error = platform(version, architecture)
                .validate()
                .err()
                .map(|error| error.to_string());
            assert!(
                error
                    .as_deref()
                    .is_some_and(|message| message.contains(&expected)),
                "{version} {architecture}: {error:?}"
            );
        }
        let mut no_build = platform("26.7.1", "aarch64");
        no_build.build_version.clear();
        assert!(no_build.validate().is_err());
    }

    #[test]
    fn strict_profile_rejects_changed_architecture_forms_or_service_contract()
    -> Result<(), Box<dyn std::error::Error>> {
        let profile = qualified_profile()?;
        profile.validate()?;
        // Any build within an allowed major is accepted; the record binds it.
        let mut other_build = profile.clone();
        other_build.platform.build_version = "25H12".to_owned();
        other_build.validate()?;
        assert_ne!(other_build.digest()?, profile.digest()?);
        let mut taskgated = profile.taskgated.clone();
        taskgated.require_platform_responder = false;
        for changed in [
            NativeProfileIdentity {
                mode: NativeProfileMode::StrictOfflineTaskgatedV1,
                ..profile.clone()
            },
            NativeProfileIdentity {
                platform: NativePlatform {
                    architecture: "x86_64".to_owned(),
                    ..profile.platform.clone()
                },
                ..profile.clone()
            },
            NativeProfileIdentity {
                application_profile_sha256: "A".repeat(64),
                ..profile.clone()
            },
            NativeProfileIdentity {
                sbpl_sha256: "b".repeat(64),
                ..profile.clone()
            },
            NativeProfileIdentity {
                taskgated,
                ..profile.clone()
            },
        ] {
            assert!(changed.validate().is_err());
            assert_ne!(changed.digest()?, profile.digest()?);
        }
        Ok(())
    }

    #[test]
    fn changed_profile_error_reports_measured_and_expected_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let profile = qualified_profile()?;
        let changed = NativeProfileIdentity {
            platform: NativePlatform {
                product_version: "26.8".to_owned(),
                build_version: "25H12".to_owned(),
                ..profile.platform.clone()
            },
            application_profile_sha256: "b".repeat(64),
            ..profile.clone()
        };
        let message = changed
            .difference(&profile)
            .ok_or("changed profile was accepted")?;
        for expected in [
            "macOS 26.8 (25H12, aarch64) is not the qualified 26.7.1 (25G241, aarch64)",
            &format!(
                "{APPLICATION_PROFILE_PATH} is {}, expected {}",
                "b".repeat(64),
                "a".repeat(64)
            ),
            "run appsandbox-helper qualify",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        assert_eq!(profile.difference(&profile), None);
        Ok(())
    }

    #[test]
    fn qualification_ref_requires_digests_and_the_profile_build()
    -> Result<(), Box<dyn std::error::Error>> {
        let platform = qualified_profile()?.platform;
        let reference = HostQualificationRef {
            sha256: "c".repeat(64),
            os_build: platform.build_version.clone(),
            boot_session_uuid: "6B2D7E57-58E0-4A43-8A43-0E3C2F1D7F21".to_owned(),
            cleanup_receipt_sha256: "d".repeat(64),
        };
        reference.validate(&platform)?;
        HostQualificationRef {
            cleanup_receipt_sha256: RECEIPT_MEASURED_BY_THIS_LAUNCH.to_owned(),
            ..reference.clone()
        }
        .validate(&platform)?;
        for changed in [
            HostQualificationRef {
                os_build: "25H12".to_owned(),
                ..reference.clone()
            },
            HostQualificationRef {
                boot_session_uuid: String::new(),
                ..reference.clone()
            },
            HostQualificationRef {
                sha256: "C".repeat(64),
                ..reference.clone()
            },
            HostQualificationRef {
                cleanup_receipt_sha256: String::new(),
                ..reference.clone()
            },
        ] {
            assert!(changed.validate(&platform).is_err());
        }
        Ok(())
    }

    #[test]
    fn taskgated_contract_rejects_changed_service_identity_and_protocol()
    -> Result<(), Box<dyn std::error::Error>> {
        let expected = NativeTaskgatedContract::pinned();
        expected.validate()?;
        // runner.c compares this digest; both sides change together.
        assert_eq!(
            String::from_utf8(serde_json::to_vec(&expected)?)?,
            r#"{"version":1,"service_name":"com.apple.taskgated","executable_path":"/usr/libexec/taskgated","designated_requirement":"identifier com.apple.taskgated and anchor apple","require_platform_responder":true,"replies_carry_no_rights":true,"validation":"platform_flags_zero_without_network","protocol":[{"message_id":27000,"nonroot_status":5},{"message_id":27002,"nonroot_status":5},{"message_id":27001,"nonroot_status":0}]}"#
        );
        assert_eq!(
            expected.digest()?,
            "0092fb13d78138c9cbe75fcc74ee8f6d9221e9e3e45ee17a4f868eee0fa93151"
        );
        let encoded = serde_json::to_value(&expected)?;
        for (field, changed) in [
            ("version", serde_json::json!(2)),
            ("service_name", serde_json::json!("example.service")),
            ("executable_path", serde_json::json!("/tmp/taskgated")),
            ("designated_requirement", serde_json::json!("anchor apple")),
            ("require_platform_responder", serde_json::json!(false)),
            ("replies_carry_no_rights", serde_json::json!(false)),
        ] {
            let mut value = encoded.clone();
            value[field] = changed;
            let changed: NativeTaskgatedContract = serde_json::from_value(value)?;
            assert!(changed.validate().is_err());
            assert_ne!(changed.digest()?, expected.digest()?);
        }
        for removed in [
            "executable_sha256",
            "executable_cdhash",
            "security_framework_uuid",
        ] {
            let mut value = encoded.clone();
            value[removed] = serde_json::json!("a".repeat(64));
            assert!(serde_json::from_value::<NativeTaskgatedContract>(value).is_err());
        }
        let mut status = expected.clone();
        status.protocol[0].nonroot_status = 0;
        assert!(status.validate().is_err());
        let mut reordered = expected.clone();
        reordered.protocol.swap(0, 1);
        assert!(reordered.validate().is_err());
        let mut method = expected;
        method.protocol[2].message_id = 27003;
        assert!(method.validate().is_err());
        Ok(())
    }

    #[test]
    fn taskgated_profile_requires_exact_new_schema() -> Result<(), Box<dyn std::error::Error>> {
        let profile = qualified_profile()?;
        let value = serde_json::to_value(&profile)?;
        for field in ["taskgated", "mode", "platform"] {
            let mut missing = value.clone();
            missing
                .as_object_mut()
                .ok_or("profile fixture is not an object")?
                .remove(field);
            assert!(serde_json::from_value::<NativeProfileIdentity>(missing).is_err());
        }
        let mut legacy = value.clone();
        legacy["mode"] = serde_json::json!("strict_offline_v1");
        assert!(serde_json::from_value::<NativeProfileIdentity>(legacy).is_err());
        let mut missing = value.clone();
        missing["taskgated"]
            .as_object_mut()
            .ok_or("taskgated fixture is not an object")?
            .remove("protocol");
        assert!(serde_json::from_value::<NativeProfileIdentity>(missing).is_err());
        let mut extra = value.clone();
        extra["taskgated"]["allow_unknown_ports"] = serde_json::json!(true);
        assert!(serde_json::from_value::<NativeProfileIdentity>(extra).is_err());
        let mut fallback = value;
        fallback["taskgated"]["validation"] = serde_json::json!("optional");
        assert!(serde_json::from_value::<NativeProfileIdentity>(fallback).is_err());
        Ok(())
    }
}
