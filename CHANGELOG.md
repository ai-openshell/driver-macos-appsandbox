<!-- rumdl-disable MD013 -->

# Changelog

This file records notable changes for each release. Release tags are `v<version>`, matching `version` in `Cargo.toml`. `UPSTREAM_REVISION` records the OpenShell commit each release builds against.

## 0.1.0 (unreleased)

The first public release. It builds against OpenShell v0.1.3 (`e1f3c82caa3ed3b65de22889ae7ef32a774878ef`) with the patches in `patches/`, and works with the stock v0.1.3 `openshell` CLI and `openshell-gateway`.

### Added

- The `openshell-driver-appsandbox` compute driver, the root `appsandbox-helper` and the patched `appsandbox-supervisor`, with the signed App Sandbox runner and the assurance probes.
- Once-per-host qualification, rerun when the helper starts, when host inputs change or on `appsandbox-helper qualify`. Each launch checks a per-sandbox subset bound to the qualification record.
- Support for macOS 26 on Apple silicon. Only 26.7.1 (25G241) has run the lifecycle live. The `unqualified-macos-majors` Cargo feature also admits macOS 14 and 15, for CI qualification only.
- `scripts/helper-admin.sh` to install, upgrade and uninstall the helper LaunchDaemon, and `scripts/setup-operator.fish` with the `deploy/` templates for the gateway and driver LaunchAgents.
- Build scripts that pin Rust 1.95.0 and the patched upstream snapshot, and `scripts/test.fish` for the tests that need no root.
- A CI workflow, a nightly macOS e2e workflow on macOS 14, 15 and 26, and a tag workflow that signs with Developer ID, notarizes and uploads a draft release.

### Known limitations

- Offline only, with one fixed filesystem profile, and no PTY or SFTP.
- At most 1,000 sandboxes per installation, because dedicated UIDs are never reused.
- A macOS point release that widens `application.sb` is caught by the CI review against `ci/reviewed-application-sb.txt`, not at runtime. A host that installs such a release qualifies again and runs workloads under the new base profile if the probes pass.

### Open questions

- macOS 14 and 15 still need a passing CI qualification and a reviewed `application.sb`.
- Create time on a release build is unmeasured against the 15 s target.
- Notarization may reject the private `com.apple.security.temporary-exception.sbpl` entitlement in `strict-runner-entitlements.plist`. No signed release has been notarized yet, and whether the hardened runtime changes the native probe results is also unverified. Until both are checked, build from source with ad hoc signatures.
