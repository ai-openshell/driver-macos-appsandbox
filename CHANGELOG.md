<!-- rumdl-disable MD013 -->

# Changelog

This file records notable changes for each release. Release tags are `v<version>`, matching `version` in `Cargo.toml`. `UPSTREAM_REVISION` records the OpenShell commit each release builds against.

## 0.1.0 (unreleased)

The first public release. It builds against OpenShell v0.1.3 (`e1f3c82caa3ed3b65de22889ae7ef32a774878ef`) with the patches in `patches/`.

### Added

- The `openshell-driver-appsandbox` compute driver, the root `appsandbox-helper` and the `appsandbox-supervisor`, with the signed App Sandbox runner and the assurance probes.
- Strict native mode, qualified only on macOS 26.7.1 (25G241) on Apple silicon.
- Build scripts that pin Rust 1.95.0 and the patched upstream snapshot, and `scripts/test.fish` for the tests that need no root.
- A macOS CI workflow, and a tag workflow that signs with Developer ID, notarizes and uploads a draft release.

### Open questions

- Notarization may reject the private `com.apple.security.temporary-exception.sbpl` entitlement in `strict-runner-entitlements.plist`. No signed release has been notarized yet, and whether the hardened runtime changes the native probe results is also unverified. Until both are checked, build from source with ad hoc signatures.
