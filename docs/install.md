<!-- rumdl-disable MD013 -->

# Installation details

This page explains the published-bundle [quick start](../README.md#quick-start).
Use Alpha8, the release named there, and its complete matched tools. Development
builds have their own [build and validation workflow](development.md); the
[roadmap](roadmap.md) identifies source-only changes awaiting a release.

## Get the published bundle

A complete release includes the driver installation under `installation/`, the matched OpenShell CLI and gateway under `bin/`, a bundled Z3 library, setup scripts and deploy templates. No Rust, uv, Homebrew or source checkout is needed to install it. Keep the extracted directory at a stable path because the gateway LaunchAgent records its executable path.

Verify the archive against its `.sha256` file, then use `gh attestation verify` to verify that this repository's release workflow produced it. After extraction, `shasum -a 256 -c release-files-sha256.txt` checks the complete outer bundle. The separate `installation/artifacts-sha256.txt` is the fixed-format manifest used by the root installer. Its reviewed SHA-256 is listed in the release notes; pass `installation/` as `--artifacts-dir`.

The binaries are ad hoc signed, without Developer ID signing or notarization. The release's `source-manifest.json` identifies the driver commit, immutable compatible OpenShell commit, base pin, every patch digest and the complete derived source inventory. Keep the bundled CLI and gateway paired with the driver; an upstream release or rolling development build can use a different protocol.

For source builds, follow [Build from Source](development.md#build-from-source). Preparation preserves the pristine pin separately from the patched dependency and refuses unexpected changes to either snapshot. Changing the pin requires a fresh build directory and compatibility validation.

## Prepare

Run `scripts/setup-operator.sh prepare --cli-bin "$PWD/bin/openshell" --gateway-bin "$PWD/bin/openshell-gateway"` from the extracted bundle. It generates gateway TLS with `openshell-gateway generate-certs`. It issues the helper its own supervisor client certificate, separate from your CLI certificate. It writes `gateway.toml`, `native-policy.yaml` and two LaunchAgent definitions under `~/Library/Application Support/OpenShellAppSandbox`, and registers the gateway `appsandbox` at `https://localhost:18780` with the CLI. It refuses if the state directory already exists.

Options:

- `--port`
- `--gateway-bin`
- `--cli-bin`
- `--tls-dir`, to reuse existing `generate-certs` output

## Install the helper

`helper-admin.sh` refuses to run unless it's a root-owned copy in a root-owned directory. Before writing anything, `install` checks the candidate against the manifest SHA-256 and verifies its signatures, and checks that no system directory on the install paths is writable by anyone but root. It creates `/Library/PrivilegedHelperTools` and `/private/var/lib` if they're missing, as on a clean macOS. It then copies the candidate to `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox` and writes the root configuration. `--bootstrap` also starts the LaunchDaemon. `install` refuses an existing installation.

## Full Disk Access

Directory Services refuses to delete a user record for a process without Full Disk Access, so without the grant every sandbox account would remain. Qualification checks that the helper has it.

Fleets can grant it with an MDM privacy preferences profile instead of System Settings. An ad hoc signed build's code requirement is its exact code hash, so a grant or a profile names one build. Each release attaches a ready profile, `openshell-driver-appsandbox-<version>-macos-arm64.fda.mobileconfig`. For a source build, generate one from the candidate before you install it:

```bash
./scripts/fda-profile.sh --helper CANDIDATE_DIR/appsandbox-helper --output appsandbox-fda.mobileconfig
```

The profile is unsigned and has been checked with `plutil -lint`, but not yet deployed through an MDM; test it on one Mac first. Import it into your MDM, which signs and delivers it. Deploy the profile for a new build before you [upgrade](operations.md#upgrade) to it, so the new helper starts with the grant and nobody adds it by hand. Keep the old build's profile until the upgrade finishes, then remove it. Without MDM, grant it again after every upgrade. A Developer ID signature would let one grant survive upgrades; see [releases](development.md#releases).
