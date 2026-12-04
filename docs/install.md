<!-- rumdl-disable MD013 -->

# Installation details

This page explains the published-bundle [quick start](../README.md#quick-start).
Use the tools from the same release bundle. The
[release readiness record](release-readiness.md) describes the installed checks.
Development builds have their own [build and validation workflow](development.md).

## Get the published bundle

A complete release includes the driver installation under `installation/`, the matched OpenShell CLI and gateway under `bin/`, a bundled Z3 library, setup scripts and deploy templates. No Rust, uv, Homebrew or source checkout is needed to install it. Keep the extracted directory at a stable path because the gateway LaunchAgent records its executable path.

The quick start downloads the archive with `curl`, which needs no GitHub account. Verifying it is optional. The archive's `.sha256` file and `shasum -a 256 -c release-files-sha256.txt` in the extracted directory catch a damaged download; the second covers the complete outer bundle. `gh attestation verify` needs the GitHub CLI signed in to GitHub, and confirms that this repository's release workflow produced the archive.

The separate `installation/artifacts-sha256.txt` is the fixed-format manifest used by the root installer; pass `installation/` as `--artifacts-dir`. `install` and `upgrade` require that manifest's SHA-256 as `--expected-manifest-sha256`. The quick start computes it from the extracted bundle, which ties the install to that download. Each release's notes also list it, for an administrator who wants to pin the install to the published build.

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

The profile is unsigned and passes `plutil -lint`. MDM deployment still needs validation on a Mac. Import it into your MDM, which signs and delivers it. Deploy the profile for a new build before you [upgrade](operations.md#upgrade). Keep the old build's profile until the upgrade finishes, then remove it. Without MDM, grant Full Disk Access again after each ad hoc upgrade.

For a [Developer ID test candidate](development.md#releases), pass `--developer-id-team TEAM_ID` with the expected Apple Developer Team ID. The generator verifies that the helper has the expected signing identifier and a Developer ID Application signature from that team before it emits the profile. The same code requirement can match later builds signed with that identifier and team. Full Disk Access retention across an installed upgrade still needs validation.
