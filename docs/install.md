<!-- rumdl-disable MD013 -->

# Installation details

This page explains what each [quick start](../README.md#quick-start) step does.

## Get a candidate

`build-driver.sh` first runs `prepare-upstream.sh`. That script extracts the pinned commit into `.upstream/OpenShell` and checks its snapshot digest. It never fetches, and it refuses to overwrite a snapshot that differs. The supervisor links a separate derived tree, `.upstream/OpenShell-native`, with the tracked patches in `patches/OpenShell`. The base remains unchanged; `prepare-native-upstream.py` verifies both trees and refuses unexpected edits. `build-runner.sh` then compiles the runner and assurance probes, signs everything ad hoc and prints the candidate's manifest SHA-256.

The gateway and CLI must use the same derived `.upstream/OpenShell-native` source, because the supervisor, the gateway and the compute driver speak protocols that change between OpenShell commits. The quick start builds them from the verified derived snapshot. When you change `UPSTREAM_REVISION` in an existing checkout, run `cargo clean` first: `git archive` gives the extracted files the commit's time, which can be older than the previous build, so Cargo would reuse stale upstream crates.

Releases are ad hoc signed, like OpenShell's macOS binaries, so you check where they came from instead of a Developer ID signature. `shasum -c` checks the tarball against its `.sha256` file. `gh attestation verify` proves that this repository's release workflow built the file from a tagged commit.

## Prepare

`setup-operator.sh prepare` generates gateway TLS with `openshell-gateway generate-certs`. It issues the helper its own supervisor client certificate, separate from your CLI certificate. It writes `gateway.toml`, `native-policy.yaml` and two LaunchAgent definitions under `~/Library/Application Support/OpenShellAppSandbox`, and registers the gateway `appsandbox` at `https://localhost:18780` with the CLI. It refuses if the state directory already exists.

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
