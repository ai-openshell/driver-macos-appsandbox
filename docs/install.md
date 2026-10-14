<!-- rumdl-disable MD013 -->

# Installation details

This page explains what each [quick start](../README.md#quick-start) step does.

## Get a candidate

`build-driver.fish` first runs `prepare-upstream.fish`. That script extracts the pinned commit into `.upstream/OpenShell`, checks its snapshot digest and applies `patches/` in a fixed order. It never fetches, and it refuses to overwrite a snapshot that differs. `build-runner.fish` then compiles the runner and assurance probes, signs everything ad hoc and prints the candidate's manifest SHA-256.

Releases are ad hoc signed, like OpenShell's macOS binaries, so you check where they came from instead of a Developer ID signature. `shasum -c` checks the tarball against its `.sha256` file. `gh attestation verify` proves that this repository's release workflow built the file from a tagged commit.

## Prepare

`setup-operator.fish prepare` generates gateway TLS with `openshell-gateway generate-certs`. It issues the helper its own supervisor client certificate, separate from your CLI certificate. It writes `gateway.toml`, `native-policy.yaml` and two LaunchAgent definitions under `~/Library/Application Support/OpenShellAppSandbox`, and registers the gateway `appsandbox` at `https://localhost:18780` with the CLI. It refuses if the state directory already exists.

Options:

- `--port`
- `--gateway-bin`
- `--cli-bin`
- `--tls-dir`, to reuse existing `generate-certs` output

## Install the helper

`helper-admin.sh` refuses to run unless it's a root-owned copy in a root-owned directory. Before writing anything, `install` checks the candidate against the manifest SHA-256 and verifies its signatures. It then copies the candidate to `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox` and writes the root configuration. `--bootstrap` also starts the LaunchDaemon. `install` refuses an existing installation.

## Full Disk Access

Directory Services refuses to delete a user record for a process without Full Disk Access, so without the grant every sandbox account would remain. Qualification checks that the helper has it.

Fleets can grant it with an MDM privacy preferences profile instead of System Settings. An ad hoc signed build's code requirement is its exact code hash, so a grant or a profile names one build. Grant it again after every [upgrade](operations.md#upgrade). A Developer ID signature would let the grant survive upgrades; see [releases](development.md#releases).
