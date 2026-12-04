<!-- rumdl-disable MD013 -->

# Installation details

[`scripts/install.sh`](../scripts/install.sh) installs a published release on a Mac that doesn't have the driver yet; the [quick start](../README.md#quick-start) shows how to run it. This page covers what the Mac needs, what the script does, and the same steps as commands you can run by hand. The [release readiness record](release-readiness.md) describes the installed checks. Development builds have their own [build and validation workflow](development.md).

## Prerequisites

- An Apple silicon Mac with full SIP and Authenticated Root enabled, and a sealed read-only APFS root snapshot. The release manifest records the binaries' minimum macOS requirement; host qualification checks whether this Mac can run the sandbox.
- An administrator with `sudo` who can grant the helper [Full Disk Access](#full-disk-access) in System Settings, or an MDM privacy profile that grants it. Without it, no sandbox account can be deleted.
- The Directory Services names `_osasb*` and UIDs and GIDs 62000..62999, reserved for the helper. No administrator, MDM or other root program may change them while the helper or its leases exist. A collision fails without repair.

Qualification checks full SIP, Authenticated Root, the mounted root snapshot and Full Disk Access.

## The installer

Run `install.sh` as the operator. It refuses to run as root. In order, it:

1. Refuses a Mac that already has the helper or the operator state, because an [upgrade](operations.md#upgrade) must keep the credentials, leases and sandboxes. It also refuses the root state and the LaunchAgents that an [uninstall](operations.md#uninstall) can leave, because the later steps refuse them.
2. Downloads the newest release archive into `~/Applications/OpenShellAppSandbox/<tag>`, checks it against its published `.sha256` file, extracts it, and checks every bundle file against `release-files-sha256.txt`.
3. Runs `setup-operator.sh prepare` from the bundle, as in [Prepare](#prepare).
4. Runs the three root commands in [Install the helper](#install-the-helper) under `sudo`, which asks for your administrator password.
5. Waits while you grant the helper [Full Disk Access](#full-disk-access), then runs `setup-operator.sh start`.

Options:

- `--release TAG` installs that release instead of the newest one.
- `--bundle DIR` installs an already extracted bundle and downloads nothing. It first checks every bundle file against `release-files-sha256.txt`. The copy of the script inside a bundle, `scripts/install.sh`, installs that bundle by default.
- `--verify-provenance` also runs `gh attestation verify` on the download. It needs the GitHub CLI signed in to GitHub.
- `--dry-run` prints the commands that download, install and start, and runs none of them. It still reads the newest release tag from GitHub unless you pass `--release` or `--bundle`, and it still checks a bundle that is already on disk.

Two steps need a person: the administrator password and the Full Disk Access grant. In a session without a terminal, such as one an agent runs, the script goes as far as it can, prints the commands that remain and exits with status 3. Run those commands in Terminal.

The rest of this page is the manual installation. Run each step as the operator from the extracted release directory, unless it uses `sudo`.

## Get the published bundle

A complete release includes the driver installation under `installation/`, the matched OpenShell CLI and gateway under `bin/`, a bundled Z3 library, setup scripts and deploy templates. No Rust, uv, Homebrew or source checkout is needed to install it. Keep the extracted directory at a stable path because the gateway LaunchAgent records its executable path.

Download the newest release archive with `curl`, which avoids browser quarantine and needs no GitHub account, then extract it. To install a specific version, set `release` to its tag from the [releases page](https://github.com/ai-openshell/driver-macos-appsandbox/releases) in place of the lookup.

```bash
repo=ai-openshell/driver-macos-appsandbox
release=$(curl -fsSL "https://api.github.com/repos/$repo/releases?per_page=1" |
  grep -o '"tag_name": *"[^"]*"' | head -n 1 | cut -d '"' -f 4)
: "${release:?No published App Sandbox release found}"
release_name="openshell-driver-appsandbox-$release-macos-arm64"
mkdir -p "$HOME/Applications/OpenShellAppSandbox/$release"
cd "$HOME/Applications/OpenShellAppSandbox/$release"
curl -fLO "https://github.com/$repo/releases/download/$release/$release_name.tar.gz"
tar -xzf "$release_name.tar.gz"
cd "$release_name"
export PATH="$PWD/bin:$PATH"
```

Verifying the download is optional. If you want to, run these from the extracted directory before you prepare. The two checksum commands catch a damaged or incomplete download; the second covers the complete outer bundle. `gh attestation verify` needs the GitHub CLI (`gh`) signed in to GitHub, and confirms that this repository's release workflow built the archive from that tag.

```bash
(cd .. && curl -fsSL "https://github.com/$repo/releases/download/$release/$release_name.tar.gz.sha256" |
  shasum -a 256 -c)
shasum -a 256 -c --quiet release-files-sha256.txt
gh attestation verify "../$release_name.tar.gz" --repo "$repo" \
  --source-ref "refs/tags/$release" \
  --signer-workflow "$repo/.github/workflows/release.yml"
```

The separate `installation/artifacts-sha256.txt` is the fixed-format manifest used by the root installer; pass `installation/` as `--artifacts-dir`. `install` and `upgrade` require that manifest's SHA-256 as `--expected-manifest-sha256`. The installer and the commands below compute it from the extracted bundle, which ties the install to that download. Each release's notes also list it, for an administrator who wants to pin the install to the published build.

The binaries are ad hoc signed, without Developer ID signing or notarization. The release's `source-manifest.json` identifies the driver commit, immutable compatible OpenShell commit, base pin, every patch digest and the complete derived source inventory. It also records the minimum macOS deployment target measured from the compiled binaries. Keep the bundled CLI and gateway paired with the driver; an upstream release or rolling development build can use a different protocol.

For source builds, follow [Build from Source](development.md#build-from-source). Preparation preserves the pristine pin separately from the patched dependency and refuses unexpected changes to either snapshot. Changing the pin requires a fresh build directory and compatibility validation.

## Prepare

```bash
./scripts/setup-operator.sh prepare \
  --cli-bin "$PWD/bin/openshell" --gateway-bin "$PWD/bin/openshell-gateway"
```

`prepare` generates gateway TLS with `openshell-gateway generate-certs`. It issues the helper its own supervisor client certificate, separate from your CLI certificate. It writes `gateway.toml`, `native-policy.yaml` and two LaunchAgent definitions under `~/Library/Application Support/OpenShellAppSandbox`, and registers the gateway `appsandbox` at `https://localhost:18780` with the CLI. It then prints a template for the root commands in the next step. It refuses if the state directory already exists.

Options:

- `--port`
- `--gateway-bin`
- `--cli-bin`
- `--tls-dir`, to reuse existing `generate-certs` output

## Install the helper

The administrator runs a root-owned copy of `scripts/helper-admin.sh` from a root-owned directory. `install` requires the SHA-256 of the installation manifest, and this command computes it from the bundle you extracted.

```bash
stage=/private/var/root/openshell-appsandbox
sudo /usr/bin/install -d -o root -g wheel -m 0700 "$stage"
sudo /usr/bin/install -o root -g wheel -m 0500 scripts/helper-admin.sh "$stage/"
sudo /bin/sh "$stage/helper-admin.sh" install \
    --artifacts-dir "$PWD/installation" \
    --expected-manifest-sha256 "$(shasum -a 256 installation/artifacts-sha256.txt | cut -c 1-64)" \
    --credentials-dir "$HOME/Library/Application Support/OpenShellAppSandbox/helper-credentials" \
    --operator-uid "$(id -u)" \
    --gateway-endpoint https://localhost:18780 \
    --bootstrap
```

Because the hash comes from the same download, it ties the install to that bundle and is not an independent check. To pin the install to the published build, pass the installation manifest SHA-256 from the release notes instead.

`helper-admin.sh` refuses to run unless it's a root-owned copy in a root-owned directory. Before writing anything, `install` checks the candidate against the manifest SHA-256 and verifies its signatures, and checks that no system directory on the install paths is writable by anyone but root. It creates `/Library/PrivilegedHelperTools` and `/private/var/lib` if they're missing, as on a clean macOS. It then copies the candidate to `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox` and writes the root configuration. `--bootstrap` also starts the LaunchDaemon. `install` refuses an existing installation.

## Full Disk Access

In System Settings > Privacy & Security > Full Disk Access, add `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper` and turn it on. Press Cmd-Shift-G in the file dialog to type the path. The grant names this exact build, so you grant it again after every [upgrade](operations.md#upgrade).

Directory Services refuses to delete a user record for a process without Full Disk Access, so without the grant every sandbox account would remain. Qualification checks that the helper has it.

Fleets can grant it with an MDM privacy preferences profile instead of System Settings. An ad hoc signed build's code requirement is its exact code hash, so a grant or a profile names one build. Each release attaches a ready profile, `openshell-driver-appsandbox-<version>-macos-arm64.fda.mobileconfig`. For a source build, generate one from the candidate before you install it:

```bash
./scripts/fda-profile.sh --helper CANDIDATE_DIR/appsandbox-helper --output appsandbox-fda.mobileconfig
```

The profile is unsigned and passes `plutil -lint`. MDM deployment still needs validation on a Mac. Import it into your MDM, which signs and delivers it. Deploy the profile for a new build before you [upgrade](operations.md#upgrade). Keep the old build's profile until the upgrade finishes, then remove it. Without MDM, grant Full Disk Access again after each ad hoc upgrade.

For a [Developer ID test candidate](development.md#releases), pass `--developer-id-team TEAM_ID` with the expected Apple Developer Team ID. The generator verifies that the helper has the expected signing identifier and a Developer ID Application signature from that team before it emits the profile. The same code requirement can match later builds signed with that identifier and team. Full Disk Access retention across an installed upgrade still needs validation.

## Qualify the host and start the services

```bash
./scripts/setup-operator.sh start
```

This runs `appsandbox-helper qualify`, then loads the driver and gateway LaunchAgents. If qualification fails, it names the failed stage. Fix it and run `start` again. Then [create a sandbox](../README.md#create-a-sandbox).

Labels are optional. The `required_labels` table in `gateway.toml` admits external resources, such as the volumes that the Docker and Podman drivers attach, not sandboxes, and the README example attaches none. Keep it equal to the driver's `--resource-admission-config`, because the gateway refuses a driver whose admission policy differs.
