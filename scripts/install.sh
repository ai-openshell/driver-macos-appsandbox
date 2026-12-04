#!/bin/bash
# SPDX-License-Identifier: Apache-2.0

# Install a published OpenShell App Sandbox release on a Mac that has none:
# download and extract the complete bundle, prepare the operator configuration,
# install the root helper, wait for the Full Disk Access grant, then qualify the
# host and start the services.
#
# Run it as the operator, never as root. Only the three helper commands run
# under sudo, and they run a root-owned copy of helper-admin.sh, so root never
# executes a file the operator can change. An existing installation is refused,
# because an upgrade must keep its credentials, leases and sandboxes.
#
# Exit status: 0 installed and started, 1 failed, 2 usage error, 3 stopped at a
# step that needs a person at a terminal (administrator authentication or the
# Full Disk Access grant) after printing the commands that remain.
set -euo pipefail

repository=ai-openshell/driver-macos-appsandbox
guide=https://github.com/$repository/blob/v1alpha1/docs
install_root=/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox
stage=/private/var/root/openshell-appsandbox
state="$HOME/Library/Application Support/OpenShellAppSandbox"
# setup-operator.sh prepare listens here by default, and the helper's gateway
# endpoint must name the same port.
port=18780

usage() {
    # shellcheck disable=SC2016 # The backquotes are literal text.
    printf '%s\n' \
        'Usage: install.sh [--release TAG] [--verify-provenance] [--dry-run]' \
        '       install.sh --bundle DIR [--dry-run]' \
        'Without options, install the newest published release. A copy that runs from' \
        'inside an extracted release bundle installs that bundle.' \
        '  --release TAG        download and install this release, such as v0.1.0-alpha.13' \
        '  --bundle DIR         install an extracted release bundle without downloading' \
        '  --verify-provenance  also check the download with `gh attestation verify`' \
        '  --dry-run            print the commands without running them' >&2
}
usage_error() {
    printf 'install: %s\n' "$1" >&2
    usage
    exit 2
}
note() {
    printf 'install: %s\n' "$@"
}
fail() {
    printf 'install: %s\n' "$@" >&2
    exit 1
}
# Print one command, quoted so that it can be pasted into a shell.
show() {
    printf ' '
    printf ' %q' "$@"
    printf '\n'
}
# Run a command, or print it in a dry run.
run() {
    if [ "$dry_run" -eq 1 ]; then
        show "$@"
    else
        "$@"
    fi
}
# Run a command in a directory; shasum resolves the names in a checksum file
# against the working directory.
run_in() {
    local directory=$1
    shift
    if [ "$dry_run" -eq 1 ]; then
        printf '  (cd %q &&' "$directory"
        printf ' %q' "$@"
        printf ')\n'
    else
        (cd -- "$directory" && "$@")
    fi
}

release='' bundle=''
has_release=0 has_bundle=0 verify_provenance=0 dry_run=0
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help)
            usage
            exit 0
            ;;
        --release | --bundle)
            [ $# -ge 2 ] || usage_error "$1: option requires an argument"
            if [ "$1" = --release ]; then release=$2 has_release=1; else bundle=$2 has_bundle=1; fi
            shift
            ;;
        --release=*) release=${1#*=} has_release=1 ;;
        --bundle=*) bundle=${1#*=} has_bundle=1 ;;
        --verify-provenance) verify_provenance=1 ;;
        --dry-run) dry_run=1 ;;
        *) usage_error "unknown argument: $1" ;;
    esac
    shift
done
if [ "$has_bundle" -eq 1 ] && { [ "$has_release" -eq 1 ] || [ "$verify_provenance" -eq 1 ]; }; then
    usage_error '--bundle skips the download, so it excludes --release and --verify-provenance'
fi
# The tag becomes part of a URL and a directory name. An empty tag is an error,
# not a request for the newest release: a caller that pins a release must never
# get another one because its variable was unset.
if [ "$has_release" -eq 1 ] && ! [[ $release =~ ^v[0-9][0-9A-Za-z.+-]*$ ]]; then
    usage_error "not a release tag: $release"
fi

if [ "$(/usr/bin/id -u)" -eq 0 ]; then
    fail 'Run as the operator, not root.'
fi
# The sysctl exists only on Apple silicon, and it stays 1 under Rosetta.
if [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || true)" != 1 ]; then
    fail 'The release runs on Apple silicon Macs only.'
fi

# Refuse before downloading anything. The helper and the operator state hold
# credentials and sandbox leases that a fresh installation would not carry over.
existing=''
if [ -e "$install_root" ] || [ -L "$install_root" ]; then
    existing="The helper is already installed at $install_root. To move to another release, follow $guide/operations.md#upgrade"
elif [ -e "$state" ] || [ -L "$state" ]; then
    existing="$state already exists, and its credentials are never rotated in place. Inspect it, then finish or remove that setup by hand: $guide/install.md"
else
    # helper-admin.sh install refuses the root paths, which a plain uninstall
    # keeps, and setup-operator.sh start refuses the LaunchAgents. Finding them
    # only at those steps would leave a new operator configuration that the
    # remaining commands cannot complete.
    for leftover in '/Library/Application Support/OpenShellAppSandbox' \
        /private/var/lib/os-asb /private/var/lib/openshell-appsandbox \
        /Library/LaunchDaemons/com.nvidia.openshell.appsandbox.plist \
        "$HOME/Library/LaunchAgents/com.nvidia.openshell.appsandbox.driver.plist" \
        "$HOME/Library/LaunchAgents/com.nvidia.openshell.appsandbox.gateway.plist"; do
        if [ -e "$leftover" ] || [ -L "$leftover" ]; then
            existing="An earlier installation left $leftover, which a new installation refuses. Finish removing that installation first: $guide/operations.md#uninstall"
            break
        fi
    done
fi
if [ -n "$existing" ]; then
    [ "$dry_run" -eq 1 ] || fail "$existing"
    printf 'install: A real run stops here. %s\n' "$existing" >&2
fi
if [ "$dry_run" -eq 1 ]; then
    note 'Dry run: nothing is downloaded, installed or started.'
elif [ "$verify_provenance" -eq 1 ] && ! command -v gh >/dev/null; then
    fail '--verify-provenance needs the GitHub CLI (gh), signed in to GitHub.'
fi

# A copy inside an extracted bundle installs that bundle. BASH_SOURCE is empty
# when the script is piped into bash.
script_path=${BASH_SOURCE[0]:-}
if [ "$has_bundle" -eq 0 ] && [ "$has_release" -eq 0 ] && [ "$verify_provenance" -eq 0 ] && [ -n "$script_path" ]; then
    own=$(cd -P -- "$(dirname -- "$script_path")/.." 2>/dev/null && pwd -P) || own=''
    if [ -n "$own" ] && [ -f "$own/installation/artifacts-sha256.txt" ] && [ -f "$own/release-files-sha256.txt" ]; then
        bundle=$own has_bundle=1
    fi
fi

if [ "$has_bundle" -eq 1 ]; then
    # A failed substitution would still assign its empty output, so keep the
    # given path for the message.
    resolved=$(cd -P -- "$bundle" 2>/dev/null && pwd -P) || fail "Not a directory: $bundle"
    bundle=$resolved
    # A bundle extracted by hand may be incomplete, and the operator setup
    # would stop halfway through it, so check every file first.
    (cd -- "$bundle" && /usr/bin/shasum -a 256 -c --quiet release-files-sha256.txt) ||
        fail "$bundle is not a complete release bundle."
    note "Installing the release bundle at $bundle."
else
    if [ "$has_release" -eq 0 ]; then
        # GitHub's latest-release endpoint skips prereleases, so read the
        # newest entry of the release list instead.
        release=$(/usr/bin/curl -fsSL --proto '=https' "https://api.github.com/repos/$repository/releases?per_page=1" |
            /usr/bin/grep -o '"tag_name": *"[^"]*"' | /usr/bin/sed -n '1s/.*"\([^"]*\)"$/\1/p') || release=''
        [[ $release =~ ^v[0-9][0-9A-Za-z.+-]*$ ]] ||
            fail 'Could not find the newest published release. Pass --release TAG.'
    fi
    release_name=openshell-driver-appsandbox-$release-macos-arm64
    release_dir=$HOME/Applications/OpenShellAppSandbox/$release
    bundle=$release_dir/$release_name
    url=https://github.com/$repository/releases/download/$release
    if [ -d "$bundle" ] && [ "$verify_provenance" -eq 0 ]; then
        # An earlier run may have stopped during extraction, so check every
        # file before reusing the directory.
        (cd -- "$bundle" && /usr/bin/shasum -a 256 -c --quiet release-files-sha256.txt) ||
            fail "$bundle exists but is not a complete bundle. Remove it and run again."
        note "Using release $release, already extracted at $bundle."
    elif [ -e "$bundle" ]; then
        fail "$bundle already exists. Remove it to download and verify the release again."
    else
        note "Downloading release $release to $release_dir."
        # Each step fails with status 1. Left to set -e, the script would exit
        # with the status of curl, gh or tar, which can collide with 2 and 3.
        run /bin/mkdir -p "$release_dir" || fail "Could not create $release_dir."
        run /usr/bin/curl -fL --proto '=https' -o "$release_dir/$release_name.tar.gz" "$url/$release_name.tar.gz" ||
            fail "Could not download $url/$release_name.tar.gz. Check the release tag and the network."
        run /usr/bin/curl -fsSL --proto '=https' -o "$release_dir/$release_name.tar.gz.sha256" "$url/$release_name.tar.gz.sha256" ||
            fail "Could not download $url/$release_name.tar.gz.sha256."
        run_in "$release_dir" /usr/bin/shasum -a 256 -c "$release_name.tar.gz.sha256" ||
            fail 'The download does not match its published checksum. Run again to download it once more.'
        if [ "$verify_provenance" -eq 1 ]; then
            run gh attestation verify "$release_dir/$release_name.tar.gz" --repo "$repository" \
                --source-ref "refs/tags/$release" --signer-workflow "$repository/.github/workflows/release.yml" ||
                fail 'The provenance of the download was not verified.'
        fi
        run /usr/bin/tar -xzf "$release_dir/$release_name.tar.gz" -C "$release_dir" ||
            fail "Could not extract the release. Remove $bundle and run again."
        run_in "$bundle" /usr/bin/shasum -a 256 -c --quiet release-files-sha256.txt ||
            fail "$bundle is not a complete bundle. Remove it and run again."
    fi
fi

# In a dry run before the download there is no bundle to inspect yet.
if [ -d "$bundle" ]; then
    for file in bin/openshell bin/openshell-gateway scripts/setup-operator.sh scripts/helper-admin.sh installation/artifacts-sha256.txt; do
        [ -f "$bundle/$file" ] || fail "Not a complete release bundle: $bundle/$file is missing."
    done
    manifest_sha256=$(/usr/bin/shasum -a 256 "$bundle/installation/artifacts-sha256.txt" | /usr/bin/cut -c 1-64)
else
    manifest_sha256=SHA256_OF_INSTALLATION_MANIFEST
fi

prepare=(/bin/bash "$bundle/scripts/setup-operator.sh" prepare
    --cli-bin "$bundle/bin/openshell" --gateway-bin "$bundle/bin/openshell-gateway")
start=(/bin/bash "$bundle/scripts/setup-operator.sh" start)
# The manifest hash comes from the bundle being installed, so it ties the
# install to that bundle and is not an independent review of it.
make_stage=(/usr/bin/install -d -o root -g wheel -m 0700 "$stage")
copy_admin=(/usr/bin/install -o root -g wheel -m 0500 "$bundle/scripts/helper-admin.sh" "$stage/")
install_helper=(/bin/sh "$stage/helper-admin.sh" install
    --artifacts-dir "$bundle/installation"
    --expected-manifest-sha256 "$manifest_sha256"
    --credentials-dir "$state/helper-credentials"
    --operator-uid "$(/usr/bin/id -u)"
    --gateway-endpoint "https://localhost:$port"
    --bootstrap)
show_root_commands() {
    show sudo "${make_stage[@]}"
    show sudo "${copy_admin[@]}"
    show sudo "${install_helper[@]}"
}
show_grant() {
    printf '%s\n' \
        'install: Grant the helper Full Disk Access. In System Settings > Privacy & Security >' \
        '  Full Disk Access, add this file and turn it on. Press Cmd-Shift-G in the file' \
        '  dialog to type the path. An MDM privacy profile can grant it instead.' \
        "    $install_root/appsandbox-helper"
}

if [ "$dry_run" -eq 1 ]; then
    note 'Prepare the operator configuration:'
    show "${prepare[@]}"
    note 'Install and start the root helper:'
    show_root_commands
    show_grant
    note 'Qualify the host and start the services:'
    show "${start[@]}"
    exit 0
fi

note 'Preparing the operator configuration.'
# prepare prints the root commands as a template for a manual installation;
# the steps below run them, so keep only its errors.
"${prepare[@]}" >/dev/null || fail 'The operator configuration was not prepared.'

# sudo reads the password from the terminal, not from standard input, so a
# controlling terminal is what matters, even when the script itself is piped.
has_terminal=0
if { : </dev/tty; } 2>/dev/null; then
    has_terminal=1
fi
if [ "$has_terminal" -eq 1 ]; then
    sudo=(/usr/bin/sudo)
elif /usr/bin/sudo -n /usr/bin/true 2>/dev/null; then
    sudo=(/usr/bin/sudo -n)
else
    note 'Administrator authentication needs a terminal, and this session has none.' \
        'Run these commands in Terminal to install and start the root helper:'
    show_root_commands
    show_grant
    note 'Then qualify the host and start the services:'
    show "${start[@]}"
    exit 3
fi

note 'Installing the root helper. sudo may ask for your administrator password.'
if ! { "${sudo[@]}" "${make_stage[@]}" && "${sudo[@]}" "${copy_admin[@]}" && "${sudo[@]}" "${install_helper[@]}"; }; then
    # helper-admin.sh can stop after it has written the installation, so do
    # not claim that nothing was installed.
    printf '%s\n' 'install: The root helper installation did not finish. The operator configuration is in' \
        '  place, so fix the problem reported above, then continue from these commands instead of' \
        '  running this script again:' >&2
    show_root_commands >&2
    show_grant >&2
    show "${start[@]}" >&2
    exit 1
fi

show_grant
if [ "$has_terminal" -eq 0 ]; then
    note 'Then qualify the host and start the services:'
    show "${start[@]}"
    exit 3
fi
printf 'install: Press Return when Full Disk Access is on. ' >/dev/tty
IFS= read -r _ </dev/tty || true

note 'Qualifying the host and starting the services.'
if ! "${start[@]}"; then
    printf '%s\n' 'install: The services did not start. Fix the reported problem, then run:' >&2
    show "${start[@]}" >&2
    exit 1
fi
note "Installed from $bundle." \
    'Keep that directory in place: the gateway runs from it. Put its CLI on your PATH:'
# shellcheck disable=SC2016 # $PATH is literal text for the reader's shell.
printf '  export PATH=%q:"$PATH"\n' "$bundle/bin"
