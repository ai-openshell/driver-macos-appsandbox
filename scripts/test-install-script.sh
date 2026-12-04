#!/bin/bash
# SPDX-License-Identifier: Apache-2.0

# Check install.sh argument handling and the commands it plans, against a
# fixture bundle and a temporary home. Every invocation passes --dry-run first,
# so nothing is downloaded, written under the home directory or run as root,
# even on a Mac that already has the helper installed.
set -euo pipefail
scripts=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
fail() {
    printf 'test-install-script: %s\n' "$@" >&2
    exit 1
}
fixture=$(/usr/bin/mktemp -d /private/tmp/appsandbox-install.XXXXXX) || exit 1
trap '/bin/rm -rf -- "$fixture"' EXIT
fixture=$(cd -P -- "$fixture" && pwd -P)
home=$fixture/home
installer() {
    /usr/bin/env HOME="$home" /bin/bash "$scripts/install.sh" --dry-run "$@"
}

/bin/bash -n "$scripts/install.sh" || fail 'syntax check failed: install.sh'

bundle=$fixture/bundle
/bin/mkdir -p "$bundle"/{bin,scripts,installation}
for file in bin/openshell bin/openshell-gateway scripts/setup-operator.sh scripts/helper-admin.sh; do
    printf '%s\n' '#!/bin/sh' >"$bundle/$file"
done
printf '%s\n' "$(printf '0%.0s' {1..64})  appsandbox-helper" >"$bundle/installation/artifacts-sha256.txt"
(cd -- "$bundle" && /usr/bin/shasum -a 256 bin/* scripts/* installation/* >release-files-sha256.txt) ||
    fail 'could not write the fixture inventory'
manifest_sha256=$(/usr/bin/shasum -a 256 "$bundle/installation/artifacts-sha256.txt" | /usr/bin/cut -c 1-64)

# Argument errors stop before anything is inspected. An empty tag is one of
# them, so a caller with an unset variable never gets the newest release.
for arguments in '--unknown' '--release' '--bundle' 'extra' '--release v1/../2' '--release 1.0' '--release=' \
    "--bundle $bundle --release v1" "--bundle $bundle --release=" "--bundle $bundle --verify-provenance"; do
    status=0
    # shellcheck disable=SC2086 # Split each case into separate arguments.
    installer $arguments >/dev/null 2>&1 || status=$?
    [ "$status" -eq 2 ] || fail "install.sh accepted: $arguments"
done
installer --help >/dev/null 2>&1 || fail 'install.sh --help failed'

# The plan for an extracted bundle runs the operator setup, then the three
# root commands with the manifest hash of that bundle, then the start step.
plan=$(installer --bundle "$bundle" 2>/dev/null) || fail 'the dry run for a bundle failed'
uid=$(/usr/bin/id -u)
expect() {
    case $plan in
        *"$1"*) ;;
        *) fail "the plan lacks: $1" ;;
    esac
}
expect "/bin/bash $bundle/scripts/setup-operator.sh prepare --cli-bin $bundle/bin/openshell --gateway-bin $bundle/bin/openshell-gateway"
expect 'sudo /usr/bin/install -d -o root -g wheel -m 0700 /private/var/root/openshell-appsandbox'
expect "sudo /usr/bin/install -o root -g wheel -m 0500 $bundle/scripts/helper-admin.sh /private/var/root/openshell-appsandbox/"
expect "sudo /bin/sh /private/var/root/openshell-appsandbox/helper-admin.sh install --artifacts-dir $bundle/installation --expected-manifest-sha256 $manifest_sha256 --credentials-dir $home/Library/Application\\ Support/OpenShellAppSandbox/helper-credentials --operator-uid $uid --gateway-endpoint https://localhost:18780 --bootstrap"
expect "/bin/bash $bundle/scripts/setup-operator.sh start"

# A copy inside a bundle installs that bundle without a --bundle option.
/bin/cp "$scripts/install.sh" "$bundle/scripts/install.sh"
plan=$(/usr/bin/env HOME="$home" /bin/bash "$bundle/scripts/install.sh" --dry-run 2>/dev/null) ||
    fail 'the dry run from inside a bundle failed'
expect "Installing the release bundle at $bundle."

# The plan for a named release downloads the archive and its checksum over
# HTTPS into the versioned directory, verifies both layers, and extracts it.
release=v0.0.0-test.1
name=openshell-driver-appsandbox-$release-macos-arm64
directory=$home/Applications/OpenShellAppSandbox/$release
url=https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/$release
plan=$(installer --release "$release" --verify-provenance 2>/dev/null) || fail 'the dry run for a release failed'
expect "/usr/bin/curl -fL --proto =https -o $directory/$name.tar.gz $url/$name.tar.gz"
expect "/usr/bin/curl -fsSL --proto =https -o $directory/$name.tar.gz.sha256 $url/$name.tar.gz.sha256"
expect "(cd $directory && /usr/bin/shasum -a 256 -c $name.tar.gz.sha256)"
expect "gh attestation verify $directory/$name.tar.gz --repo ai-openshell/driver-macos-appsandbox --source-ref refs/tags/$release --signer-workflow ai-openshell/driver-macos-appsandbox/.github/workflows/release.yml"
expect "/usr/bin/tar -xzf $directory/$name.tar.gz -C $directory"
expect "(cd $directory/$name && /usr/bin/shasum -a 256 -c --quiet release-files-sha256.txt)"
expect "--artifacts-dir $directory/$name/installation --expected-manifest-sha256 SHA256_OF_INSTALLATION_MANIFEST"

# A LaunchAgent that an earlier installation left stops a real run before the
# download. A Mac with the helper installed reports that installation instead.
used_home=$fixture/used-home
/bin/mkdir -p "$used_home/Library/LaunchAgents"
: >"$used_home/Library/LaunchAgents/com.nvidia.openshell.appsandbox.driver.plist"
refusal=$(/usr/bin/env HOME="$used_home" /bin/bash "$scripts/install.sh" --dry-run --bundle "$bundle" 2>&1 >/dev/null) ||
    fail 'the dry run with a leftover LaunchAgent failed'
case $refusal in
    *'A real run stops here.'*) ;;
    *) fail 'install.sh did not report the leftover LaunchAgent' ;;
esac

# A bundle whose file differs from the release inventory is refused, and so is
# one that lacks a file.
printf '%s\n' 'changed' >>"$bundle/bin/openshell"
status=0
installer --bundle "$bundle" >/dev/null 2>&1 || status=$?
[ "$status" -eq 1 ] || fail 'install.sh accepted a changed bundle'
printf '%s\n' '#!/bin/sh' >"$bundle/bin/openshell"
installer --bundle "$bundle" >/dev/null 2>&1 || fail 'the dry run for the restored bundle failed'
/bin/rm "$bundle/installation/artifacts-sha256.txt"
status=0
installer --bundle "$bundle" >/dev/null 2>&1 || status=$?
[ "$status" -eq 1 ] || fail 'install.sh accepted an incomplete bundle'

if [ -e "$home" ]; then
    fail 'a dry run wrote under the home directory'
fi
printf '%s\n' 'install.sh arguments and planned commands passed.'
