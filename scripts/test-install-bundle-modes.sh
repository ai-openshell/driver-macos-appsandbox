#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Model restrictive assembly and protected installation without root, product
# execution or service changes. The fixture contains only inert file bytes.
# Mode normalization and manifest checks come from the root-run helper-admin.sh.
set -euo pipefail
scripts=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/artifact-guard.sh
source "$scripts/artifact-guard.sh" || exit 1
helper_admin=$scripts/helper-admin.sh
admin() {
    # shellcheck disable=SC2016 # $0 and $@ expand in the inner shell.
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c '. "$0" && "$@"' "$helper_admin" "$@"
}
if [ "$(/usr/bin/id -u)" -eq 0 ]; then
    printf '%s\n' 'Run bundle mode tests as an ordinary user.' >&2
    exit 1
fi
umask 077
appsandbox_bundle_mode_fixture=$(/usr/bin/mktemp -d /private/tmp/appsandbox-bundle-modes.XXXXXX) || exit 1
trap '/bin/rm -rf -- "$appsandbox_bundle_mode_fixture"' EXIT

files=()
while IFS= read -r file; do
    files+=("$file")
done < <(appsandbox_artifact_files)

make_bundle_fixture() {
    local root=$1 file digest_status=0
    /bin/mkdir -p "$root" || return 1
    for file in "${files[@]}"; do
        /bin/mkdir -p "$(dirname -- "$root/$file")" || return 1
        printf 'inert fixture for %s\n' "$file" >"$root/$file" || return 1
        # Executables, inside bundles or at the top level, are owner-only.
        case $file in
            */Contents/MacOS/*) /bin/chmod 0700 "$root/$file" || return 1 ;;
            */*) ;;
            *) /bin/chmod 0700 "$root/$file" || return 1 ;;
        esac
    done
    pushd "$root" >/dev/null || return 1
    /usr/bin/shasum -a 256 "${files[@]}" >artifacts-sha256.txt || digest_status=$?
    popd >/dev/null || return 1
    return "$digest_status"
}

bundle_metadata() {
    local member
    while IFS= read -r -d '' member; do
        /usr/bin/stat -f '%N %Lp %l %i' "$member" || return 1
    done < <(/usr/bin/find "$1" -print0)
}

require_mode() {
    local expected=$1 member=$2
    if [ "$(/usr/bin/stat -f '%Lp' "$member")" != "$expected" ]; then
        printf 'Expected mode %s: %s\n' "$expected" "$member" >&2
        return 1
    fi
}

source=$appsandbox_bundle_mode_fixture/source
staging=$appsandbox_bundle_mode_fixture/staging
tls=$appsandbox_bundle_mode_fixture/tls
make_bundle_fixture "$source" || exit 1
/bin/mkdir "$staging" "$tls" || exit 1
printf '%s\n' 'private credential fixture' >"$tls/client.key" || exit 1
reviewed=$(/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt")
reviewed=${reviewed:0:64}
admin appsandbox_verify_artifact_manifest "$source" "$reviewed" || exit 1
/usr/bin/ditto --noacl --norsrc --noextattr "$source" "$staging" || exit 1

for bundle in AppSandboxRunner.app AssuranceHandler.app; do
    # The previous install operation removed write bits but left restrictive
    # read/search bits intact. Assert this before applying the correction.
    /bin/chmod -R go-w "$staging/$bundle" || exit 1
    { require_mode 700 "$staging/$bundle" &&
        require_mode 600 "$staging/$bundle/Contents/Info.plist"; } || exit 1
    if admin appsandbox_public_bundle_modes check "$staging/$bundle" 2>/dev/null; then
        printf '%s\n' 'Restrictive copied bundle incorrectly passed public mode checks.' >&2
        exit 1
    fi
    { admin appsandbox_public_bundle_modes apply "$staging/$bundle" &&
        admin appsandbox_public_bundle_modes check "$staging/$bundle"; } || exit 1
done
{ admin appsandbox_verify_artifact_manifest "$staging" "$reviewed" &&
    require_mode 700 "$staging" &&
    require_mode 700 "$tls" &&
    require_mode 600 "$tls/client.key" &&
    require_mode 700 "$source/AppSandboxRunner.app"; } || exit 1
printf '%s\n' 'Restrictive copy reproduced; public modes corrected with manifest, source and private modes preserved.'

# Every malformed tree must fail before changing even the first directory.
# Include an external hardlink target so the test detects an unsafe chmod.
for mutation in extra missing symlink directory_symlink hardlink special wrong_type public_parent; do
    root=$appsandbox_bundle_mode_fixture/$mutation
    make_bundle_fixture "$root" || exit 1
    bundle=$root/AppSandboxRunner.app
    runner=$bundle/Contents/MacOS/runner
    external=$appsandbox_bundle_mode_fixture/external-$mutation
    printf '%s\n' 'private external fixture' >"$external" || exit 1
    case $mutation in
        extra)
            printf '%s\n' 'unlisted member' >"$bundle/Contents/unlisted
member" || exit 1
            ;;
        missing)
            /bin/rm "$runner" || exit 1
            ;;
        symlink)
            { /bin/rm "$runner" && /bin/ln -s "$external" "$runner"; } || exit 1
            ;;
        directory_symlink)
            { /bin/mv "$bundle/Contents/MacOS" "$root/elsewhere" &&
                /bin/ln -s "$root/elsewhere" "$bundle/Contents/MacOS"; } || exit 1
            ;;
        hardlink)
            { /bin/rm "$runner" && /bin/ln "$external" "$runner"; } || exit 1
            ;;
        special)
            /usr/bin/mkfifo "$bundle/Contents/unlisted" || exit 1
            ;;
        wrong_type)
            { /bin/rm "$bundle/Contents/Info.plist" && /bin/mkdir "$bundle/Contents/Info.plist"; } || exit 1
            ;;
        public_parent)
            /bin/chmod 0755 "$root" || exit 1
            ;;
    esac
    before=$(bundle_metadata "$root" | /usr/bin/shasum -a 256) || exit 1
    if admin appsandbox_public_bundle_modes apply "$bundle" 2>/dev/null; then
        printf 'Accepted unsafe bundle fixture: %s\n' "$mutation" >&2
        exit 1
    fi
    after=$(bundle_metadata "$root" | /usr/bin/shasum -a 256) || exit 1
    if [ "$before" != "$after" ]; then
        printf 'Changed metadata before rejecting fixture: %s\n' "$mutation" >&2
        exit 1
    fi
    require_mode 600 "$external" || exit 1
done
printf '%s\n' 'Extra, missing, linked, special and mistyped members and a public parent rejected before chmod.'

# Exact modes remove excess permissions as well as supplying missing ones.
/bin/chmod -R 0777 "$staging/AppSandboxRunner.app" || exit 1
{ admin appsandbox_public_bundle_modes apply "$staging/AppSandboxRunner.app" &&
    admin appsandbox_public_bundle_modes check "$staging/AppSandboxRunner.app" &&
    admin appsandbox_verify_artifact_manifest "$staging" "$reviewed"; } || exit 1
before=$(bundle_metadata "$staging" | /usr/bin/shasum -a 256) || exit 1
admin appsandbox_public_bundle_modes apply "$staging/AppSandboxRunner.app" || exit 1
after=$(bundle_metadata "$staging" | /usr/bin/shasum -a 256) || exit 1
if [ "$before" != "$after" ]; then
    printf '%s\n' 'Repeated mode normalization changed metadata.' >&2
    exit 1
fi
printf '%s\n' 'Excess permissions removed and repeated normalization preserved modes and file identities.'
