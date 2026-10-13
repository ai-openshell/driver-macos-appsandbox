#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Model restrictive assembly and protected installation without root, product
# execution or service changes. The fixture contains only inert file bytes.
# Mode normalization and manifest checks come from the root-run helper-admin.sh.
source (status dirname)/artifact-guard.fish
or exit 1
set -g helper_admin (path resolve (status dirname))/helper-admin.sh
function admin
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c '. "$0" && "$@"' $helper_admin $argv
end
if test (/usr/bin/id -u) -eq 0
    printf '%s\n' 'Run bundle mode tests as an ordinary user.' >&2
    exit 1
end
umask 077
set -g appsandbox_bundle_mode_fixture (/usr/bin/mktemp -d /private/tmp/appsandbox-bundle-modes.XXXXXX)
or exit 1
function remove_appsandbox_bundle_mode_fixture --on-event fish_exit
    /bin/rm -rf -- "$appsandbox_bundle_mode_fixture"
end

function make_bundle_fixture --argument-names root
    /bin/mkdir -p "$root"
    or return 1
    for file in (appsandbox_artifact_files)
        /bin/mkdir -p (path dirname "$root/$file")
        or return 1
        printf 'inert fixture for %s\n' "$file" >"$root/$file"
        or return 1
        if string match -q '*/Contents/MacOS/*' -- "$file"; or not string match -q '*/*' -- "$file"
            /bin/chmod 0700 "$root/$file"
            or return 1
        end
    end
    pushd "$root"
    or return 1
    /usr/bin/shasum -a 256 (appsandbox_artifact_files) >artifacts-sha256.txt
    set -l digest_status $status
    popd
    or return 1
    return $digest_status
end

function bundle_metadata --argument-names root
    for member in (/usr/bin/find "$root" -print0 | string split0)
        /usr/bin/stat -f '%N %Lp %l %i' "$member"
        or return 1
    end
end

function require_mode --argument-names expected member
    if test (/usr/bin/stat -f '%Lp' "$member") != "$expected"
        printf 'Expected mode %s: %s\n' "$expected" "$member" >&2
        return 1
    end
end

set -l source "$appsandbox_bundle_mode_fixture/source"
set -l staging "$appsandbox_bundle_mode_fixture/staging"
set -l tls "$appsandbox_bundle_mode_fixture/tls"
make_bundle_fixture "$source"
or exit 1
/bin/mkdir "$staging" "$tls"
or exit 1
printf '%s\n' 'private credential fixture' >"$tls/client.key"
or exit 1
set -l reviewed (/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt" | string sub -l 64)
admin appsandbox_verify_artifact_manifest "$source" "$reviewed"
or exit 1
/usr/bin/ditto --noacl --norsrc --noextattr "$source" "$staging"
or exit 1

for bundle in AppSandboxRunner.app AssuranceHandler.app
    # The previous install operation removed write bits but left restrictive
    # read/search bits intact. Assert this before applying the correction.
    /bin/chmod -R go-w "$staging/$bundle"
    or exit 1
    require_mode 700 "$staging/$bundle"
    and require_mode 600 "$staging/$bundle/Contents/Info.plist"
    or exit 1
    if admin appsandbox_public_bundle_modes check "$staging/$bundle" 2>/dev/null
        printf '%s\n' 'Restrictive copied bundle incorrectly passed public mode checks.' >&2
        exit 1
    end
    admin appsandbox_public_bundle_modes apply "$staging/$bundle"
    and admin appsandbox_public_bundle_modes check "$staging/$bundle"
    or exit 1
end
admin appsandbox_verify_artifact_manifest "$staging" "$reviewed"
and require_mode 700 "$staging"
and require_mode 700 "$tls"
and require_mode 600 "$tls/client.key"
and require_mode 700 "$source/AppSandboxRunner.app"
or exit 1
printf '%s\n' 'Restrictive copy reproduced; public modes corrected with manifest, source and private modes preserved.'

# Every malformed tree must fail before changing even the first directory.
# Include an external hardlink target so the test detects an unsafe chmod.
for mutation in extra missing symlink directory_symlink hardlink special wrong_type public_parent
    set -l root "$appsandbox_bundle_mode_fixture/$mutation"
    make_bundle_fixture "$root"
    or exit 1
    set -l bundle "$root/AppSandboxRunner.app"
    set -l runner "$bundle/Contents/MacOS/runner"
    set -l external "$appsandbox_bundle_mode_fixture/external-$mutation"
    printf '%s\n' 'private external fixture' >"$external"
    or exit 1
    switch "$mutation"
        case extra
            printf '%s\n' 'unlisted member' >"$bundle/Contents/unlisted
member"
            or exit 1
        case missing
            /bin/rm "$runner"
            or exit 1
        case symlink
            /bin/rm "$runner"
            and /bin/ln -s "$external" "$runner"
            or exit 1
        case directory_symlink
            /bin/mv "$bundle/Contents/MacOS" "$root/elsewhere"
            and /bin/ln -s "$root/elsewhere" "$bundle/Contents/MacOS"
            or exit 1
        case hardlink
            /bin/rm "$runner"
            and /bin/ln "$external" "$runner"
            or exit 1
        case special
            /usr/bin/mkfifo "$bundle/Contents/unlisted"
            or exit 1
        case wrong_type
            /bin/rm "$bundle/Contents/Info.plist"
            and /bin/mkdir "$bundle/Contents/Info.plist"
            or exit 1
        case public_parent
            /bin/chmod 0755 "$root"
            or exit 1
    end
    set -l before (bundle_metadata "$root" | /usr/bin/shasum -a 256)
    or exit 1
    if admin appsandbox_public_bundle_modes apply "$bundle" 2>/dev/null
        printf 'Accepted unsafe bundle fixture: %s\n' "$mutation" >&2
        exit 1
    end
    set -l after (bundle_metadata "$root" | /usr/bin/shasum -a 256)
    or exit 1
    if test "$before" != "$after"
        printf 'Changed metadata before rejecting fixture: %s\n' "$mutation" >&2
        exit 1
    end
    require_mode 600 "$external"
    or exit 1
end
printf '%s\n' 'Extra, missing, linked, special and mistyped members and a public parent rejected before chmod.'

# Exact modes remove excess permissions as well as supplying missing ones.
/bin/chmod -R 0777 "$staging/AppSandboxRunner.app"
or exit 1
admin appsandbox_public_bundle_modes apply "$staging/AppSandboxRunner.app"
and admin appsandbox_public_bundle_modes check "$staging/AppSandboxRunner.app"
and admin appsandbox_verify_artifact_manifest "$staging" "$reviewed"
or exit 1
set -l before (bundle_metadata "$staging" | /usr/bin/shasum -a 256)
or exit 1
admin appsandbox_public_bundle_modes apply "$staging/AppSandboxRunner.app"
or exit 1
set -l after (bundle_metadata "$staging" | /usr/bin/shasum -a 256)
or exit 1
if test "$before" != "$after"
    printf '%s\n' 'Repeated mode normalization changed metadata.' >&2
    exit 1
end
printf '%s\n' 'Excess permissions removed and repeated normalization preserved modes and file identities.'
