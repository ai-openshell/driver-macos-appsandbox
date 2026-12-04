#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Exercise the exact pre-execution manifest gate with inert file contents. No
# executable fixture, codesign, or root operation is invoked. The root-run
# helper-admin.sh and the assembly-side artifact-guard.sh each carry the gate;
# every case below must get the same verdict from both. The last cases run
# helper-admin.sh's install_tree as an ordinary user, with ownership changes
# and the signature check replaced by stubs.
set -euo pipefail
scripts=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/artifact-guard.sh
source "$scripts/artifact-guard.sh" || exit 1
helper_admin=$scripts/helper-admin.sh
admin() {
    # shellcheck disable=SC2016 # $0 and $@ expand in the inner shell.
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c '. "$0" && "$@"' "$helper_admin" "$@"
}
verify_both() {
    local root=$1 digest=$2 bash_status=0 sh_status=0
    appsandbox_verify_artifact_manifest "$root" "$digest" || bash_status=$?
    admin appsandbox_verify_artifact_manifest "$root" "$digest" || sh_status=$?
    if [ "$bash_status" != "$sh_status" ]; then
        printf 'Manifest gates disagree: bash=%s sh=%s\n' "$bash_status" "$sh_status" >&2
        exit 1
    fi
    return "$sh_status"
}
if [ "$(admin appsandbox_artifact_files)" != "$(appsandbox_artifact_files)" ]; then
    printf '%s\n' 'Artifact lists in helper-admin.sh and artifact-guard.sh differ.' >&2
    exit 1
fi
appsandbox_manifest_fixture=$(/usr/bin/mktemp -d /private/tmp/appsandbox-manifest-guard.XXXXXX) || exit 1
trap '/bin/rm -rf -- "$appsandbox_manifest_fixture"' EXIT
source=$appsandbox_manifest_fixture/source
copied=$appsandbox_manifest_fixture/copied
/bin/mkdir "$source" || exit 1
files=()
while IFS= read -r file; do
    files+=("$file")
done < <(appsandbox_artifact_files)
for file in "${files[@]}"; do
    /bin/mkdir -p "$(dirname -- "$source/$file")" || exit 1
    { printf 'inert fixture for %s\n' "$file" >"$source/$file" &&
        /bin/chmod 0755 "$source/$file"; } || exit 1
done
pushd "$source" >/dev/null || exit 1
/usr/bin/shasum -a 256 "${files[@]}" >artifacts-sha256.txt || exit 1
popd >/dev/null || exit 1
original_manifest=()
while IFS= read -r line; do
    original_manifest+=("$line")
done <"$source/artifacts-sha256.txt"
last=$((${#original_manifest[@]} - 1))
reviewed=$(/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt")
reviewed=${reviewed:0:64}
verify_both "$source" "$reviewed" || exit 1

# A changed input must not reach the operation that would execute configure.
helper_bytes=$(/bin/cat "$source/appsandbox-helper")
printf '%s\n' 'different regular helper bytes' >"$source/appsandbox-helper"
execution_reached=false
if verify_both "$source" "$reviewed" 2>/dev/null; then
    execution_reached=true
fi
if [ "$execution_reached" != false ]; then
    printf '%s\n' 'Changed input reached the execution marker.' >&2
    exit 1
fi
printf '%s\n' "$helper_bytes" >"$source/appsandbox-helper"
verify_both "$source" "$reviewed" || exit 1

# Simulate bytes changing during copying: the input passed, but the protected
# copy differs. The second invocation is the same gate used before configure.
/bin/cp -R "$source" "$copied" || exit 1
verify_both "$copied" "$reviewed" || exit 1
printf '%s\n' 'copy-time mutation' >"$copied/appsandbox-helper"
execution_reached=false
if verify_both "$copied" "$reviewed" 2>/dev/null; then
    execution_reached=true
fi
if [ "$execution_reached" != false ]; then
    printf '%s\n' 'Changed copy reached the execution marker.' >&2
    exit 1
fi

# Even a caller-supplied digest for malformed bytes cannot authorize a partial,
# duplicate, reordered, absolute or traversing manifest path set.
final_record=${original_manifest[last]}
for replacement in \
    "${original_manifest[0]}" \
    "${final_record/openshell-driver-appsandbox/../openshell-driver-appsandbox}" \
    "${final_record/openshell-driver-appsandbox//openshell-driver-appsandbox}" \
    "${final_record/openshell-driver-appsandbox/./openshell-driver-appsandbox}" \
    "${final_record/openshell-driver-appsandbox/unknown-artifact}"; do
    printf '%s\n' "${original_manifest[@]:0:last}" "$replacement" >"$source/artifacts-sha256.txt"
    malformed=$(/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt")
    if verify_both "$source" "${malformed:0:64}" 2>/dev/null; then
        printf '%s\n' 'Malformed manifest path set was accepted.' >&2
        exit 1
    fi
done
for count in 1 2; do
    printf '%s\n' "${original_manifest[@]}" >"$source/artifacts-sha256.txt"
    if [ "$count" = 1 ]; then
        printf '%s\n' "$final_record" >>"$source/artifacts-sha256.txt"
    else
        printf '%s\n' "${original_manifest[@]:0:last}" >"$source/artifacts-sha256.txt"
    fi
    malformed=$(/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt")
    if verify_both "$source" "${malformed:0:64}" 2>/dev/null; then
        printf '%s\n' 'Incomplete or extra manifest records were accepted.' >&2
        exit 1
    fi
done
# A digest over noncanonical bytes, here a missing final newline, is refused.
(
    IFS=$'\n'
    printf '%s' "${original_manifest[*]}"
) >"$source/artifacts-sha256.txt"
malformed=$(/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt")
if verify_both "$source" "${malformed:0:64}" 2>/dev/null; then
    printf '%s\n' 'Manifest without a final newline was accepted.' >&2
    exit 1
fi
printf '%s\n' "${original_manifest[@]}" >"$source/artifacts-sha256.txt"
if verify_both "$source" "$(printf '%064d' 0)" 2>/dev/null; then
    printf '%s\n' 'Wrong manifest digest was accepted.' >&2
    exit 1
fi
printf '%s\n' 'unexpected extra file' >"$source/unlisted"
if verify_both "$source" "$reviewed" 2>/dev/null; then
    printf '%s\n' 'Unlisted artifact tree member was accepted.' >&2
    exit 1
fi
/bin/rm "$source/unlisted" || exit 1
verify_both "$source" "$reviewed" || exit 1

# install_tree copies into a private staging directory and moves it to the
# live path only after the copies match the manifest. A source that changed
# after it was verified must leave nothing at the live path.
tree_stubs=$appsandbox_manifest_fixture/tree-stubs.sh
/bin/cat >"$tree_stubs" <<'STUBS'
# install -d -o root -g wheel -m MODE DIRECTORY, or
# install -o root -g wheel -m MODE SOURCE DESTINATION.
install() {
    if [ "$1" = -d ]; then
        /bin/mkdir -m "$7" "$8"
    else
        /bin/cp "$7" "$8" && /bin/chmod "$6" "$8"
    fi
}
chown() { :; }
codesign() { :; }
STUBS
live=$appsandbox_manifest_fixture/live
staged=$appsandbox_manifest_fixture/.staging
install_tree() {
    # shellcheck disable=SC2016 # The positional parameters expand in the inner shell.
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c \
        '. "$0" && . "$1" && installation=$2 && staging=$3 && install_tree "$4" "$5"' \
        "$helper_admin" "$tree_stubs" "$live" "$staged" "$source" "$reviewed" 2>"$appsandbox_manifest_fixture/install-tree.err"
}
# The refusal must come from the named check, not from a stub or a setup error.
refused_for() {
    /usr/bin/grep -q "$1" "$appsandbox_manifest_fixture/install-tree.err"
}
printf '%s\n' 'different regular helper bytes' >"$source/appsandbox-helper"
if install_tree || ! refused_for 'Artifact differs from the reviewed manifest: appsandbox-helper'; then
    printf '%s\n' 'install_tree accepted a source that changed after verification.' >&2
    exit 1
fi
if [ -e "$live" ] || [ "$(/usr/bin/stat -f '%Lp' "$staged")" != 700 ]; then
    printf '%s\n' 'A failed install_tree reached the live path or left a public staging directory.' >&2
    exit 1
fi
printf '%s\n' "$helper_bytes" >"$source/appsandbox-helper"
install_tree || {
    printf '%s\n' 'install_tree refused a verified source.' >&2
    exit 1
}
if [ -e "$staged" ] || [ "$(/usr/bin/stat -f '%Lp' "$live")" != 755 ] || ! verify_both "$live" "$reviewed"; then
    printf '%s\n' 'install_tree did not move the verified tree to the live path.' >&2
    exit 1
fi
# The live path is never copied over; upgrade archives it first.
if install_tree || ! refused_for 'Destination already exists'; then
    printf '%s\n' 'install_tree wrote into an existing live path.' >&2
    exit 1
fi
printf '%s\n' 'Manifest binding, source/copy mutation, canonical file-set and staged install checks passed.'
