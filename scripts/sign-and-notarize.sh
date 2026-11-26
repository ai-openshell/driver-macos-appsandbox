#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Re-sign a complete installation candidate for distribution: Developer ID,
# hardened runtime and secure timestamp, with the same identifiers and
# entitlements that assembly uses. Then notarize it and rewrite the manifest.
set -euo pipefail

usage() {
    printf '%s\n' \
        'Usage: sign-and-notarize.sh --artifacts-dir PATH --output-dir NEW_ABSOLUTE_PATH' \
        '                            --signing-identity DEVELOPER_ID_APPLICATION' \
        '                            --notary-key AUTHKEY_P8 --notary-key-id ID --notary-issuer ID' \
        'The signing identity is a Developer ID Application certificate name or SHA-1 hash.' \
        'Copies the installation candidate, signs the copy, and submits it with notarytool --wait.'
}

usage_error() {
    printf '%s: %s\n' "${0##*/}" "$1" >&2
    exit 2
}

# Resolve symlinks in the longest existing prefix of a path that may not exist.
resolve_path() {
    local dir
    if [ -d "$1" ]; then
        (cd -P -- "$1" && pwd -P)
        return
    fi
    dir=$(resolve_path "$(dirname -- "$1")") || return 1
    printf '%s/%s\n' "${dir%/}" "$(basename -- "$1")"
}

help=0
positional=()
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) help=1 ;;
        --artifacts-dir) [ $# -ge 2 ] || usage_error "$1 needs a value"; artifacts_dir=$2; shift ;;
        --artifacts-dir=*) artifacts_dir=${1#*=} ;;
        --output-dir) [ $# -ge 2 ] || usage_error "$1 needs a value"; output_dir=$2; shift ;;
        --output-dir=*) output_dir=${1#*=} ;;
        --signing-identity) [ $# -ge 2 ] || usage_error "$1 needs a value"; signing_identity=$2; shift ;;
        --signing-identity=*) signing_identity=${1#*=} ;;
        --notary-key) [ $# -ge 2 ] || usage_error "$1 needs a value"; notary_key=$2; shift ;;
        --notary-key=*) notary_key=${1#*=} ;;
        --notary-key-id) [ $# -ge 2 ] || usage_error "$1 needs a value"; notary_key_id=$2; shift ;;
        --notary-key-id=*) notary_key_id=${1#*=} ;;
        --notary-issuer) [ $# -ge 2 ] || usage_error "$1 needs a value"; notary_issuer=$2; shift ;;
        --notary-issuer=*) notary_issuer=${1#*=} ;;
        --) shift; positional+=("$@"); break ;;
        -?*) usage_error "unknown option $1" ;;
        *) positional+=("$1") ;;
    esac
    shift
done
if [ "$help" -eq 1 ]; then
    usage
    exit 0
fi
if [ -z "${artifacts_dir+set}" ] || [ -z "${output_dir+set}" ] || [ -z "${signing_identity+set}" ] ||
    [ -z "${notary_key+set}" ] || [ -z "${notary_key_id+set}" ] || [ -z "${notary_issuer+set}" ] ||
    [ "${#positional[@]}" -ne 0 ]; then
    usage >&2
    exit 2
fi
if [ -z "$signing_identity" ] || [ "$signing_identity" = - ]; then
    printf '%s\n' 'Notarization requires a Developer ID Application identity, not ad hoc signing.' >&2
    exit 2
fi
if [[ $output_dir != /* ]] || [ -e "$output_dir" ] || [ -L "$output_dir" ]; then
    printf '%s\n' 'Output must be a new absolute directory.' >&2
    exit 2
fi

# Resolve the identity before copying the candidate. Pass its exact certificate
# hash to codesign so a similarly named identity cannot be selected.
identity_pattern='^[[:space:]]*[[:digit:]]+\)[[:space:]]+([[:xdigit:]]{40})[[:space:]]+"(Developer ID Application: .+)"$'
identity_query_hash=$(printf '%s' "$signing_identity" | /usr/bin/tr '[:lower:]' '[:upper:]')
available_identities=$(/usr/bin/security find-identity -v -p codesigning)
identity=''
while IFS= read -r line; do
    if [[ $line =~ $identity_pattern ]] &&
        [[ ${BASH_REMATCH[1]} == "$identity_query_hash" || ${BASH_REMATCH[2]} == "$signing_identity" ]]; then
        [ -z "$identity" ] || usage_error 'multiple matching Developer ID identities. Use the certificate SHA-1 hash.'
        identity=${BASH_REMATCH[1]}
    fi
done <<< "$available_identities"
[ -n "$identity" ] || usage_error 'no matching valid Developer ID Application identity in the keychain search list'

root=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
# shellcheck source=scripts/artifact-guard.sh
source "$root/scripts/artifact-guard.sh" || exit 1
input=$(resolve_path "$artifacts_dir")
output=$(resolve_path "$output_dir")
notary_auth=(--key "$notary_key" --key-id "$notary_key_id" --issuer "$notary_issuer")

# Accept only a complete, self-consistent candidate from build-runner.sh.
input_digest=$(/usr/bin/shasum -a 256 "$input/artifacts-sha256.txt") || exit 1
input_digest=${input_digest:0:64}
appsandbox_verify_artifact_manifest "$input" "$input_digest" || exit 1
/usr/bin/ditto --noacl --norsrc --noextattr "$input" "$output" || exit 1
/bin/rm "$output/artifacts-sha256.txt" || exit 1

developer_id_sign() {
    local identity=$1
    shift
    /usr/bin/codesign --force --sign "$identity" --timestamp --options runtime "$@"
}

# Sign inside-out: nested bundle programs before the bundle that seals them.
bundle="$output/AppSandboxRunner.app"
developer_id_sign "$identity" --identifier com.nvidia.openshell.appsandbox.runner.helper \
    --entitlements "$root/helper-entitlements.plist" "$bundle/Contents/MacOS/helper" || exit 1
for name in AssuranceProbe AssuranceLS AssuranceCapabilities realpath appsandbox-sftp; do
    developer_id_sign "$identity" --identifier "$name" \
        --entitlements "$root/helper-entitlements.plist" "$bundle/Contents/MacOS/$name" || exit 1
done
developer_id_sign "$identity" --entitlements "$root/strict-runner-entitlements.plist" "$bundle" || exit 1
developer_id_sign "$identity" "$output/AssuranceHandler.app" || exit 1
developer_id_sign "$identity" --identifier com.nvidia.openshell.appsandbox.preflight-control \
    "$output/appsandbox-preflight-control" || exit 1
helper_identifier=com.nvidia.openshell.appsandbox.helper
developer_id_sign "$identity" --identifier "$helper_identifier" "$output/appsandbox-helper" || exit 1
for name in appsandbox-supervisor openshell-driver-appsandbox assurance-probe assurance-ls assurance-capabilities; do
    developer_id_sign "$identity" "$output/$name" || exit 1
done
helper_requirement="anchor apple generic and identifier \"$helper_identifier\""
helper_requirement+=' and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
helper_requirement+=' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
/usr/bin/codesign --verify --strict -R "=$helper_requirement" "$output/appsandbox-helper" || exit 1
for name in appsandbox-supervisor openshell-driver-appsandbox appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities; do
    /usr/bin/codesign --verify --strict "$output/$name" || exit 1
done
for name in AppSandboxRunner.app AssuranceHandler.app; do
    /usr/bin/codesign --verify --deep --strict "$output/$name" || exit 1
done

# Signing changed every program, so the manifest is regenerated exactly as
# assemble-installation.sh writes it.
pushd "$output" >/dev/null || exit 1
members=()
while IFS= read -r member; do
    members+=("$member")
done < <(appsandbox_artifact_files)
/usr/bin/shasum -a 256 "${members[@]}" >artifacts-sha256.txt || exit 1
manifest_digest=$(/usr/bin/shasum -a 256 artifacts-sha256.txt) || exit 1
manifest_digest=${manifest_digest:0:64}
popd >/dev/null || exit 1
appsandbox_verify_artifact_manifest "$output" "$manifest_digest" || exit 1

appsandbox_notary_stage=$(/usr/bin/mktemp -d /private/tmp/appsandbox-notary.XXXXXX) || exit 1
remove_appsandbox_notary_stage() {
    /bin/rm -rf -- "$appsandbox_notary_stage" || true
}
trap remove_appsandbox_notary_stage EXIT
submission="$appsandbox_notary_stage/submission.zip"
result="$appsandbox_notary_stage/result.json"
/usr/bin/ditto -c -k --keepParent "$output" "$submission" || exit 1
submit_status=0
/usr/bin/xcrun notarytool submit "$submission" "${notary_auth[@]}" --wait --output-format json >"$result" || submit_status=$?
notary_id=$(/usr/bin/plutil -extract id raw -o - "$result" 2>/dev/null) || true
notary_status=$(/usr/bin/plutil -extract status raw -o - "$result" 2>/dev/null) || true
if [ "$submit_status" -ne 0 ] || [ "$notary_status" != Accepted ]; then
    printf 'Notarization failed: id=%s status=%s\n' "$notary_id" "$notary_status" >&2
    if [ -n "$notary_id" ]; then
        /usr/bin/xcrun notarytool log "$notary_id" "${notary_auth[@]}" >&2 || true
    fi
    exit 1
fi
# No stapling: a ticket cannot be stapled to a bare Mach-O, and stapling a
# bundle adds Contents/CodeResources, which the closed artifact list rejects.
# Gatekeeper fetches the ticket online instead.
printf 'Notarized installation candidate: %s (submission %s)\n' "$output" "$notary_id"
printf 'Review and pin this manifest SHA-256 before installation: %s\n' "$manifest_digest"
