#!/bin/bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Check the deploy/ templates that setup-operator.sh renders, and the
# operator scripts' syntax. Nothing is loaded into launchd; the log wrapper runs
# against /bin/echo in a temporary directory.
set -euo pipefail
scripts=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
deploy=$(cd -P -- "$scripts/../deploy" && pwd)
fail() {
    printf 'test-install-deploy: %s\n' "$@" >&2
    exit 1
}
deploy_fixture=$(/usr/bin/mktemp -d /private/tmp/appsandbox-deploy.XXXXXX) || exit 1
trap '/bin/rm -rf -- "$deploy_fixture"' EXIT

# setup-operator.sh fills exactly these placeholders.
known=' @COMPUTE_SOCKET@ @GATEWAY_BIN@ @LOG_DIR@ @PORT@ @STATE_DIR@ @TLS_DIR@ '
for template in "$deploy/gateway.toml.example" "$deploy"/*.plist; do
    for placeholder in $(/usr/bin/grep -oE '@[A-Z_]+@' "$template" || true); do
        case $known in
            *" $placeholder "*) ;;
            *) fail "unknown placeholder $placeholder in $template" ;;
        esac
    done
done

for label in com.nvidia.openshell.appsandbox.driver com.nvidia.openshell.appsandbox.gateway; do
    plist=$deploy/$label.plist
    /usr/bin/plutil -lint "$plist" >/dev/null || fail "invalid plist: $plist"
    { [ "$(/usr/bin/plutil -extract Label raw -o - "$plist")" = "$label" ] &&
        [ "$(/usr/bin/plutil -extract ThrottleInterval raw -o - "$plist")" = 30 ]; } ||
        fail "unexpected Label or ThrottleInterval: $plist"

    # The wrapper appends output, rotates an oversized log once at start, and
    # execs the program with its remaining arguments unchanged.
    wrapper=$(/usr/bin/plutil -extract ProgramArguments.2 raw -o - "$plist") || true
    log=$deploy_fixture/$label.log
    # shellcheck disable=SC2016 # The literal ${workspace} must reach the program unexpanded.
    /bin/sh -c "$wrapper" name "$log" /bin/echo 'a b' '${workspace}' || fail "wrapper failed: $plist"
    # shellcheck disable=SC2016
    [ "$(/bin/cat "$log")" = 'a b ${workspace}' ] || fail "wrapper changed arguments: $plist"
    /usr/bin/head -c 10485761 /dev/zero >"$log"
    /bin/sh -c "$wrapper" name "$log" /bin/echo next || true
    { [ -f "$log.1" ] && [ "$(/bin/cat "$log")" = next ]; } ||
        fail "wrapper did not rotate an oversized log: $plist"
done

# The lifecycle script refuses bad arguments before it looks for a gateway or
# creates its output directory.
for script in setup-operator e2e-lifecycle; do
    /bin/bash -n "$scripts/$script.sh" || fail "syntax check failed: $script.sh"
done
output=$deploy_fixture/lifecycle
for arguments in '' '--repeat 2' "--output-dir $output --repeat 0" \
    "--output-dir $output --budget-create-seconds 1.5" "--output-dir $output extra"; do
    status=0
    # shellcheck disable=SC2086 # Split each case into separate arguments.
    /bin/bash "$scripts/e2e-lifecycle.sh" $arguments 2>/dev/null || status=$?
    [ "$status" -eq 2 ] || fail "e2e-lifecycle accepted: $arguments"
done
if [ -e "$output" ]; then
    fail 'e2e-lifecycle created its output after an argument error'
fi
printf '%s\n' 'deploy templates, placeholders, LaunchAgent log wrappers and operator scripts passed.'
