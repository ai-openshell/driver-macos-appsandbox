#!/bin/bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Check the root-run helper-admin.sh as an ordinary user. Nothing here runs as
# root, touches /Library, or starts a service; refusals stop before any write.
set -euo pipefail
if [ "$(/usr/bin/id -u)" -eq 0 ]; then
    printf '%s\n' 'Run helper-admin tests as an ordinary user.' >&2
    exit 1
fi
helper_admin=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/helper-admin.sh
admin() {
    # shellcheck disable=SC2016 # $0 and $@ expand in the inner shell.
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c '. "$0" && "$@"' "$helper_admin" "$@"
}
fail() {
    printf 'test-install-admin: %s\n' "$@" >&2
    exit 1
}
admin_fixture=$(/usr/bin/mktemp -d /private/tmp/appsandbox-helper-admin.XXXXXX) || exit 1
trap '/bin/rm -rf -- "$admin_fixture"' EXIT

# Root must run only system programs and this one file: no sourcing, no fish,
# no Homebrew or operator paths outside comments.
{ /bin/sh -n "$helper_admin" && /bin/dash -n "$helper_admin"; } || fail 'syntax check failed'
[ "$(head -n 1 "$helper_admin")" = '#!/bin/sh' ] || fail 'helper-admin.sh must use /bin/sh'
# shellcheck disable=SC2016 # $HOME is a literal pattern.
if /usr/bin/grep -v '^[[:space:]]*#' "$helper_admin" |
    /usr/bin/grep -Eq '(^|[;&|(])[[:space:]]*(\.|source)[[:space:]]|fish|/opt/|/usr/local|\$HOME|~/'; then
    fail 'helper-admin.sh sources a file or names an operator-writable path'
fi

# The protected-location check rejects operator-owned copies, including the
# checkout itself, and accepts a root-owned system program in root-owned parents.
/bin/cp "$helper_admin" "$admin_fixture/helper-admin.sh" || exit 1
for script in "$helper_admin" "$admin_fixture/helper-admin.sh"; do
    if admin appsandbox_require_protected_script "$script" 2>/dev/null; then
        fail "accepted an operator-writable script: $script"
    fi
done
admin appsandbox_require_protected_script /usr/bin/true || fail 'rejected a root-owned system program'

# Argument and privilege refusals happen before any filesystem change.
sha=$(printf '%64s' '' | /usr/bin/tr ' ' a)
install_args=(--artifacts-dir /nonexistent --expected-manifest-sha256 "$sha" --credentials-dir /nonexistent --gateway-endpoint https://localhost:18780)
expect_exit() {
    local expected=$1 actual=0
    shift
    /bin/sh "$helper_admin" "$@" 2>/dev/null || actual=$?
    [ "$actual" = "$expected" ] || fail "expected exit $expected, got $actual: $*"
}
expect_exit 2
expect_exit 2 unknown
expect_exit 2 install
expect_exit 2 install "${install_args[@]}"
expect_exit 2 install "${install_args[@]}" --operator-uid 0
expect_exit 2 install "${install_args[@]}" --operator-uid 0501
expect_exit 2 install "${install_args[@]}" --operator-uid abc
expect_exit 1 install "${install_args[@]}" --operator-uid 62001
expect_exit 2 install "${install_args[@]}" --operator-uid 501 --unknown
expect_exit 2 install --artifacts-dir /nonexistent --expected-manifest-sha256 "$sha" --credentials-dir /nonexistent --operator-uid 501 --gateway-endpoint http://localhost:18780
expect_exit 1 install "${install_args[@]}" --operator-uid 501
output=$(/bin/sh "$helper_admin" install "${install_args[@]}" --operator-uid 501 2>&1) || true
case $output in
    *'requires root'*) ;;
    *) fail 'install did not report the root requirement' ;;
esac
expect_exit 1 install "${install_args[@]}" --operator-uid 501 --bootstrap
expect_exit 2 upgrade --artifacts-dir /nonexistent --expected-manifest-sha256 "$sha" --operator-uid 501
expect_exit 1 upgrade --artifacts-dir /nonexistent --expected-manifest-sha256 "$sha" --operator-uid 501 --gateway-endpoint https://localhost:18780
expect_exit 2 uninstall --keep
expect_exit 1 uninstall
expect_exit 1 uninstall --force --remove-state
output=$(/bin/sh "$helper_admin" uninstall 2>&1) || true
case $output in
    *'requires root'*) ;;
    *) fail 'uninstall did not report the root requirement' ;;
esac

# Uninstall refuses while any sandbox lease is not retired; unreadable leases
# count, and the host-qualification lease does not.
leases=$admin_fixture/leases
/bin/mkdir "$leases" || exit 1
expect_leases() {
    local expected=$1 actual
    actual=$(admin appsandbox_active_leases "$leases") || true
    [ "$actual" = "$expected" ] || fail "expected $expected active leases, got $actual"
}
expect_leases 0
printf '%s\n' '{"version":1,"sandbox_id":"a","phase":"retired"}' >"$leases/a.json"
printf '%s\n' 'not a lease' >"$leases/notes.txt"
expect_leases 0
printf '%s\n' '{"version":1,"sandbox_id":"b","phase":"running"}' >"$leases/b.json"
expect_leases 1
printf '%s\n' '{"version":1,"sandbox_id":"c","phase":"quarantined"}' >"$leases/c.json"
printf '%s\n' 'truncated {' >"$leases/d.json"
expect_leases 3
printf '%s\n' '{"version":2,"sandbox_id":"host-qualification","phase":"stopped"}' >"$leases/host-qualification.json"
expect_leases 3

# The generated LaunchDaemon is valid, and its wrapper appends to the log,
# rotates an oversized log once at start, and execs the program in place.
service=$admin_fixture/service.plist
admin write_service_definition_to "$service" || fail 'service definition failed'
/usr/bin/plutil -lint "$service" >/dev/null || fail 'service definition is not a valid plist'
[ "$(/usr/bin/plutil -extract ThrottleInterval raw -o - "$service")" = 30 ] ||
    fail 'service definition has no ThrottleInterval'
wrapper=$(/usr/bin/plutil -extract ProgramArguments.2 raw -o - "$service") || true
log=$admin_fixture/helper.log
{ /bin/sh -c "$wrapper" /bin/echo "$log" && /bin/sh -c "$wrapper" /bin/echo "$log"; } ||
    fail 'service wrapper failed'
[ "$(/usr/bin/grep -cx serve "$log" || true)" = 2 ] || fail 'service wrapper did not append program output'
/usr/bin/head -c 10485761 /dev/zero >"$log"
/bin/sh -c "$wrapper" /bin/echo "$log" || fail 'service wrapper failed'
{ [ -f "$log.1" ] && [ "$(/bin/cat "$log")" = serve ]; } ||
    fail 'service wrapper did not rotate an oversized log'
printf '%s\n' 'helper-admin.sh source, location, argument, lease and service checks passed.'
