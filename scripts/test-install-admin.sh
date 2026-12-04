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
# The host-qualification UID comes only from an in-range lease value.
expect_qualification_uid() {
    local expected=$1 actual
    printf '%s\n' "$2" >"$admin_fixture/qualification.json"
    actual=$(admin appsandbox_qualification_uid "$admin_fixture/qualification.json") || actual=refused
    [ "$actual" = "$expected" ] || fail "expected qualification UID $expected, got $actual: $2"
}
expect_qualification_uid 62000 '{"sandbox_id":"host-qualification","account":{"uid":62000,"gid":62000}}'
expect_qualification_uid refused '{"sandbox_id":"host-qualification","account":{"uid":501,"gid":20}}'
expect_qualification_uid refused '{"sandbox_id":"host-qualification","account":{"uid":63000,"gid":63000}}'
expect_qualification_uid refused '{"sandbox_id":"host-qualification"}'
expect_qualification_uid refused 'truncated {'

# Only an orphaned host-qualification canary of the installed helper matches.
installed=/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper
started='Thu Oct 15 19:36:13 2026'
canary="$installed cleanup-self-test --mode canary --sandbox-id host-qualification --nonce 0123456789abcdef0123456789abcdef"
expect_canary() {
    local expected=$1 actual=0
    admin appsandbox_orphaned_canary "$2" 62000 || actual=$?
    [ "$actual" = "$expected" ] || fail "expected canary match status $expected, got $actual: $2"
}
expect_canary 0 "73410 62000 62000 1 $started $canary"
expect_canary 1 "73410 62001 62001 1 $started $canary"
expect_canary 1 "73410 0 62000 1 $started $canary"
expect_canary 1 "73410 62000 62000 73400 $started $canary"
expect_canary 1 "73410 62000 62000 1 $started ${canary/canary --sandbox-id/helper-watch --sandbox-id}"
expect_canary 1 "73410 62000 62000 1 $started ${canary/host-qualification/sandbox-a}"
expect_canary 1 "73410 62000 62000 1 $started ${canary%?}"
expect_canary 1 "73410 62000 62000 1 $started ${canary%?}F"
expect_canary 1 "73410 62000 62000 1 $started $canary extra"
expect_canary 1 "73410 62000 62000 1 $started /private/tmp/appsandbox-helper ${canary#"$installed "}"
expect_canary 1 "73410 62000 62000 1 $started $installed serve"

# stop_service and the reaper run against stubbed launchctl, ps, kill and
# sleep. The Nth ps call prints ps.N when that file exists, else ps; kill
# records its arguments and removes the PID's row from ps.
stubs=$admin_fixture/stubs.sh
/bin/cat >"$stubs" <<'STUBS'
launchctl() { return 1; }
sleep() { :; }
ps() {
    calls=$(($(cat "$fixture/calls") + 1))
    printf '%s\n' "$calls" >"$fixture/calls"
    if [ -f "$fixture/ps.$calls" ]; then cat "$fixture/ps.$calls"; else cat "$fixture/ps"; fi
}
kill() {
    printf '%s\n' "$*" >>"$fixture/kills"
    grep -v "^ *$2 " "$fixture/ps" >"$fixture/ps.next" || true
    mv "$fixture/ps.next" "$fixture/ps"
}
STUBS
stop_fixture=$admin_fixture/stop
# Arguments: the function to run, the process table, and optionally the
# process table for the second ps call.
run_stubbed() {
    /bin/rm -rf "$stop_fixture" && /bin/mkdir -p "$stop_fixture/state/leases" || exit 1
    printf '%s\n' 0 >"$stop_fixture/calls"
    : >"$stop_fixture/kills"
    printf '%s\n' "$2" >"$stop_fixture/ps"
    if [ $# -ge 3 ]; then
        printf '%s\n' "$3" >"$stop_fixture/ps.2"
    fi
    printf '%s\n' '{"sandbox_id":"host-qualification","account":{"uid":62000,"gid":62000}}' \
        >"$stop_fixture/state/leases/host-qualification.json"
    # shellcheck disable=SC2016 # The positional parameters expand in the inner shell.
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 fixture="$stop_fixture" /bin/sh -c \
        '. "$0" && . "$1" && configuration=$2 && qualification_lease=$2/state/leases/host-qualification.json && "$3"' \
        "$helper_admin" "$stubs" "$stop_fixture" "$1" >"$stop_fixture/out" 2>&1
}
ps_row() {
    printf '%6s %5s %5s %5s %s     %s\n' "$1" "$2" "$3" "$4" "${6:-$started}" "$5"
}
launchd=$(ps_row 1 0 0 0 /sbin/launchd)
orphan=$(ps_row 73410 62000 62000 1 "$canary")

run_stubbed stop_service "$launchd" || fail 'stop_service refused with no helper process left'
[ ! -s "$stop_fixture/kills" ] || fail 'stop_service signalled with no helper process left'

run_stubbed stop_service "$launchd
$orphan" || fail "stop_service did not reap an orphaned canary: $(/bin/cat "$stop_fixture/out")"
[ "$(/bin/cat "$stop_fixture/kills")" = '-KILL 73410' ] || fail 'stop_service did not SIGKILL only the orphaned canary'
/usr/bin/grep -q 'Killing an orphaned host-qualification canary: 73410 ' "$stop_fixture/out" ||
    fail 'stop_service did not name the canary it killed'

# Any other survivor stops the reaper from signalling anything, and the
# refusal names every survivor.
if run_stubbed stop_service "$launchd
$orphan
$(ps_row 73500 501 501 900 "$installed qualify")"; then
    fail 'stop_service accepted an unrecognized helper process'
fi
[ ! -s "$stop_fixture/kills" ] || fail 'stop_service signalled while an unrecognized helper process ran'
for pid in 73410 73500; do
    /usr/bin/grep -q "pid $pid, " "$stop_fixture/out" || fail "stop_service refusal did not name PID $pid"
done
/usr/bin/grep -q 'nothing was changed' "$stop_fixture/out" || fail 'stop_service refusal did not explain the state'

if run_stubbed stop_service "$launchd
$(ps_row 73410 62001 62001 1 "$canary")"; then
    fail 'stop_service accepted a canary of another account'
fi
[ ! -s "$stop_fixture/kills" ] || fail 'stop_service signalled a canary of another account'

# A PID whose start time changed after the snapshot names another process.
run_stubbed appsandbox_reap_orphaned_canaries "$launchd
$orphan" "$launchd
$(ps_row 73410 62000 62000 1 "$canary" 'Thu Oct 15 19:40:00 2026')" ||
    fail 'reaper rejected a snapshot of only orphaned canaries'
[ ! -s "$stop_fixture/kills" ] || fail 'reaper signalled a reused PID'

# A Directory Services failure is an error, never a count of zero, so
# uninstall --remove-state cannot drop leases while accounts may exist.
accounts_stubs=$admin_fixture/accounts-stubs.sh
/bin/cat >"$accounts_stubs" <<'STUBS'
dscl() {
    [ "$dscl_status" = 0 ] || return "$dscl_status"
    printf '%s\n' 'root 0' '_osasb_a 62000' 'operator 501' '_osasb_b 62999' 'other 63000'
}
STUBS
count_accounts() {
    # shellcheck disable=SC2016 # The positional parameters expand in the inner shell.
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 dscl_status="$1" /bin/sh -c \
        '. "$0" && . "$1" && appsandbox_dedicated_accounts' "$helper_admin" "$accounts_stubs"
}
[ "$(count_accounts 0)" = 2 ] || fail 'did not count the accounts in the reserved range'
if count_accounts 1 >/dev/null; then
    fail 'a failed account listing was read as no accounts'
fi

# Credentials are copied without following a link. A symbolic link and a file
# with a second link are refused before anything is copied.
credential_fixture=$admin_fixture/credentials
/bin/mkdir -p "$credential_fixture/source" "$credential_fixture/configuration/tls" || exit 1
for name in ca.crt client.crt client.key; do
    printf 'inert %s\n' "$name" >"$credential_fixture/source/$name"
done
copy_credentials() {
    # shellcheck disable=SC2016 # The positional parameters expand in the inner shell.
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c \
        '. "$0" && chown() { :; } && configuration=$1 && install_credentials "$2"' \
        "$helper_admin" "$credential_fixture/configuration" "$credential_fixture/source" 2>/dev/null
}
copy_credentials || fail 'regular credentials were refused'
for name in ca.crt client.crt client.key; do
    copy=$credential_fixture/configuration/tls/$name
    { /usr/bin/cmp -s "$credential_fixture/source/$name" "$copy" && [ "$(/usr/bin/stat -f '%Lp' "$copy")" = 600 ]; } ||
        fail "credential was not copied privately: $name"
done
/bin/rm "$credential_fixture/configuration/tls/client.key" || exit 1
printf '%s\n' 'not a credential' >"$credential_fixture/outside"
/bin/rm "$credential_fixture/source/client.key" || exit 1
/bin/ln -s "$credential_fixture/outside" "$credential_fixture/source/client.key" || exit 1
if copy_credentials; then
    fail 'a symbolic link was accepted as a credential'
fi
/bin/rm "$credential_fixture/source/client.key" || exit 1
/bin/ln "$credential_fixture/outside" "$credential_fixture/source/client.key" || exit 1
if copy_credentials; then
    fail 'a file with a second link was accepted as a credential'
fi
[ ! -e "$credential_fixture/configuration/tls/client.key" ] || fail 'a refused credential was copied'

printf '%s\n' 'helper-admin.sh source, location, argument, lease, service, stop, account and credential checks passed.'
