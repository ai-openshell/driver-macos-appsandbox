#!/usr/bin/env fish
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Check the root-run helper-admin.sh as an ordinary user. Nothing here runs as
# root, touches /Library, or starts a service; refusals stop before any write.
if test (/usr/bin/id -u) -eq 0
    printf '%s\n' 'Run helper-admin tests as an ordinary user.' >&2
    exit 1
end
set -g helper_admin (path resolve (status dirname))/helper-admin.sh
function admin
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c '. "$0" && "$@"' $helper_admin $argv
end
function fail
    printf 'test-install-admin: %s\n' $argv >&2
    exit 1
end
set -g admin_fixture (/usr/bin/mktemp -d /private/tmp/appsandbox-helper-admin.XXXXXX)
or exit 1
function remove_admin_fixture --on-event fish_exit
    /bin/rm -rf -- "$admin_fixture"
end

# Root must run only system programs and this one file: no sourcing, no fish,
# no Homebrew or operator paths outside comments.
/bin/sh -n $helper_admin; and /bin/dash -n $helper_admin
or fail 'syntax check failed'
test (head -n 1 $helper_admin) = '#!/bin/sh'
or fail 'helper-admin.sh must use /bin/sh'
set -l code (string match -rv '^[[:space:]]*#' <$helper_admin)
if string match -rq '(^|[;&|(])[[:space:]]*(\.|source)[[:space:]]|fish|/opt/|/usr/local|\$HOME|~/' -- $code
    fail 'helper-admin.sh sources a file or names an operator-writable path'
end

# The protected-location check rejects operator-owned copies, including the
# checkout itself, and accepts a root-owned system program in root-owned parents.
/bin/cp $helper_admin $admin_fixture/helper-admin.sh
or exit 1
for script in $helper_admin $admin_fixture/helper-admin.sh
    if admin appsandbox_require_protected_script $script 2>/dev/null
        fail "accepted an operator-writable script: $script"
    end
end
admin appsandbox_require_protected_script /usr/bin/true
or fail 'rejected a root-owned system program'

# Argument and privilege refusals happen before any filesystem change.
set -l sha (string repeat -n 64 a)
set -l install_args --artifacts-dir /nonexistent --expected-manifest-sha256 $sha --credentials-dir /nonexistent --gateway-endpoint https://localhost:18780
function expect_exit --argument-names expected
    /bin/sh $helper_admin $argv[2..-1] 2>/dev/null
    set -l actual $status
    test "$actual" = "$expected"
    or fail "expected exit $expected, got $actual: $argv[2..-1]"
end
expect_exit 2
expect_exit 2 unknown
expect_exit 2 install
expect_exit 2 install $install_args
expect_exit 2 install $install_args --operator-uid 0
expect_exit 2 install $install_args --operator-uid 0501
expect_exit 2 install $install_args --operator-uid abc
expect_exit 1 install $install_args --operator-uid 62001
expect_exit 2 install $install_args --operator-uid 501 --unknown
expect_exit 2 install --artifacts-dir /nonexistent --expected-manifest-sha256 $sha --credentials-dir /nonexistent --operator-uid 501 --gateway-endpoint http://localhost:18780
expect_exit 1 install $install_args --operator-uid 501
/bin/sh $helper_admin install $install_args --operator-uid 501 2>&1 | string match -q '*requires root*'
or fail 'install did not report the root requirement'
expect_exit 1 install $install_args --operator-uid 501 --bootstrap
expect_exit 2 upgrade --artifacts-dir /nonexistent --expected-manifest-sha256 $sha --operator-uid 501
expect_exit 1 upgrade --artifacts-dir /nonexistent --expected-manifest-sha256 $sha --operator-uid 501 --gateway-endpoint https://localhost:18780
expect_exit 2 uninstall --keep
expect_exit 1 uninstall
expect_exit 1 uninstall --force --remove-state
/bin/sh $helper_admin uninstall 2>&1 | string match -q '*requires root*'
or fail 'uninstall did not report the root requirement'

# Uninstall refuses while any sandbox lease is not retired; unreadable leases
# count, and the host-qualification lease does not.
set -g leases $admin_fixture/leases
/bin/mkdir $leases
or exit 1
function expect_leases --argument-names expected
    set -l actual (admin appsandbox_active_leases $leases)
    test "$actual" = "$expected"
    or fail "expected $expected active leases, got $actual"
end
expect_leases 0
printf '%s\n' '{"version":1,"sandbox_id":"a","phase":"retired"}' >$leases/a.json
printf '%s\n' 'not a lease' >$leases/notes.txt
expect_leases 0
printf '%s\n' '{"version":1,"sandbox_id":"b","phase":"running"}' >$leases/b.json
expect_leases 1
printf '%s\n' '{"version":1,"sandbox_id":"c","phase":"quarantined"}' >$leases/c.json
printf '%s\n' 'truncated {' >$leases/d.json
expect_leases 3
printf '%s\n' '{"version":2,"sandbox_id":"host-qualification","phase":"stopped"}' >$leases/host-qualification.json
expect_leases 3

# The generated LaunchDaemon is valid, and its wrapper appends to the log,
# rotates an oversized log once at start, and execs the program in place.
set -l service $admin_fixture/service.plist
admin write_service_definition_to $service
or fail 'service definition failed'
/usr/bin/plutil -lint $service >/dev/null
or fail 'service definition is not a valid plist'
test (/usr/bin/plutil -extract ThrottleInterval raw -o - $service) = 30
or fail 'service definition has no ThrottleInterval'
set -l wrapper (/usr/bin/plutil -extract ProgramArguments.2 raw -o - $service | string collect)
set -l log $admin_fixture/helper.log
/bin/sh -c $wrapper /bin/echo $log
and /bin/sh -c $wrapper /bin/echo $log
or fail 'service wrapper failed'
test (count (string match serve <$log)) = 2
or fail 'service wrapper did not append program output'
/usr/bin/head -c 10485761 /dev/zero >$log
/bin/sh -c $wrapper /bin/echo $log
or fail 'service wrapper failed'
test -f $log.1; and test (string collect <$log) = serve
or fail 'service wrapper did not rotate an oversized log'
printf '%s\n' 'helper-admin.sh source, location, argument, lease and service checks passed.'
