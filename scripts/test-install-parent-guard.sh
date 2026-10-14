#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Exercise the root installer's parent guard from helper-admin.sh without root.
set -euo pipefail
helper_admin=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/helper-admin.sh
admin() {
    # shellcheck disable=SC2016 # $0 and $@ expand in the inner shell.
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c '. "$0" && "$@"' "$helper_admin" "$@"
}

metadata_safe() {
    local owner=$1 permissions=$2 IFS=$'\n'
    shift 2
    admin appsandbox_parent_metadata_safe "$owner" "$permissions" "$*"
}

assert_rejected() {
    if metadata_safe "$@"; then
        printf 'Unsafe parent fixture was accepted: uid=%s mode=%s\n' "$1" "$2" >&2
        exit 1
    fi
}

# No root directory or ACL is changed. This fixture models a protected-looking
# parent whose ACL would permit replacement of an installed child executable.
allow_acl=' 0: user:other allow add_subdirectory,delete_child'
deny_acl=' 0: group:everyone deny delete'
mutation_reached=false
if metadata_safe 0 755 'drwxr-xr-x+ 2 root wheel 64 Oct 1 parent' "$allow_acl"; then
    mutation_reached=true
fi
if [ "$mutation_reached" != false ]; then
    printf '%s\n' 'An allow ACL passed the pre-write guard.' >&2
    exit 1
fi
assert_rejected 0 755 "$allow_acl"
assert_rejected 0 755 "$deny_acl" "$allow_acl"
assert_rejected 0 755 ' 0: user:other unknown add_subdirectory'
assert_rejected 0 775
assert_rejected 0 757
assert_rejected 0 1777
assert_rejected 501 755
assert_rejected 0 ''
assert_rejected 0 75x
metadata_safe 0 755 || exit 1
metadata_safe 0 750 'drwxr-x---  14 root  wheel  448 Mar 25  2026 /private/var/root' || exit 1
metadata_safe 0 755 "$deny_acl" || exit 1

# Exercise the same read-only checks against all actual installation ancestors.
# A failure changes no metadata and prevents installation on this host.
admin appsandbox_check_install_parents || exit 1
printf '%s\n' 'Installer parent guard fixtures and read-only host checks passed.'
