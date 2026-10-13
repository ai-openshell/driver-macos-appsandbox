#!/usr/bin/env fish

source (status dirname)/install-parent-guard.fish
or exit 1

function assert_rejected --argument-names owner permissions
    if appsandbox_parent_metadata_safe $argv
        printf 'Unsafe parent fixture was accepted: uid=%s mode=%s\n' "$owner" "$permissions" >&2
        exit 1
    end
end

# No root directory or ACL is changed. This fixture models a protected-looking
# parent whose ACL would permit replacement of an installed child executable.
set -l allow_acl ' 0: user:other allow add_subdirectory,delete_child'
set -l deny_acl ' 0: group:everyone deny delete'
set -l mutation_reached false
if appsandbox_parent_metadata_safe 0 755 'drwxr-xr-x+ 2 root wheel 64 Oct 1 parent' "$allow_acl"
    set mutation_reached true
end
if test "$mutation_reached" != false
    printf '%s\n' 'An allow ACL passed the pre-write guard.' >&2
    exit 1
end
assert_rejected 0 755 "$allow_acl"
assert_rejected 0 755 "$deny_acl" "$allow_acl"
assert_rejected 0 755 ' 0: user:other unknown add_subdirectory'
assert_rejected 0 775
assert_rejected 501 755
appsandbox_parent_metadata_safe 0 755
or exit 1
appsandbox_parent_metadata_safe 0 755 "$deny_acl"
or exit 1

# Exercise the same read-only checks against all actual installation ancestors.
# A failure changes no metadata and prevents installation on this host.
for parent in / /Library /Library/PrivilegedHelperTools '/Library/Application Support' /Library/LaunchDaemons /private /private/var /private/var/lib
    appsandbox_check_install_parent "$parent"
    or exit 1
end
printf '%s\n' 'Installer parent guard fixtures and read-only host checks passed.'
