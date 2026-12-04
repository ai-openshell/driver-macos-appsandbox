#!/bin/bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Operator-side setup for the App Sandbox driver with the OpenShell gateway and
# CLI built from the commit in UPSTREAM_REVISION. Run it as the operator, never as root; root steps live in
# helper-admin.sh. All state goes under ~/Library/Application Support/OpenShellAppSandbox.
#
# prepare: generate gateway TLS (or reuse --tls-dir), issue the helper a
#   separate supervisor client certificate, write gateway.toml and the
#   LaunchAgents from deploy/, register the gateway with the CLI, and print
#   the root install steps.
# start: once the helper service runs, qualify the host with
#   `appsandbox-helper qualify`, load the driver and gateway LaunchAgents, and
#   print a sandbox create command.
set -euo pipefail

usage() {
    # shellcheck disable=SC2016 # The backquotes are literal text.
    printf '%s\n' \
        'Usage: scripts/setup-operator.sh prepare [--gateway-bin PATH] [--cli-bin PATH] [--tls-dir PATH] [--port PORT]' \
        '       scripts/setup-operator.sh start' \
        '       scripts/setup-operator.sh status [--cli-bin PATH]' \
        'prepare: --gateway-bin and --cli-bin default to openshell-gateway and openshell on PATH;' \
        '  --tls-dir reuses `openshell-gateway generate-certs --output-dir` material including ca.key; --port defaults to 18780.' \
        'start: run after `helper-admin.sh install --bootstrap`.' >&2
}
usage_error() {
    printf 'setup-operator: %s\n' "$1" >&2
    exit 2
}

help=0
flag_gateway_bin='' flag_cli_bin='' flag_tls_dir='' flag_port=''
has_gateway_bin=0 has_cli_bin=0 has_tls_dir=0 has_port=0
set_flag() {
    case $1 in
        gateway-bin) flag_gateway_bin=$2 has_gateway_bin=1 ;;
        cli-bin) flag_cli_bin=$2 has_cli_bin=1 ;;
        tls-dir) flag_tls_dir=$2 has_tls_dir=1 ;;
        port) flag_port=$2 has_port=1 ;;
    esac
}
args=()
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) help=1 ;;
        --gateway-bin | --cli-bin | --tls-dir | --port)
            [ $# -ge 2 ] || usage_error "$1: option requires an argument"
            set_flag "${1#--}" "$2"
            shift
            ;;
        --gateway-bin=* | --cli-bin=* | --tls-dir=* | --port=*)
            option=${1%%=*}
            set_flag "${option#--}" "${1#*=}"
            ;;
        --)
            shift
            args+=("$@")
            break
            ;;
        -?*) usage_error "unknown option: $1" ;;
        *) args+=("$1") ;;
    esac
    shift
done
command_name=${args[0]-}
if [ "$help" -eq 1 ] || { [ "$command_name" != prepare ] && [ "$command_name" != start ] && [ "$command_name" != status ]; } || [ "${#args[@]}" -ne 1 ]; then
    usage
    [ "$help" -eq 1 ] && exit 0
    exit 2
fi
fail() {
    printf 'setup-operator: %s\n' "$@" >&2
    exit 1
}
# Resolve symlinks like realpath; a path that does not exist yet keeps its
# name under its resolved parent.
resolve_path() {
    local resolved parent
    if resolved=$(/bin/realpath "$1" 2>/dev/null); then
        printf '%s\n' "$resolved"
    elif parent=$(cd -P -- "$(dirname -- "$1")" 2>/dev/null && pwd -P); then
        printf '%s/%s\n' "${parent%/}" "$(basename -- "$1")"
    else
        case $1 in
            /*) printf '%s\n' "$1" ;;
            *) printf '%s/%s\n' "$PWD" "$1" ;;
        esac
    fi
}
if [ "$(/usr/bin/id -u)" -eq 0 ]; then
    fail 'Run as the operator, not root.'
fi

repo=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
state="$HOME/Library/Application Support/OpenShellAppSandbox"
logs="$HOME/Library/Logs/OpenShellAppSandbox"
agents="$HOME/Library/LaunchAgents"
labels=(com.nvidia.openshell.appsandbox.driver com.nvidia.openshell.appsandbox.gateway)
socket="$state/run/compute.sock"
install_root=/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox
gateway_name=appsandbox
uid=$(/usr/bin/id -u)

if [ "$command_name" = status ]; then
    if [ "$has_cli_bin" -eq 1 ]; then
        exec /usr/bin/python3 "$repo/scripts/operator-status.py" --cli-bin "$flag_cli_bin"
    fi
    exec /usr/bin/python3 "$repo/scripts/operator-status.py"
fi

if [ "$command_name" = start ]; then
    [ -f "$state/gateway.toml" ] || fail "Run prepare first; $state/gateway.toml is missing."
    [ -x "$install_root/openshell-driver-appsandbox" ] || fail 'The helper is not installed.'
    for _ in $(/usr/bin/seq 60); do
        [ -S /private/var/lib/os-asb/run/control.sock ] && break
        /bin/sleep 0.5
    done
    [ -S /private/var/lib/os-asb/run/control.sock ] ||
        fail 'The helper control socket is missing; install with --bootstrap or start the LaunchDaemon.'
    for label in "${labels[@]}"; do
        if [ -e "$agents/$label.plist" ] || [ -L "$agents/$label.plist" ]; then
            fail "LaunchAgent already exists: $agents/$label.plist"
        fi
    done
    # A failed qualification refuses every create, so report it before starting services.
    "$install_root/appsandbox-helper" qualify ||
        fail 'Host qualification failed; fix the reported stage, then rerun start.'
    # shellcheck disable=SC2174 # Only the log directory itself needs mode 0700.
    { /bin/mkdir -p -m 0700 "$logs" && /bin/mkdir -p "$agents"; } || exit 1
    for label in "${labels[@]}"; do
        /usr/bin/install -m 0644 "$state/launchd/$label.plist" "$agents/$label.plist" || exit 1
    done
    /bin/launchctl bootstrap "gui/$uid" "$agents/${labels[0]}.plist" || exit 1
    for _ in $(/usr/bin/seq 60); do
        [ -S "$socket" ] && break
        /bin/sleep 0.5
    done
    [ -S "$socket" ] || fail "The driver socket did not appear; see $logs/driver.log"
    /bin/launchctl bootstrap "gui/$uid" "$agents/${labels[1]}.plist" || exit 1
    printf '%s\n' "Started ${labels[0]} and ${labels[1]}; logs are in $logs." \
        "Check the gateway with: openshell --gateway $gateway_name status" \
        'Create a sandbox with:' \
        "  openshell --gateway $gateway_name sandbox create --from appsandbox:offline --policy $(printf '%q' "$state/native-policy.yaml") --detach --no-tty --no-auto-providers --label openshell.ai/sandbox-attachable=true --label openshell.ai/sandbox-attachable-workspace=default -- /bin/sleep 3600" \
        "Stop the services with: launchctl bootout gui/$uid/${labels[1]}; launchctl bootout gui/$uid/${labels[0]}"
    exit 0
fi

# prepare
if [ -e "$state" ] || [ -L "$state" ]; then
    fail "$state already exists. Inspect it; credentials are never rotated in place."
fi
# The paths below go into TOML strings and plists unescaped by the readers.
case $state in
    *'"'* | *\\* | *$'\n'*) fail 'The home directory path contains a quote, backslash or newline.' ;;
esac
[ "${#socket}" -lt 104 ] || fail "The socket path is too long for a Unix socket: $socket"
port=18780
[ "$has_port" -eq 1 ] && port=$flag_port
if ! [[ $port =~ ^[1-9][0-9]{0,4}$ ]] || [ "$port" -gt 65535 ]; then
    fail 'Invalid --port.'
fi
if /usr/sbin/lsof -nP "-iTCP:$port" -sTCP:LISTEN >/dev/null; then
    fail "Port $port is in use."
fi
gateway_bin=$(type -P openshell-gateway || true)
[ "$has_gateway_bin" -eq 1 ] && gateway_bin=$flag_gateway_bin
cli_bin=$(type -P openshell || true)
[ "$has_cli_bin" -eq 1 ] && cli_bin=$flag_cli_bin
for program in "$gateway_bin" "$cli_bin"; do
    { [ -n "$program" ] && [ -f "$program" ] && [ -x "$program" ]; } ||
        fail 'Provide executable --gateway-bin and --cli-bin, or put them on PATH.'
done
gateway_bin=$(resolve_path "$gateway_bin")
cli_bin=$(resolve_path "$cli_bin")
cli_config=${XDG_CONFIG_HOME-$HOME/.config}
# `openshell gateway remove` keeps the mtls directory; metadata.json is the registration.
if [ -e "$cli_config/openshell/gateways/$gateway_name/metadata.json" ]; then
    fail "The CLI already has a gateway named $gateway_name."
fi
tls="$state/tls"
if [ "$has_tls_dir" -eq 1 ]; then
    tls=$(resolve_path "$flag_tls_dir")
    for name in ca.crt ca.key server/tls.crt server/tls.key client/tls.crt client/tls.key jwt/signing.pem jwt/public.pem jwt/kid; do
        [ -f "$tls/$name" ] || fail "Missing TLS file: $tls/$name"
    done
    case $tls in
        *'"'* | *\\* | *$'\n'*) fail 'The TLS path contains a quote, backslash or newline.' ;;
    esac
fi

umask 077
{ /bin/mkdir -p "$(dirname -- "$state")" &&
    /bin/mkdir -m 0700 "$state" &&
    /bin/mkdir -m 0700 "$state"/{run,driver,helper-credentials,launchd,gateway} "$state"/gateway/{config,data,state,cache}; } ||
    exit 1
if [ "$has_tls_dir" -eq 0 ]; then
    # Never pass --dry-run: it prints private keys. The isolated config home
    # catches the CLI copy generate-certs writes for a gateway named openshell.
    /usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin:/usr/sbin:/sbin XDG_CONFIG_HOME="$state/gateway/config" \
        "$gateway_bin" generate-certs --output-dir "$tls" --server-san localhost --server-san 127.0.0.1 >/dev/null ||
        fail 'openshell-gateway generate-certs failed.'
fi

# The helper hands this credential to every supervisor, so it is not the
# operator's CLI certificate. It carries no OU, so the gateway maps no
# openshell-user role to it; on a gateway without OIDC, any CA-signed
# certificate still authenticates as a user.
credentials="$state/helper-credentials"
{ /bin/cp "$tls/ca.crt" "$credentials/ca.crt" &&
    /usr/bin/openssl ecparam -name prime256v1 -genkey -noout | /usr/bin/openssl pkcs8 -topk8 -nocrypt -out "$credentials/client.key" &&
    /usr/bin/openssl req -new -key "$credentials/client.key" -subj /CN=appsandbox-supervisor -out "$credentials/client.csr" &&
    printf '%s\n' '[v3]' 'basicConstraints = critical, CA:FALSE' 'keyUsage = critical, digitalSignature' \
        'extendedKeyUsage = clientAuth' 'subjectKeyIdentifier = hash' 'authorityKeyIdentifier = keyid' >"$credentials/client.ext" &&
    serial=$(/usr/bin/openssl rand -hex 16) &&
    /usr/bin/openssl x509 -req -in "$credentials/client.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
        -set_serial "0x$serial" -days 3650 -sha256 \
        -extfile "$credentials/client.ext" -extensions v3 -out "$credentials/client.crt" 2>/dev/null &&
    /usr/bin/openssl verify -CAfile "$tls/ca.crt" -purpose sslclient "$credentials/client.crt" >/dev/null &&
    /bin/rm "$credentials/client.csr" "$credentials/client.ext"; } ||
    fail 'Could not issue the supervisor client certificate.'

xml_escape() {
    printf '%s\n' "$1" | /usr/bin/sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}
# fill_template SOURCE DEST FROM TO...: copy SOURCE byte for byte, replacing
# every literal FROM with its TO. TO is appended as is, so no character in a
# path has a special meaning in any bash version.
fill_template() {
    local text dest=$2 from to result
    text=$(/bin/cat -- "$1" && printf x) || return 1
    text=${text%x}
    shift 2
    while [ $# -ge 2 ]; do
        from=$1 to=$2 result=
        shift 2
        while [[ $text == *"$from"* ]]; do
            result+=${text%%"$from"*}$to
            text=${text#*"$from"}
        done
        text=$result$text
    done
    printf '%s' "$text" >"$dest"
}
# A placeholder left in the output means a template and this script disagree.
{ fill_template "$repo/deploy/gateway.toml.example" "$state/gateway.toml" \
    @PORT@ "$port" @TLS_DIR@ "$tls" @COMPUTE_SOCKET@ "$socket" &&
    ! /usr/bin/grep -Eq '@[A-Z_]+@' "$state/gateway.toml" &&
    /bin/cp "$repo/deploy/native-policy.yaml" "$state/native-policy.yaml"; } ||
    fail 'Could not write gateway.toml.'
for label in "${labels[@]}"; do
    { fill_template "$repo/deploy/$label.plist" "$state/launchd/$label.plist" \
        @LOG_DIR@ "$(xml_escape "$logs")" \
        @STATE_DIR@ "$(xml_escape "$state")" \
        @COMPUTE_SOCKET@ "$(xml_escape "$socket")" \
        @GATEWAY_BIN@ "$(xml_escape "$gateway_bin")" &&
        /usr/bin/plutil -lint "$state/launchd/$label.plist" >/dev/null &&
        ! /usr/bin/grep -Eq '@[A-Z_]+@' "$state/launchd/$label.plist"; } ||
        fail "Could not write $label.plist."
done

# The CLI imports ca.crt and the operator's client/tls.{crt,key} from this
# directory. It does not contact the gateway, and it makes it the active one.
/usr/bin/env OPENSHELL_LOCAL_TLS_DIR="$tls" "$cli_bin" gateway add --local --name "$gateway_name" "https://localhost:$port" ||
    fail 'openshell gateway add failed.'

stage=/private/var/root/openshell-appsandbox
printf '%s\n' '' "Prepared $state." \
    'Next, an administrator installs and starts the root helper from a root-owned copy of helper-admin.sh.' \
    'Replace CANDIDATE_DIR with the signed candidate directory, which is installation/ in a release bundle.' \
    'The last command computes the manifest SHA-256 from that directory; to pin the install, pass a reviewed value instead:' \
    "  sudo /usr/bin/install -d -o root -g wheel -m 0700 $stage" \
    "  sudo /usr/bin/install -o root -g wheel -m 0500 $(printf '%q' "$repo/scripts/helper-admin.sh") $stage/" \
    "  sudo /bin/sh $stage/helper-admin.sh install --artifacts-dir CANDIDATE_DIR --expected-manifest-sha256 \"\$(shasum -a 256 CANDIDATE_DIR/artifacts-sha256.txt | cut -c 1-64)\" --credentials-dir $(printf '%q' "$credentials") --operator-uid $uid --gateway-endpoint https://localhost:$port --bootstrap" \
    'Then run:' \
    "  $(printf '%q' "$repo/scripts/setup-operator.sh") start"
