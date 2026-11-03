#!/bin/bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# End-to-end sandbox lifecycle through the stock openshell CLI, run as the
# operator after helper-admin.sh install --bootstrap and setup-operator.sh
# prepare and start. Each run creates a sandbox from deploy/native-policy.yaml,
# then checks: get Ready; exec /usr/bin/id under a dedicated UID 62000..62999;
# stop, get Stopped, no process under that UID; start, get Ready, exec under the
# same UID; delete, list empty; and no new _osasb account or process remaining.
# Each step writes NAME.{out,err,exit,ms} under OUTPUT_DIR/run-N, and
# OUTPUT_DIR/durations.json records every step's exit status and milliseconds.
set -euo pipefail

usage() {
    printf '%s\n' \
        'Usage: scripts/e2e-lifecycle.sh --output-dir NEW_DIR [--repeat N] [--budget-create-seconds S]' \
        'Runs the lifecycle N times (default 1) with openshell on PATH and the appsandbox gateway.' \
        '--budget-create-seconds fails the run when a create takes longer than S seconds.' >&2
}
usage_error() {
    printf 'e2e-lifecycle: %s\n' "$1" >&2
    exit 2
}

help=0
flag_output_dir='' flag_repeat='' flag_budget_create_seconds=''
has_output_dir=0 has_repeat=0 has_budget=0
set_flag() {
    case $1 in
        output-dir) flag_output_dir=$2 has_output_dir=1 ;;
        repeat) flag_repeat=$2 has_repeat=1 ;;
        budget-create-seconds) flag_budget_create_seconds=$2 has_budget=1 ;;
    esac
}
positional=0
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) help=1 ;;
        --output-dir | --repeat | --budget-create-seconds)
            [ $# -ge 2 ] || usage_error "$1: option requires an argument"
            set_flag "${1#--}" "$2"
            shift
            ;;
        --output-dir=* | --repeat=* | --budget-create-seconds=*)
            option=${1%%=*}
            set_flag "${option#--}" "${1#*=}"
            ;;
        --)
            shift
            positional=$((positional + $#))
            break
            ;;
        -?*) usage_error "unknown option: $1" ;;
        *) positional=$((positional + 1)) ;;
    esac
    shift
done
if [ "$help" -eq 1 ] || [ "$has_output_dir" -eq 0 ] || [ "$positional" -ne 0 ]; then
    usage
    [ "$help" -eq 1 ] && exit 0
    exit 2
fi
repeat=1
[ "$has_repeat" -eq 1 ] && repeat=$flag_repeat
[[ $repeat =~ ^[1-9][0-9]{0,3}$ ]] || exit 2
budget_ms=
if [ "$has_budget" -eq 1 ]; then
    [[ $flag_budget_create_seconds =~ ^[1-9][0-9]{0,5}$ ]] || exit 2
    budget_ms=$((flag_budget_create_seconds * 1000))
fi
fail() {
    printf 'e2e-lifecycle: %s\n' "$@" >&2
    exit 1
}
if [ "$(/usr/bin/id -u)" -eq 0 ]; then
    fail 'Run as the operator, not root.'
fi
cli=$(type -P openshell) || fail 'openshell is not on PATH.'
policy="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/../deploy" 2>/dev/null && pwd -P || true)/native-policy.yaml"
[ -f "$policy" ] || fail "Missing policy: $policy"
case $flag_output_dir in
    /*) out=$flag_output_dir ;;
    *) out=$PWD/$flag_output_dir ;;
esac
{ /bin/mkdir -p "$(dirname -- "$out")" &&
    out="$(cd -P -- "$(dirname -- "$out")" && pwd -P)/$(basename -- "$out")" &&
    /bin/mkdir "$out"; } ||
    fail "Output directory must be new: $out"

run=0
run_dir=
# Comma-joined JSON objects, ready for an array.
run_steps=
finished_runs=
write_durations() {
    local runs=$finished_runs
    if [ -n "$run_steps" ]; then
        runs="${runs:+$runs,}$(printf '{"run":%d,"steps":[%s]}' "$run" "$run_steps")"
    fi
    printf '{"runs":[%s]}\n' "$runs" >"$out/durations.json"
}
trap write_durations EXIT

now_ms() {
    /usr/bin/perl -MTime::HiRes=time -e 'printf "%d", time * 1000'
}

# step NAME CLI-ARGS...: run one CLI call against the appsandbox gateway.
step() {
    local name=$1 file start code ms
    shift
    file=$run_dir/$name
    start=$(now_ms)
    code=0
    "$cli" --gateway appsandbox "$@" >"$file.out" 2>"$file.err" || code=$?
    ms=$(($(now_ms) - start))
    echo "$code" >"$file.exit"
    echo "$ms" >"$file.ms"
    run_steps="${run_steps:+$run_steps,}$(printf '{"step":"%s","exit":%d,"ms":%d}' "$name" "$code" "$ms")"
    printf '== run %d %s exit=%d %dms\n' "$run" "$name" "$code" "$ms"
    [ "$code" -eq 0 ] || fail "$name exited $code; see $file.err"
}

expect_phase() {
    local name=$1 expected=$2 phase
    phase=$(/usr/bin/plutil -extract phase raw -o - "$run_dir/$name.out" 2>/dev/null || true)
    [ "$phase" = "$expected" ] || fail "$name: phase is '$phase', expected $expected"
}

exec_uid() {
    local name=$1 uid
    uid=$(/usr/bin/sed -nE 's/^uid=([0-9]+)[ (].*/\1/p' "$run_dir/$name.out")
    if ! [[ $uid =~ ^[0-9]{1,10}$ ]] || [ "$uid" -lt 62000 ] || [ "$uid" -gt 62999 ]; then
        fail "$name: /usr/bin/id did not report a dedicated UID in 62000..62999"
    fi
    echo "$uid"
}

user_ids() {
    /usr/bin/dscl . -list /Users UniqueID
}

osasb_accounts() {
    local users
    users=$(user_ids)
    printf '%s\n' "$users" | /usr/bin/awk '$1 ~ /^_osasb/ && NF == 2 && $2 ~ /^[0-9]+$/ {print $1, $2}'
}

processes_under() {
    local uids
    uids=$(/bin/ps -axo uid=)
    printf '%s\n' "$uids" | /usr/bin/awk -v u="$1" '$1 == u {n++} END {print n + 0}'
}

cli_list_args=(sandbox list --names)
preexisting=$("$cli" --gateway appsandbox "${cli_list_args[@]}") ||
    fail 'openshell sandbox list failed; is the appsandbox gateway running?'
if [ -n "$preexisting" ]; then
    fail "The appsandbox gateway already has sandboxes: $(printf '%s\n' "$preexisting" | /usr/bin/awk 'NR > 1 {printf ", "} {printf "%s", $0}')"
fi

for i in $(/usr/bin/seq "$repeat"); do
    run=$i
    run_dir=$out/run-$run
    run_steps=
    /bin/mkdir "$run_dir" || exit 1
    name=e2e-$run
    # The qualification account and any retained lease account stay; nothing else may.
    accounts_before=$(osasb_accounts)

    step 01-create sandbox create --name "$name" --from appsandbox:offline --policy "$policy" \
        --detach --no-tty --no-auto-providers --label openshell.ai/sandbox-attachable=true \
        --label openshell.ai/sandbox-attachable-workspace=default -o json -- /bin/sleep 3600
    if [ -n "$budget_ms" ] && [ "$(/bin/cat "$run_dir/01-create.ms")" -gt "$budget_ms" ]; then
        fail "create took $(/bin/cat "$run_dir/01-create.ms") ms, over the $flag_budget_create_seconds s budget"
    fi
    step 02-get-ready sandbox get "$name" -o json
    expect_phase 02-get-ready Ready
    step 03-exec sandbox exec "$name" --no-tty --no-login-shell -- /usr/bin/id
    uid=$(exec_uid 03-exec) || exit 1

    step 04-stop sandbox stop "$name"
    step 05-get-stopped sandbox get "$name" -o json
    expect_phase 05-get-stopped Stopped
    [ "$(processes_under "$uid")" -eq 0 ] || fail "processes remain under UID $uid after stop"

    step 06-start sandbox start "$name"
    step 07-get-started sandbox get "$name" -o json
    expect_phase 07-get-started Ready
    step 08-exec-after-start sandbox exec "$name" --no-tty --no-login-shell -- /usr/bin/id
    [ "$(exec_uid 08-exec-after-start)" = "$uid" ] || fail "UID changed across stop and start (expected $uid)"

    step 09-delete sandbox delete "$name"
    # Delete is accepted before the driver finishes background account cleanup.
    for _ in $(/usr/bin/seq 60); do
        step 10-list "${cli_list_args[@]}"
        [ ! -s "$run_dir/10-list.out" ] && break
        /bin/sleep 0.5
    done
    if [ -s "$run_dir/10-list.out" ]; then
        fail 'sandbox list is not empty after waiting for background delete cleanup'
    fi
    accounts_after=$(osasb_accounts)
    while IFS= read -r account; do
        [ -n "$account" ] || continue
        /usr/bin/grep -Fxq -- "$account" <<<"$accounts_before" ||
            fail "account remains after delete: $account"
    done <<<"$accounts_after"
    users=$(user_ids)
    # A here-string, not a pipe: grep -q exiting early would fail the writer under pipefail.
    if /usr/bin/grep -Eq "[[:space:]]$uid\$" <<<"$users"; then
        fail "an account with UID $uid remains after delete"
    fi
    [ "$(processes_under "$uid")" -eq 0 ] || fail "processes remain under UID $uid after delete"

    finished_runs="${finished_runs:+$finished_runs,}$(printf '{"run":%d,"uid":%d,"steps":[%s]}' "$run" "$uid" "$run_steps")"
    run_steps=
done
printf 'e2e-lifecycle: %d run(s) passed; durations in %s\n' "$repeat" "$out/durations.json"
