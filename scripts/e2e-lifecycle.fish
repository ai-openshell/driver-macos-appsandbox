#!/usr/bin/env fish
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# End-to-end sandbox lifecycle through the stock openshell CLI, run as the
# operator after helper-admin.sh install --bootstrap and setup-operator.fish
# prepare and start. Each run creates a sandbox from deploy/native-policy.yaml,
# then checks: get Ready; exec /usr/bin/id under a dedicated UID 62000..62999;
# stop, get Stopped, no process under that UID; start, get Ready, exec under the
# same UID; delete, list empty; and no new _osasb account or process remaining.
# Each step writes NAME.{out,err,exit,ms} under OUTPUT_DIR/run-N, and
# OUTPUT_DIR/durations.json records every step's exit status and milliseconds.

argparse h/help 'output-dir=' 'repeat=' 'budget-create-seconds=' -- $argv
or exit 2
if set -q _flag_help; or not set -q _flag_output_dir; or test (count $argv) -ne 0
    printf '%s\n' \
        'Usage: fish e2e-lifecycle.fish --output-dir NEW_DIR [--repeat N] [--budget-create-seconds S]' \
        'Runs the lifecycle N times (default 1) with openshell on PATH and the appsandbox gateway.' \
        '--budget-create-seconds fails the run when a create takes longer than S seconds.' >&2
    set -q _flag_help; and exit 0
    exit 2
end
set -l repeat 1
set -q _flag_repeat; and set repeat $_flag_repeat
string match -rq '^[1-9][0-9]{0,3}$' -- "$repeat"; or exit 2
set -l budget_ms
if set -q _flag_budget_create_seconds
    string match -rq '^[1-9][0-9]{0,5}$' -- "$_flag_budget_create_seconds"; or exit 2
    set budget_ms (math $_flag_budget_create_seconds x 1000)
end
function fail
    printf 'e2e-lifecycle: %s\n' $argv >&2
    exit 1
end
if test (/usr/bin/id -u) -eq 0
    fail 'Run as the operator, not root.'
end
set -g cli (command -s openshell)
or fail 'openshell is not on PATH.'
set -l policy (path resolve (status dirname)/../deploy/native-policy.yaml)
test -f "$policy"; or fail "Missing policy: $policy"
set -g out (path resolve -- "$_flag_output_dir")
/bin/mkdir -p (path dirname "$out"); and /bin/mkdir "$out"
or fail "Output directory must be new: $out"

set -g run 0
set -g run_dir
set -g run_steps
set -g finished_runs
function write_durations --on-event fish_exit
    set -l runs $finished_runs
    test (count $run_steps) -gt 0
    and set -a runs (printf '{"run":%d,"steps":[%s]}' $run (string join , $run_steps))
    printf '{"runs":[%s]}\n' (string join , $runs) >$out/durations.json
end

function now_ms
    /usr/bin/perl -MTime::HiRes=time -e 'printf "%d", time * 1000'
end

# step NAME CLI-ARGS...: run one CLI call against the appsandbox gateway.
function step --argument-names name
    set -l file $run_dir/$name
    set -l start (now_ms)
    $cli --gateway appsandbox $argv[2..-1] >$file.out 2>$file.err
    set -l code $status
    set -l ms (math (now_ms) - $start)
    echo $code >$file.exit
    echo $ms >$file.ms
    set -a run_steps (printf '{"step":"%s","exit":%d,"ms":%d}' $name $code $ms)
    printf '== run %d %s exit=%d %dms\n' $run $name $code $ms
    test $code -eq 0; or fail "$name exited $code; see $file.err"
end

function expect_phase --argument-names name expected
    set -l phase (/usr/bin/plutil -extract phase raw -o - $run_dir/$name.out 2>/dev/null)
    test "$phase" = "$expected"; or fail "$name: phase is '$phase', expected $expected"
end

function exec_uid --argument-names name
    set -l uid (string match -rg '^uid=([0-9]+)[ (]' <$run_dir/$name.out)
    if test (count $uid) -ne 1; or test $uid -lt 62000; or test $uid -gt 62999
        fail "$name: /usr/bin/id did not report a dedicated UID in 62000..62999"
    end
    echo $uid
end

function osasb_accounts
    /usr/bin/dscl . -list /Users UniqueID | string match -r '^_osasb\S*\s+\d+$' | string replace -r '\s+' ' '
end

function processes_under --argument-names uid
    /bin/ps -axo uid= | string trim | string match -- $uid | count
end

set -g cli_list_args sandbox list --names
set -l preexisting ($cli --gateway appsandbox $cli_list_args)
or fail 'openshell sandbox list failed; is the appsandbox gateway running?'
test (count $preexisting) -eq 0
or fail 'The appsandbox gateway already has sandboxes: '(string join ', ' $preexisting)

for i in (/usr/bin/seq $repeat)
    set run $i
    set run_dir $out/run-$run
    set run_steps
    /bin/mkdir $run_dir; or exit 1
    set -l name e2e-$run
    # The qualification account and any retained lease account stay; nothing else may.
    set -l accounts_before (osasb_accounts)

    step 01-create sandbox create --name $name --from appsandbox:offline --policy $policy \
        --detach --no-tty --no-auto-providers --label openshell.ai/sandbox-attachable=true \
        --label openshell.ai/sandbox-attachable-workspace=default -o json -- /bin/sleep 3600
    if test -n "$budget_ms"; and test (cat $run_dir/01-create.ms) -gt $budget_ms
        fail "create took "(cat $run_dir/01-create.ms)" ms, over the $_flag_budget_create_seconds s budget"
    end
    step 02-get-ready sandbox get $name -o json
    expect_phase 02-get-ready Ready
    step 03-exec sandbox exec $name --no-tty --no-login-shell -- /usr/bin/id
    set -l uid (exec_uid 03-exec); or exit 1

    step 04-stop sandbox stop $name
    step 05-get-stopped sandbox get $name -o json
    expect_phase 05-get-stopped Stopped
    test (processes_under $uid) -eq 0; or fail "processes remain under UID $uid after stop"

    step 06-start sandbox start $name
    step 07-get-started sandbox get $name -o json
    expect_phase 07-get-started Ready
    step 08-exec-after-start sandbox exec $name --no-tty --no-login-shell -- /usr/bin/id
    test (exec_uid 08-exec-after-start) = $uid; or fail "UID changed across stop and start (expected $uid)"

    step 09-delete sandbox delete $name
    step 10-list $cli_list_args
    test -s $run_dir/10-list.out; and fail 'sandbox list is not empty after delete'
    for account in (osasb_accounts)
        contains -- $account $accounts_before; or fail "account remains after delete: $account"
    end
    /usr/bin/dscl . -list /Users UniqueID | string match -rq "\s$uid\$"
    and fail "an account with UID $uid remains after delete"
    test (processes_under $uid) -eq 0; or fail "processes remain under UID $uid after delete"

    set -a finished_runs (printf '{"run":%d,"uid":%d,"steps":[%s]}' $run $uid (string join , $run_steps))
    set run_steps
end
printf 'e2e-lifecycle: %d run(s) passed; durations in %s\n' $repeat $out/durations.json
