# OpenShell CPU and memory requirements

OpenShell accepted the direction for typed portable resource requirements in
RFC 0004. The CPU and memory implementation in #3012 closed unmerged. OpenShell
`main` has scalar CPU and memory limits on named workload templates, a legacy
inline resource map, and separate driver request and limit fields. This proposal
gives #5111 a concrete wire and migration design and uses the sampled budget
contract proposed in #5119. [RFC 0004](https://github.com/ai-openshell/openshell/blob/659b45f3bed896897de20a8b67289916a3d9fffc/rfc/0004-sandbox-resource-requirements/README.md)
[Public schema](https://github.com/ai-openshell/openshell/blob/9996a59e93f64576b0cfb67c266a042059f9d766/proto/openshell.proto#L1255)
[Closed #3012](https://github.com/ai-openshell/openshell/pull/3012)
[#5111](https://github.com/ai-openshell/openshell/issues/5111)
[#5119](https://github.com/ai-openshell/openshell/pull/5119)

## Request and enforcement

| Field | Meaning |
|---|---|
| `cpu.request`, `memory.request` | Quantity used for scheduler placement. A request does not dedicate CPU cores or guarantee throughput. |
| `cpu.limit` | Backend-enforced CPU rate across the advertised workload scope, such as one core of average execution over the kernel quota period. |
| `memory.limit` | Backend-enforced ceiling on memory charged to the advertised workload scope. Kernel memory charging and sampled RSS measure different usage. |
| `sampled_budget.cpu_time`, `sampled_budget.resident_bytes` | Terminate the workload when a sample observes excess cumulative CPU time or aggregate RSS. Sampling can miss short-lived processes and permits overshoot. |

Advertise each axis independently with enforcement kind and scope. For sampled
budgets, also expose the sampling interval, CPU-time resolution and termination
behavior. App Sandbox measures the workload account, excludes the supervisor
and waits 100 ms between samples. It accepts CPU-time budgets at 1 ms precision
and RSS thresholds of at least 1 MiB. A fresh runtime launch starts fresh
watchdog accounting. The driver declines scheduler requests and hard aggregate
limits. [Driver capabilities](../src/resources.rs)
[Request admission](request-profile.md#host-resource-admission)

## Wire and normalization

Extend public `ResourceRequirements` with `cpu = 2` and `memory = 3`. Each
axis has separate `optional string request = 1` and `optional string limit = 2`
fields. Keep `gpu = 1` and preserve the sampled-budget tag 4 used by #5119.
The App Sandbox backport still uses tag 2 for that field, so it must move to
tag 4 before `cpu = 2` exists. [Known differences](../patches/OpenShell/README.md#known-differences-from-the-upstream-pull-requests)
Keep `SandboxWorkloadConfig.resources = 3` and its
existing JSON shape. Add `ResourceRequirements resource_requirements = 4` to
named workloads so inline and named workloads can use the same typed shape.
[Driver schema](https://github.com/ai-openshell/openshell/blob/9996a59e93f64576b0cfb67c266a042059f9d766/proto/compute_driver.proto#L370)

Normalize inline, named and persisted inputs into one resource specification
at the gateway. Legacy scalar CPU and memory and `--cpu`/`--memory` remain
limits. Legacy inline requests retain their meanings. Reject two definitions
of the same field in new writes, including duplicate sampled budgets. Preserve
unrelated backend configuration and legacy Kubernetes request defaults. Validate
new quantities as positive and representable without silent rounding, with
request at most limit on each axis. Require at least one value in each present
CPU or memory message. An omitted value leaves that constraint unspecified.
Use the existing portable quantity syntax, such as `500m` for half a CPU
and `512Mi` for 512 mebibytes. Normalize CPU rates to integer millicores and
memory to bytes for comparison. Project the normalized values into the
existing driver request and limit fields. [Gateway template projection](https://github.com/ai-openshell/openshell/blob/9996a59e93f64576b0cfb67c266a042059f9d766/crates/openshell-server/src/grpc/sandbox.rs#L964)

## Admission and rollout

1. Add the wire fields, normalization and durable round-trip coverage first.
   Keep existing stored templates readable and keep legacy client writes working.
2. Extend the resource-contract handshake for the new guarantees. Before
   create, explicit start, automatic restart or recovery changes runtime state,
   reject requests the selected driver cannot meet at its advertised scope and
   resolution. Persist the admitted values with the launch generation and
   reject changed guarantees on retry.
3. Upgrade gateway writers and supported SDKs on the OpenShell minor release
   line. Require positive gateway acknowledgement before sending the new
   fields and enable these writes only after all writer replicas can preserve
   them. Keep legacy syntax available through the migration.
