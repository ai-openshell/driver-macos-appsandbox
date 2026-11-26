# Dedicated account capacity

App Sandbox reserves UID/GID 62000–62999. Provision persists an account lease
before creating the account. Delete revokes the launch sources, proves process
cleanup and removes the directory records. The retained home and lease reserve
that numeric identity for the life of the installation. Inspect, Stop and
Delete for an unknown sandbox can return their usual missing-sandbox result
without occupying a helper slot. [Account lifetime](operations.md#account-lifetime-limit)

## Add fresh account IDs

The first expansion to consider is a second, disjoint range that the operator
can reserve exclusively for App Sandbox and establish has never been assigned
to another principal. Allocation would still reject directory collisions,
existing homes and live UID processes. Those checks establish current occupancy.
The operator needs reliable inventory or host provisioning history for prior
assignments. Each allocated ID would remain single-use.

The allocator, helper slot and persisted-lease bounds, status output, Rust and C
launch validators, qualification probes, installer checks and acceptance scripts
all encode the current range. An expansion needs matching values across those
components. Keep old leases readable and their reservations durable. Deploy the
matching helper, supervisor, runner and installer before allocating from the new
range. Verify collision handling and restart recovery on a dedicated,
qualified Mac with test accounts in the new range.

## Evidence needed before recycling

macOS keeps protected per-UID entries under `/private/var/folders` after the
operator removes state. The recorded 26.7.1 check showed App Sandbox denying
access to the predecessor's directories after a reset. Numeric file ownership
still followed the UID. Recycling would require a new review of that residual
ownership and an evidence-backed way to account for other files, group grants
and live capabilities that follow a numeric UID or GID.
[Accepted limitation](security-model.md#accepted-limitations)

Recycling would also need a durable handoff across the old and new sandbox IDs.
The helper's operation fence is keyed by sandbox ID, while runtime directories
and some cleanup operations are keyed by UID. The handoff must prove that the
old launch sources, directory identity and processes are gone and make stale
cleanup incapable of touching the new lease. Recovery must quarantine ambiguous
handoffs and keep replay protection for the old sandbox. The existing `Retired`
lease records capture cleanup under the current single-use policy.
[Lease handling](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/src/helper.rs)
