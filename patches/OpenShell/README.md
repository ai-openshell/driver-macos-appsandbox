# OpenShell compatibility patches

These patches build the native driver against the revision in `UPSTREAM_REVISION`.
Keep them here while the pinned upstream commit lacks the required contracts.
Remove each backport when the pin includes its upstream implementation.

- `0001-native-proxy-listeners.patch`: PR #4806, commit `e03394d122bdced2ed10a8e3d91de7cefdb52b5d`; reserved listeners and per-connection executable identity.
- `0002-shared-compute-contracts.patch`: the Attach-refusal change from PR #4791 plus independent proposals for typed configuration, bounded startup status, backend filesystem prerequisites, generation-bound launch policy, ingress admission, resource enforcement and client forward-target validation. Includes consistent effective-policy identity for endpoint-status reports and the resolutions needed to compose these contracts. CLI and gateway builds must use this derived source too.
- `0003-source-version-metadata.patch`: separate source-version proposal; source archives use the package version instead of discovering an enclosing repository's revision. Regular checkouts and linked Git metadata remain supported.

`prepare-upstream.sh` verifies the pristine source inventory. Then
`prepare-native-upstream.py` applies the ordered patch set and verifies the
complete derived inventory. It preserves a differing existing tree for inspection.
The gateway's schema inventory must be regenerated from the combined protobuf
schema when changing this set; individual proposal fingerprints cannot be combined.

## Why the patches are needed, and how to drop them

This driver does not run against an unpatched OpenShell. The driver links the derived tree, so it imports APIs that only the patches add (for example `ProxyListenerConfig`, `launch_policy` and `resource_contract`). At runtime, `start` fails with `gateway launch policy is required` unless the gateway sends the generation-bound launch policy from `0002`. So the CLI and gateway must be built from the same derived tree.

The last driver commits before this set built against the stock upstream commit `b58e24c9dabd6d4bcf2b7186592d3ad50646541b`, with no patches. The patches arrived with the network proxy, service forwarding, typed resource budgets, restart policy and startup reporting. A reduced build against stock upstream at the current pin would need those features removed; it has not been tried, and the supervisor's `proxy_listener` API alone (`0001`) is a source dependency of the network code.

The way to remove the requirement is upstream, not a reduced driver:

1. `0001` is PR #4806 and the Attach-refusal part of `0002` is PR #4791. Both are open.
2. The other contracts in `0002` are separate proposals, each with a local branch and draft, none filed yet. They overlap in generated protobuf bindings, so file and land them one at a time against current `main`.
3. `0003` is a build-metadata fix that only affects source archives; it is the easiest to land and the least important.
4. After each lands in a release, move `UPSTREAM_REVISION` to it and delete that patch or hunk. When none remain, the driver builds against a stock OpenShell release and `.upstream/OpenShell-native` goes away.

Until then, anyone adopting this driver is on a fork of OpenShell and must rebuild the gateway for every driver release.
