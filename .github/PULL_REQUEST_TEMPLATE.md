## Summary
<!-- 1-3 sentences: what this PR does and why -->

## Related Issue
<!-- Use Closes #NNN. A large change, a new dependency, and a change to the pinned OpenShell commit, the sandbox profile or the entitlements need an issue first; see CONTRIBUTING.md. -->

## Changes
<!-- Bullet list of key changes -->

## Testing
<!-- Report what you ran for this change and on which macOS build. Packaging checks and unit tests are not installed lifecycle evidence. -->

- [ ] `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` pass
- [ ] `./scripts/test.sh` passes
- [ ] Installed lifecycle run on a qualified Mac (if the change affects the helper, supervisor, runner, sandbox profile or install scripts)

## Checklist

- [ ] Follows [Conventional Commits](https://www.conventionalcommits.org/)
- [ ] Commits are signed off (DCO)
- [ ] Docs updated (if applicable)
