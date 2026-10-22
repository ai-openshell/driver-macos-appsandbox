<!-- rumdl-disable MD013 -->

# Contributing to the OpenShell App Sandbox driver

This repository builds an out-of-tree OpenShell compute driver for macOS. It depends on the OpenShell commit pinned in `UPSTREAM_REVISION`, kept as a verified pristine snapshot. Native-only supervisor additions are tracked in `patches/OpenShell` and applied reproducibly to a separate dependency tree. See the [parity matrix](docs/parity.md) for remaining upstream contract gaps.

## Before you open a change

- Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in issues or pull requests.
- Open an issue first for a large change, a new dependency, a change to the pinned macOS build, or a change to the sandbox profile and entitlements.
- You must understand and be able to explain every change you submit, including code an agent wrote for you.

## Build and test

Follow the build steps in the [README](README.md). Run the tests that need no root, installed helper or network access with:

```bash
./scripts/test.sh --local-repo /path/to/OpenShell
```

Before you push, also run:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

CI runs the same checks on a macOS arm64 runner. Installer, LaunchDaemon and live sandbox checks need root and a qualified macOS build, so describe how you ran them in the pull request.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `<type>(<scope>): <description>`, with the types `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci` and `perf`.

### DCO

Every commit must include a `Signed-off-by` line. It certifies that you have the right to submit the work under the project license. The project uses version 1.1 of the [Developer Certificate of Origin](https://developercertificate.org/):

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

Add the line with `git commit -s`:

```bash
git commit -s -m "fix(helper): name the rejected field"
```

DCO sign-off is separate from cryptographic commit signing.
