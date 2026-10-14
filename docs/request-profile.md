<!-- rumdl-disable MD013 -->

# Admitted request profile

The driver admits one request shape:

- The image is `appsandbox:offline`. No OCI image is pulled.
- An explicit command runs detached, without a TTY.
- The policy is exactly `deploy/native-policy.yaml`. Writes are allowed only under `/private` and `/dev`, mounts are denied, and there's no network. App Sandbox and file permissions restrict access further. Omitting `landlock` is accepted; requiring Linux Landlock is rejected.

The driver rejects caller-supplied environment variables, workload identity overrides, driver or platform configuration, CPU, memory and GPU requests, network policies and middleware, provider credentials, PTYs, SFTP and host loopback forwarding.

The [quick start](../README.md#5-create-a-sandbox) shows a create command that fits this profile.
