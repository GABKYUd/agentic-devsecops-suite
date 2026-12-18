# Optional host-enforced analysis boundary (Linux)

## Scope

New users can keep using the knowledge server, guidance and local regression tests with no container runtime. The optional [sandbox launcher](../sandbox/runner.mjs) performs one deliberately narrow operation: hash and count explicitly supplied synthetic or approved non-sensitive text. It does not execute project code, launch a scanner, access a target, dispatch arbitrary MCP tools, accept a path, run a shell or modify tracked files. It is intentionally not wired to the MCP plan tool.

This reference illustrates an enforceable separation between trusted host control and untrusted data. The operator, not the model, chooses the reviewed image and authorizes the task. Never expose the Docker socket, launcher or unrestricted terminal to the agent.

## Native controls and limits

The [fixed worker](../sandbox/worker.cjs) consumes bounded JSON over stdin and returns constrained data. The launcher requires a locally available immutable image ID and a reviewed image without inherited volumes. It explicitly targets the local Docker Unix socket and clears inherited Docker/Node configuration. No registry pull, host bind mounts, secret injection, published ports or network connection are requested. The [image recipe generator](../tools/render-sandbox-dockerfile.mjs) requires an explicit official Node digest and disables inherited healthchecks for the one-shot worker. There is no unpinned default Dockerfile.

| Control | Configured by launcher | Native check in worker |
|---|---|---|
| Network/IPC | Separate namespaces, no network, no shared IPC | Loopback interface only; no Docker socket |
| Filesystem | Read-only root, bounded non-executable temporary filesystem | Root mount reported read-only |
| Privilege | Numeric unprivileged user, dropped capabilities, no new privileges, default seccomp | UID/GID, capability sets, no-new-privileges and seccomp filter |
| Resources | 128 MiB RAM, no swap, half CPU, 32 processes, descriptor/core limits | cgroup v2 memory, swap, CPU and process limits |
| Execution | Fixed entrypoint and worker, no shell, input/output bounds, timeout, unique container and cleanup | Typed task and exact output checks; worker rejects analysis if runtime probe fails |

The controls use established [Docker container flags](https://docs.docker.com/engine/containers/run/), [none network](https://docs.docker.com/engine/network/drivers/none), [seccomp](https://docs.docker.com/engine/security/seccomp) and [resource limits](https://docs.docker.com/engine/containers/resource_constraints/). A configured flag is not proof that the host enforced it. Runtime verification is not a full container-escape test or a security certification. The host kernel, daemon, image and operator are trusted; stronger hostile-code isolation requires a separately reviewed VM/microVM and policy. Never use this launcher for arbitrary project code.

## Operator-only native verification

Prerequisites: controlled Linux lab with cgroup v2, trusted Docker daemon, standard seccomp enabled and an independently reviewed, locally preloaded Node 22+ slim base image pinned by digest. Docker daemon access is highly privileged. Do not grant it to the agent. Review the repository worker and recipe generator before building; stay offline once the verified base is available.

Example (replace the digest placeholder with your verified local base image reference; do not use a moving tag):

```bash
BASE_IMAGE='docker.io/library/node@sha256:REPLACE_WITH_INDEPENDENTLY_VERIFIED_DIGEST'
set -o pipefail
docker image inspect "$BASE_IMAGE" && \
  node tools/render-sandbox-dockerfile.mjs --base "$BASE_IMAGE" | \
  docker build --network=none --pull=false -f - -t agentic-review-worker:local sandbox
docker image inspect --format '{{.Id}}' agentic-review-worker:local
# Use the exact reviewed image ID printed above, not the tag:
npm run verify:sandbox -- --image-id sha256:REPLACE_WITH_REVIEWED_LOCAL_IMAGE_ID
```

Only proceed when the initial inspect confirms the base is already local; builds may otherwise attempt base resolution, so the operator must enforce offline build network access. Provision the digest independently; no image or digest is asserted by this documentation. No install or build runs by default.

The native command checks isolation and a positive hash fixture; a missing daemon, image, cgroup limit or worker claim fails closed with nonzero status. The launcher will not substitute host execution. It checks runtime state before analysis and the worker rechecks its own isolation before processing text. A timed-out client triggers a best-effort forced cleanup of its unique container name; if cleanup is unconfirmed, stop further work and independently inspect the daemon.

`npm test` checks the sandbox argument contract, fixed worker behavior and fail-closed outcomes without running Docker. Do not label these tests native isolation verification. The separate GitHub Actions Linux native job provisions an official Node 22.24.0 amd64 [image manifest](https://hub.docker.com/layers/library/node/22.24.0/images/sha256-7d44e1134e45410e9d513b5b0ca605e0d5b2140eee40fcf77e85f3dded87e4ce), builds with no build network, and runs the same native checks. The job is configured, not proof of successful execution; inspect its actual result for the exact commit. The base is a disposable lab input, not evidence of a vulnerability-free or approved production image. Independently review and run the native command before deployment.

## Further integration

The reference sandbox accepts only reviewed data analysis. Execution of project tests/scanners or generated code requires a distinct runner, separately signed operation-specific authority, independently enforced sandbox and explicit engagement scope. Neither a JWT nor a validation-plan receipt authorizes execution. See [execution boundaries](execution-boundaries.md) and [integration verification](integration-verification.md).
