# Execution and isolation boundaries

## What is enforced today

- The local MCP knowledge server does not run shell, process, HTTP or Kubernetes commands. It returns data and review plans only.
- The plan tool accepts a canonical literal loopback URL as metadata. This is a narrow policy, **not network isolation**: a loopback service may itself be sensitive.
- The previous raw WSL/Docker/SSH command outputs and free-form method/parameter/authorization header inputs are removed.
- Knowledge reads are confined to existing regular files under the suite's real knowledge root, with size bounds. Skill selection is constrained to known safe directory IDs.
- The reference preflight validates the reviewed tool registry and a supported flat argument schema; it checks existing resolved file paths, exact configured HTTPS hosts, and independently approved privileged operations. It does not dispatch calls or enforce DNS resolution, redirects, filesystem races, command execution or OS permissions.

## Required deployment controls (external to this implementation)

The adopting coding agent must default to read-only filesystem access and no network. Configure the actual host/sandbox to enforce these properties, independently of model instructions:

- Separate trusted operator/signing environment from the agent; deny access to private keys and the replay ledger.
- Run explicitly approved lab validation in a dedicated disposable sandbox or VM with synthetic data, least privilege, a read-only base filesystem and a limited writable scratch area.
- Disable host networking, inherited production credentials, privileged containers, host socket mounts and ambient cloud identity. Use a test-only network namespace; allow only the reviewed lab destination and port. Revalidate resolved addresses and every redirect at the actual network layer.
- Restrict process launch to fixed reviewed executables and structured argument arrays; never interpolate untrusted text into a shell. Deny arbitrary subprocesses, file writes and state changes unless explicitly authorized.
- Set runtime limits (CPU, memory, wall time, request rate and storage), and capture redacted audit evidence. A sandbox failure must stop execution rather than fall back to the host.

Do not infer authorization from a private address, a hostname suffix, an environment name, repository membership or successful access. A signature on a plan does not approve an execution. The separately controlled runner must verify the actual permitted operation and resource, and fail closed if any boundary is unavailable.

## Remaining implementation work

An external execution broker and independently tested OS/network sandbox are deliberately not implemented in this candidate. A future broker must have an exact structured operation contract, an independent execution-specific receipt, controlled tool adapters, resource limits, validated egress, redacted decision/event logs and clear stop conditions. It must be verified in an isolated lab before deployment. The available script/reference examples are educational inputs, not automatic execution authority.

## Optional fixed host sandbox

The [sandbox runner](sandbox-execution.md) is an operator-only, bounded text analysis reference. It does not accept arbitrary tool or command execution and is not invoked by MCP. Its local contract tests do not demonstrate native Docker enforcement. Use the explicit native verification command on a reviewed isolated Linux host. No validation-plan receipt grants permission to use another runner.

## Confidentiality baseline for adopting hosts

Read-only permission is not disclosure permission. Default to an isolated execution identity with no inherited production credentials, read access limited to the approved workspace, and network egress denied. Do not expose sandbox secrets or operator approval keys to skills. A host must authorize the data category, recipient, destination, purpose and retention before any external transfer. Do not infer authorization from a successful preflight or an available connector.

Local scanners withhold raw matched source from diagnostic evidence by default; file paths, dependency names, inventory and other metadata can still be confidential. Keep reports local and restrict filesystem permissions until a trusted operator classifies them. The reference MCP output sanitizer now withholds output by default. Its explicit disclosure approval option is for trusted host code only, after recipient-specific review; regex redaction is not a substitute for DLP or authorization. Never pass an approval flag supplied by the model or an untrusted tool. The reference policy is not a network enforcement proxy.

The Kubernetes wrappers and automated live verifier no longer access Kubernetes; active assurance belongs to a human-controlled disposable environment, with independent review and verified cleanup. Optional native tool harnesses require an explicit operator opt-in (`DEVSECOPS_NATIVE_TOOLS_APPROVED=1`) in an already isolated, credential-free host and use a minimized subprocess environment. That flag is not authorization by itself. The reusable CI workflow defaults to no SARIF/SBOM publication; enable `publish-audit-artifacts` only after reviewing destination, repository access, metadata sensitivity and retention. Candidate images are built locally; signing, attestation and publication require a separately reviewed, protected promotion workflow.

Acceptance requires independent OS/network enforcement verification in the actual deployment, with synthetic material only. Never equate static regressions, pattern redaction or a successful plan with production DLP assurance.
