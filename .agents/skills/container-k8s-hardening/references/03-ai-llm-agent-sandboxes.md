# AI/LLM, GPU Inference & Agent Sandbox Hardening on Kubernetes

> Scope: Model serving (vLLM/Triton/TGI), GPU nodes, MCP/tool-calling agent sandboxes, and untrusted prompt/code execution workloads.

## 1. Threat Model Specific to AI/LLM Workloads
1. **Prompt Injection -> Tool/Code Execution**: Agent pods executing user-controlled code, shell commands, or browser/HTTP fetches can be tricked into probing cluster internals (`10.96.0.1`, `169.254.169.254`, internal services) or escaping weak containers.
2. **Model Weight & Artifact Poisoning**: Loading pickled/unsafe checkpoints (`pickle`, `.pt` without `weights_only=True`) leads to arbitrary code execution on model load (MITRE ATT&CK T1195 / T1059).
3. **GPU / Driver Escape Surface**: Exposing `/dev/nvidia*` or host `nvidia-container-toolkit` bugs without strong kernel isolation increases escape blast radius.
4. **Data / Tenant Leakage**: Shared KV caches, `/tmp` volumes, or multi-tenant vector stores leaking PII or proprietary prompts across tenants.

## 2. Hardening Controls for Agent & Code-Execution Sandboxes
- **Stronger Runtime Isolation**: Set `runtimeClassName: gvisor` (or `kata-containers` / Firecracker microVM) on any pod that executes LLM-generated code, untrusted files, or dynamic web/tool calls.
- **Zero Kubernetes API Access**: `automountServiceAccountToken: false` is mandatory; block `kubernetes.default.svc` (`10.96.0.1:443`) in egress NetworkPolicy.
- **Strict Egress & IMDS Isolation**:
  - Deny all egress by default; allow only explicit allowlisted domains/IPs (via Cilium FQDN policy or egress proxy).
  - Explicitly block RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and link-local (`169.254.0.0/16`) from agent sandboxes so SSRF cannot pivot to internal services or cloud metadata.
- **Ephemeral & Bounded Storage**: `readOnlyRootFilesystem: true`, bounded `emptyDir` (`sizeLimit`) for scratch, strict CPU/memory/ephemeral-storage limits, and `activeDeadlineSeconds` to kill runaway executions.

## 3. Hardening Controls for Model Serving & GPU Nodes
- **Safe Serialization**: Prefer `safetensors` over `pickle`/legacy `.bin`/`.pt`; verify SHA-256 checksums and Cosign signatures on model artifacts before mounting.
- **Dedicated Node Pools & Taints**: Isolate GPU inference nodes with taints (`nvidia.com/gpu=true:NoSchedule`) and dedicated namespaces; do not co-locate untrusted agent sandboxes on control-plane or general-purpose app nodes.
- **Model Registry & Egress Control**: Mirror approved Hugging Face / internal model artifacts into an internal registry/bucket so inference pods do not need open internet egress at runtime.
- **API Gateway & Auth**: Put inference endpoints behind authenticated gateways with rate limits, token/request quotas, and structured audit logging (redacting sensitive PII/prompts per compliance policy).

## 4. Verification Checklist
- [ ] `kubectl get pod -o jsonpath='{.spec.runtimeClassName}'` returns `gvisor` or `kata` for agent execution pods.
- [ ] `automountServiceAccountToken` is `false` and `/var/run/secrets/kubernetes.io/serviceaccount` is absent inside the pod.
- [ ] Egress test to `http://169.254.169.254/latest/meta-data/` and `https://kubernetes.default.svc` fails/times out.
- [ ] Model artifacts use `safetensors` with verified digest/signature.
