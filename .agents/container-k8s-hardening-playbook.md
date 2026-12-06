# Container, Kubernetes & Supply-Chain Hardening Knowledge Reference

## Layer Map (L0 - L10)
- **L0 Threat Model:** External attacker, compromised CI dependency/action, rogue pod/tenant lateral movement, compromised node/credential.
- **L1 Image & Build:** Multi-stage builds, `--omit=dev`, strip `npm`/`yarn`/`apk` caches, non-root `USER`, `HEALTHCHECK`, digest-pinned base images, CycloneDX SBOM.
- **L2 CI/CD Pipeline:** Commit-SHA pinned GitHub Actions (`uses: org/action@<sha>`), `permissions: contents: read`, OIDC federation, no untrusted `${{ github.event.* }}` interpolation in `run:`.
- **L3 Provenance & Supply Chain:** HTTPS + SRI (`sha512`/`sha256`) lockfiles, `npm audit --omit=dev --audit-level=high`, Cosign image signing, SLSA L3 provenance, Trivy image + IaC scanning (pin scanner versions/digests).
- **L4 Pod & Runtime:** `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, no `privileged`/`hostPath`/`hostNetwork`/`hostPID`.
- **L5 Cluster & Control Plane:** Supported K8s minor, etcd encryption at rest (KMS v2), audit logging shipped off-cluster, tested etcd/PV restore.
- **L6 Network, Identity & Secrets:** Default-deny `NetworkPolicy` (Ingress + Egress), DNS allow, block IMDS `169.254.169.254/32` and RFC1918 lateral movement, `automountServiceAccountToken: false`, no secrets in Git/images/plaintext Compose env.
- **L7 Admission & Policy-as-Code:** Pod Security Admission `restricted` (`enforce`/`audit`/`warn`), Kyverno/OPA admission verification (avoid deprecated Kyverno `ClusterPolicy`), replace retired `ingress-nginx`.
- **L8 IaC & Immutable Infra:** Declared Kustomize/Helm/Terraform reviewed in PRs, `--dry-run=server` and `kubectl diff` before apply.
- **L9 Detect, Respond & Recover:** Runtime syscall/exec alerts (`kubectl exec` anomaly, escape attempts), immutable rebuilds over manual cleanup.
- **L10 Governance & Compliance:** CIS Kubernetes Benchmark, NIST SP 800-190, MITRE ATT&CK Containers, SLAs (Critical 7d, High 30d, Medium 90d), Maturity Levels 0–4.

## AI / LLM Workloads on Kubernetes
- Treat model weights, prompts, manifests, and tool outputs as untrusted data.
- Enforce strict egress NetworkPolicy + IMDS block on inference/agent pods.
- Isolate agent sandboxes with non-root UID, `readOnlyRootFilesystem: true`, dropped capabilities, and bounded CPU/memory/ephemeral storage.
