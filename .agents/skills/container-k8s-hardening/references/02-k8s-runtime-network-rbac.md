# L4–L7: Kubernetes Runtime, Network, Identity, Secrets & Admission Hardening

> Scope: Pod/runtime (L4), Cluster/control plane (L5), Network/IAM/Secrets (L6), Policy-as-code (L7).
> Version baseline: Kubernetes 1.30–1.32, Gateway API v1.2, Kyverno v1.13+ (`ValidatingPolicy`).

## 1. L4 — Pod & Container Runtime SecurityContext
Every workload namespace MUST enforce Pod Security Admission `restricted` (`pod-security.kubernetes.io/enforce: restricted`).
Baseline pod + container spec:
```yaml
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: ghcr.io/org/app@sha256:<64-hex-digest>
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests: { cpu: "100m", memory: "128Mi" }
        limits: { cpu: "500m", memory: "512Mi" }
      volumeMounts:
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: tmp
      emptyDir: { sizeLimit: "64Mi" }
```
Never allow `privileged: true`, `hostPID: true`, `hostIPC: true`, `hostNetwork: true`, or `hostPath` mounts (`/var/run/docker.sock`, `/etc`, `/proc`) on workload pods.

## 2. L5 — Cluster & Control Plane Hardening
- **API Server**: `--anonymous-auth=false`, `--authorization-mode=Node,RBAC`, Audit Logging enabled (`--audit-log-path`, `--audit-policy-file`) and shipped off-cluster.
- **etcd**: Encryption at rest using **KMS v2** (`EncryptionConfiguration` with `kms` provider, `apiVersion: apiserver.config.k8s.io/v1`); client-cert auth (`--client-cert-auth=true`); tested backup & restore drill.
- **Kubelet**: `--anonymous-auth=false`, `--authorization-mode=Webhook`, `--protect-kernel-defaults=true`, `--read-only-port=0`.
- **Deprecated / retired ingress**: Migrate away from retired `ingress-nginx` to **Gateway API** (`GatewayClass`, `Gateway`, `HTTPRoute`) with Envoy Gateway, Cilium, or cloud-managed Gateway controllers.

## 3. L6 — NetworkPolicy, Identity (RBAC) & Secrets
- **Default-Deny NetworkPolicy + DNS allow**:
  ```yaml
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata:
    name: default-deny-all
  spec:
    podSelector: {}
    policyTypes: ["Ingress", "Egress"]
  ---
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata:
    name: allow-dns-egress
  spec:
    podSelector: {}
    policyTypes: ["Egress"]
    egress:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: kube-system
            podSelector:
              matchLabels:
                k8s-app: kube-dns
        ports:
          - protocol: UDP
            port: 53
          - protocol: TCP
            port: 53
  ```
- **Block Cloud IMDS (`169.254.169.254/32`)**: Explicitly exclude `169.254.169.254/32` in egress policies (or via CiliumNetworkPolicy / cloud metadata concealment) to prevent SSRF -> IAM credential theft (MITRE ATT&CK T1552.005).
- **RBAC Least Privilege**:
  - Never bind `cluster-admin` or `system:masters` to workloads or regular users.
  - Ban wildcards (`*`) in `verbs`, `resources`, and `apiGroups`.
  - Restrict `escalate`, `bind`, `impersonate`, `pods/exec`, `pods/portforward`, and `secrets` `list`/`watch` to break-glass or tightly scoped controllers.
- **Secrets**: Never store plaintext Secrets in Git. Use External Secrets Operator (ESO) or Secrets Store CSI Driver backed by KMS/Vault/Cloud Secrets Manager; rotate credentials on a schedule.

## 4. L7 — Admission & Policy-as-Code
- **Kubernetes Native CEL (`ValidatingAdmissionPolicy`)** and **Kyverno `ValidatingPolicy`** (prefer modern `ValidatingPolicy` over deprecated `ClusterPolicy` where supported):
  - Require digest-pinned images (`@sha256:`).
  - Verify Cosign/Sigstore signatures (`verifyImages` / Sigstore policy-controller) before scheduling.
  - Enforce PSA `restricted` baseline and reject `hostPath` / `hostNetwork` / `privileged`.
  - Roll out in `Audit` / `Warn` mode first, measure violations, then switch to `Enforce` (`Fail`).
