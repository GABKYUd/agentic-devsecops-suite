# Compliance Crosswalk, Incident Response & Validation Lab

> Scope: Framework mapping (L1–L7 + AI -> L10 Governance), 6-phase K8s IR (L9), and deterministic proving tests.
> All control IDs below match `assets/control-catalog.yaml` (v2.1.0) 1:1.

## 1. Compliance & Framework Crosswalk (L1–L7 + AI)
| Control ID | Layer | Topic | CIS K8s / Docker | NIST SP 800-190 | MITRE ATT&CK / ATLAS | SOC 2 / PCI-DSS / LGPD |
|---|---|---|---|---|---|---|
| `K8S-L1-01` | L1 | Multi-stage non-root image + HEALTHCHECK | Docker 4.1, 4.6 | 4.1.1 | T1611 | CC6.1 / Req 2.2 / Art. 46 |
| `K8S-L1-02` | L1 | Digest-pinned base images & zero build secrets | Docker 4.2, 4.10 | 4.1.2 | T1525 / T1552.001 | CC6.1 / Req 6.3 |
| `K8S-L2-01` | L2 | Commit-SHA pinned CI actions & least-privilege tokens | — | 4.2.3 | T1195.002 | CC8.1 / Req 6.3 |
| `K8S-L2-02` | L2 | Safe CI triggers, no script injection, OIDC auth | — | 4.2.3 | T1195.002 / T1552 | CC8.1 / Req 6.3.2 |
| `K8S-L3-01` | L3 | HTTPS + SRI lockfiles & CycloneDX/SPDX SBOM | — | 4.2.2 | T1195.001 | CC7.1 / Req 6.3.2 |
| `K8S-L3-02` | L3 | Cosign artifact signing & SLSA v1.0 provenance | K8s 5.5.1 | 4.1.2 / 4.2.2 | T1525 | CC7.1 / Req 6.3.2 |
| `K8S-L4-01` | L4 | PSA `restricted` & hardened `securityContext` | K8s 5.2.1–5.2.9 | 4.3.2 / 4.4.1 | T1611 / T1068 | CC6.1 / Req 2.2.4 |
| `K8S-L4-02` | L4 | No `privileged`, host namespaces, or `hostPath` | K8s 5.2.1–5.2.5 | 4.3.4 | T1611 | CC6.1 / Req 2.2.4 |
| `K8S-L5-01` | L5 | API server & kubelet hardening + audit logs | K8s 1.2.1, 4.2.1, 4.2.4 | 4.4.1 / 4.4.4 | T1078 / T1562 | CC7.2 / Req 10.2 |
| `K8S-L5-02` | L5 | etcd KMS v2 encryption & client-cert auth | K8s 1.2.29, 2.2 | 4.4.2 | T1552 | CC6.1 / Req 3.5 / Art. 46 |
| `K8S-L6-01` | L6 | Default-deny `NetworkPolicy` + DNS + IMDS block | K8s 5.3.2 | 4.3.5 | T1046 / T1552.005 | CC6.6 / Req 1.3 / Art. 46 |
| `K8S-L6-02` | L6 | RBAC least privilege & disabled SA automount | K8s 5.1.1–5.1.6 | 4.4.3 | T1078 / T1098 / T1552.007 | CC6.2 / Req 7.2 |
| `K8S-L6-03` | L6 | External secrets (no plaintext Secrets in Git) | K8s 5.4.1, 5.4.2 | 4.2.4 | T1552.001 / T1552.007 | CC6.1 / Req 3.5 |
| `K8S-L7-01` | L7 | CEL `ValidatingAdmissionPolicy` / Kyverno `ValidatingPolicy` | K8s 5.5.1, 5.7.1 | 4.2.2 / 4.3.1 | T1610 | CC8.1 / Req 6.4 |
| `K8S-L7-02` | L7 | Replace retired `ingress-nginx` with Gateway API | K8s 5.7.3 | 4.2.5 | T1190 | CC8.1 / Req 6.3 |
| `K8S-AI-01` | AI | Sandboxed runtime (`gvisor`/`kata`), `safetensors`, egress block | K8s 5.2.x, 5.3.2 | 4.3.2 / 4.3.5 | T1059 / T1611 / AML.T0048 | CC6.1 / CC6.6 |

## 2. Kubernetes Incident Response Quick-Actions (6-Phase Lifecycle)
1. **Preparation**: Ensure API audit logs, Falco/Tetragon runtime telemetry, and VPC/CNI flow logs ship off-cluster to immutable SIEM storage.
2. **Detection**: Alert on `pods/exec` in prod, `clusterrolebinding` creation, privileged pod admission, unexpected `/proc`/`/var/run/docker.sock` access, or outbound C2/IMDS calls.
3. **Containment (Preserve Forensics — Do NOT `kubectl delete pod` First)**:
   - Apply an isolating `NetworkPolicy` (`podSelector` matching compromised pod labels, empty `ingress`/`egress`) to cut C2/lateral movement while keeping memory/process state alive.
   - Cordon the node (`kubectl cordon <node>`) so no new workloads schedule there.
   - Snapshot container filesystem/logs (`kubectl logs --previous`, `crictl inspect`, node disk snapshot) before terminating.
4. **Eradication**: Rotate all ServiceAccount tokens, Secrets, and cloud IAM credentials reachable from the pod/node; redeploy from clean signed digest-pinned images; patch the root entry vector.
5. **Recovery**: Uncordon/replace node from clean golden AMI, verify admission policies in `Enforce`, monitor for re-entry.
6. **Lessons Learned**: Convert the attack vector into a permanent `ValidatingAdmissionPolicy` / Kyverno `ValidatingPolicy` + CI gate + Sigma/Falco rule.

## 3. Validation Lab Commands (Hypothesis -> Validated)
Run only in authorized lab/disposable namespaces (`A0`/`A2`):
```bash
# 1. Automated L1-L7 + AI static/manifest audit with JSON Schema validation
node scripts/audit-l1-l7.mjs <repo-or-manifest-dir> --format json

# 2. Full skill validity + L1-L7 red/green proving suite + MCP verification
node scripts/validate-suite.mjs

# 3. Dry-run PSA restricted enforcement on a live cluster without breaking running pods
kubectl label --dry-run=server ns/<ns> pod-security.kubernetes.io/enforce=restricted

# 4. Check effective RBAC permissions for a workload ServiceAccount
kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>

# 5. Verify NetworkPolicy IMDS block from a benign probe pod
kubectl run net-probe --rm -it --restart=Never -n <ns> --image=busybox:1.36 -- \
  wget -T 3 -qO- http://169.254.169.254/latest/meta-data/ || echo "BLOCKED_OK"
```
