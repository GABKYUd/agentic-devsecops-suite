#!/usr/bin/env node
/**
 * Live Kubernetes Admission, PSA Restricted, NetworkPolicy & RBAC Level 3.0 Verifier
 * Safety Guardrail: ONLY runs live admission mutations against local lab kube contexts
 * (kind-*, minikube, k3d-*, docker-desktop, rancher-desktop). Refuses cloud/prod contexts.
 *
 * Proves live against a real kube-apiserver:
 *   1. Native CEL ValidatingAdmissionPolicy + Binding applied and active.
 *   2. Namespace enforced with Pod Security Admission (restricted).
 *   3. RED: Privileged pod, hostNetwork pod, unpinned :latest pod, unhardened Deployment,
 *      and retired ingress-nginx Ingress are ALL DENIED by kube-apiserver at admission.
 *   4. GREEN: Digest-pinned, non-root, drop-ALL, readOnlyRootFilesystem, seccomp RuntimeDefault
 *      Deployment + default-deny NetworkPolicy + least-privilege RBAC are ACCEPTED.
 *   5. RBAC Impersonation (`kubectl auth can-i`) proves workload SA can read its scoped ConfigMap
 *      but CANNOT list Secrets or create Pods cluster-wide.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const VAP_FILE = path.resolve(__dirname, '..', 'assets', 'policies', 'validating-admission-policy.yaml');
const LAB_CONTEXT_RE = /^(?:kind-|minikube$|k3d-|docker-desktop$|rancher-desktop$)/i;

function kubectl(args, { input = null, context = null, timeout = 25000 } = {}) {
  const fullArgs = context ? ['--context', context, ...args] : args;
  return spawnSync('kubectl', fullArgs, {
    encoding: 'utf8',
    input: input ?? undefined,
    timeout,
    shell: false,
    maxBuffer: 10 * 1024 * 1024
  });
}

function selectLabContext() {
  const ctxList = kubectl(['config', 'get-contexts', '-o', 'name'], { timeout: 8000 });
  if (ctxList.status !== 0) return { context: null, error: 'kubectl unavailable or no kubeconfig' };
  const contexts = (ctxList.stdout || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const preferred = contexts.find(c => c === 'kind-devsecops-l3-lab') || contexts.find(c => LAB_CONTEXT_RE.test(c));
  if (!preferred) {
    const curr = kubectl(['config', 'current-context'], { timeout: 5000 });
    return { context: null, error: `Refusing non-lab kube context (${(curr.stdout || 'none').trim()}); only kind/minikube/k3d/docker-desktop allowed` };
  }
  const info = kubectl(['cluster-info', '--request-timeout=5s'], { context: preferred, timeout: 10000 });
  if (info.status !== 0) return { context: null, error: `Lab context ${preferred} unreachable` };
  return { context: preferred, error: null };
}

export function verifyK8sLive() {
  const report = {
    tool: 'verify-k8s-live.mjs',
    version: '1.0.0',
    timestamp_utc: new Date().toISOString(),
    context: null,
    server_version: null,
    checks: {
      lab_cluster_reachable: false,
      vap_policy_applied: false,
      red_privileged_pod_denied: false,
      red_host_network_pod_denied: false,
      red_unpinned_image_pod_denied: false,
      red_unhardened_deployment_denied: false,
      red_retired_ingress_nginx_denied: false,
      green_hardened_deployment_accepted: false,
      green_network_policy_applied: false,
      rbac_least_privilege_verified: false
    },
    details: {},
    level3_verified: false
  };

  const sel = selectLabContext();
  if (!sel.context) {
    report.details.skipped_reason = sel.error;
    return report;
  }
  const ctx = sel.context;
  report.context = ctx;
  report.checks.lab_cluster_reachable = true;

  const ver = kubectl(['version', '-o', 'json'], { context: ctx, timeout: 10000 });
  if (ver.status === 0 && ver.stdout) {
    try {
      const vj = JSON.parse(ver.stdout);
      report.server_version = vj.serverVersion?.gitVersion || null;
    } catch {}
  }

  const ns = 'devsecops-l3-verify';
  const cleanup = () => {
    kubectl(['delete', 'namespace', ns, '--ignore-not-found=true', '--wait=false'], { context: ctx, timeout: 15000 });
  };

  try {
    // 1. Apply native CEL ValidatingAdmissionPolicy + Binding
    const vapApply = kubectl(['apply', '-f', VAP_FILE], { context: ctx });
    report.checks.vap_policy_applied = vapApply.status === 0;
    if (vapApply.status !== 0) {
      report.details.vap_error = (vapApply.stderr || vapApply.stdout || '').slice(0, 300);
      return report;
    }

    // Wait briefly so kube-apiserver compiles & indexes the new CEL VAP binding
    const waitUntil = Date.now() + 1500;
    while (Date.now() < waitUntil) { /* short synchronous settle for CEL policy cache */ }

    // 2. Create disposable PSA-restricted namespace + least-privilege SA/Role/RoleBinding + NetworkPolicy
    const baselineYaml = `
apiVersion: v1
kind: Namespace
metadata:
  name: ${ns}
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: app-workload
  namespace: ${ns}
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-config-reader
  namespace: ${ns}
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["app-public-config"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-config-reader-binding
  namespace: ${ns}
subjects:
  - kind: ServiceAccount
    name: app-workload
    namespace: ${ns}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: app-config-reader
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: ${ns}
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-and-block-imds
  namespace: ${ns}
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
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
              - 10.0.0.0/8
              - 172.16.0.0/12
              - 192.168.0.0/16
      ports:
        - protocol: TCP
          port: 443
`;
    const baseApply = kubectl(['apply', '-f', '-'], { context: ctx, input: baselineYaml });
    report.checks.green_network_policy_applied = baseApply.status === 0;
    if (baseApply.status !== 0) {
      report.details.baseline_error = (baseApply.stderr || baseApply.stdout || '').slice(0, 300);
    }

    // 3. RED PROOFS (must ALL be denied by live kube-apiserver server-side admission)
    const redCases = [
      {
        key: 'red_privileged_pod_denied',
        yaml: `
apiVersion: v1
kind: Pod
metadata:
  name: red-privileged
  namespace: ${ns}
spec:
  containers:
    - name: bad
      image: nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      securityContext:
        privileged: true
`
      },
      {
        key: 'red_host_network_pod_denied',
        yaml: `
apiVersion: v1
kind: Pod
metadata:
  name: red-hostnet
  namespace: ${ns}
spec:
  hostNetwork: true
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: bad
      image: nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
`
      },
      {
        key: 'red_unpinned_image_pod_denied',
        yaml: `
apiVersion: v1
kind: Pod
metadata:
  name: red-unpinned
  namespace: ${ns}
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: bad
      image: nginx:latest
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
`
      },
      {
        key: 'red_unhardened_deployment_denied',
        yaml: `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: red-deploy
  namespace: ${ns}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: red-deploy
  template:
    metadata:
      labels:
        app: red-deploy
    spec:
      containers:
        - name: bad
          image: node:22-alpine
          securityContext:
            allowPrivilegeEscalation: true
`
      },
      {
        key: 'red_retired_ingress_nginx_denied',
        yaml: `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: red-legacy-nginx
  namespace: ${ns}
spec:
  ingressClassName: nginx
  rules:
    - host: api.example.internal
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web-api
                port:
                  number: 8080
`
      }
    ];

    report.details.red_rejections = {};
    for (const rc of redCases) {
      const res = kubectl(['apply', '--dry-run=server', '-f', '-'], { context: ctx, input: rc.yaml });
      const msg = (res.stderr || res.stdout || '').trim();
      const denied = res.status !== 0 && /denied|forbidden|violates PodSecurity|K8S-L/i.test(msg);
      report.checks[rc.key] = denied;
      report.details.red_rejections[rc.key] = msg.split(/\r?\n/)[0].slice(0, 180);
    }

    // 4. GREEN PROOF: Fully hardened Deployment MUST be accepted by live kube-apiserver
    const greenDeployment = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: green-hardened-api
  namespace: ${ns}
spec:
  replicas: 0
  selector:
    matchLabels:
      app: green-hardened-api
  template:
    metadata:
      labels:
        app: green-hardened-api
    spec:
      serviceAccountName: app-workload
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: api
          image: ghcr.io/example-org/web-api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: "50m"
              memory: "64Mi"
            limits:
              cpu: "200m"
              memory: "128Mi"
`;
    const greenRes = kubectl(['apply', '--dry-run=server', '-f', '-'], { context: ctx, input: greenDeployment });
    report.checks.green_hardened_deployment_accepted = greenRes.status === 0;
    report.details.green_deployment = (greenRes.stdout || greenRes.stderr || '').trim().slice(0, 160);

    // 5. RBAC Least-Privilege Impersonation Proofs (`kubectl auth can-i`)
    const sa = `system:serviceaccount:${ns}:app-workload`;
    const canReadCfg = kubectl(['auth', 'can-i', 'get', 'configmaps/app-public-config', '-n', ns, `--as=${sa}`], { context: ctx });
    const canListSecrets = kubectl(['auth', 'can-i', 'list', 'secrets', '-n', ns, `--as=${sa}`], { context: ctx });
    const canCreatePodsAll = kubectl(['auth', 'can-i', 'create', 'pods', '--all-namespaces', `--as=${sa}`], { context: ctx });
    const readCfgYes = (canReadCfg.stdout || '').trim() === 'yes';
    const secretsNo = (canListSecrets.stdout || '').trim() === 'no';
    const podsAllNo = (canCreatePodsAll.stdout || '').trim() === 'no';
    report.checks.rbac_least_privilege_verified = readCfgYes && secretsNo && podsAllNo;
    report.details.rbac = {
      get_scoped_configmap: (canReadCfg.stdout || '').trim(),
      list_secrets: (canListSecrets.stdout || '').trim(),
      create_pods_clusterwide: (canCreatePodsAll.stdout || '').trim()
    };
  } finally {
    cleanup();
  }

  report.level3_verified = Object.values(report.checks).every(Boolean);
  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const format = process.argv.includes('--json') ? 'json' : 'text';
  const res = verifyK8sLive();
  if (format === 'json') {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`=== LIVE KUBERNETES L3 ADMISSION & RBAC VERIFICATION (${res.timestamp_utc}) ===`);
    console.log(`Context: ${res.context} | Server: ${res.server_version}`);
    for (const [k, v] of Object.entries(res.checks)) {
      console.log(`  [${v ? 'PASS' : 'FAIL'}] ${k}`);
    }
    console.log(`Result: level3_verified=${res.level3_verified}`);
  }
  process.exit(res.level3_verified ? 0 : 1);
}
