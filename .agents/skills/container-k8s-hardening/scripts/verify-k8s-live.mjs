#!/usr/bin/env node
/**
 * External Kubernetes assurance gate. The previous automatic mutation harness
 * is intentionally retired: a context name is not authorization, and applying
 * or deleting shared resources is not safe in a generic agent skill.
 *
 * Retain the API and explicit non-verification result for existing consumers.
 * A separately authorized operator-controlled disposable cluster must provide
 * independently reviewed admission, isolation, RBAC and cleanup evidence.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export function verifyK8sLive() {
  return {
    tool: 'verify-k8s-live.mjs',
    version: '2.0.0',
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
    details: { skipped_reason: 'External operator-controlled disposable Kubernetes assurance required; automatic cluster mutation and discovery disabled.' },
    level3_verified: false
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = verifyK8sLive();
  console.log(process.argv.includes('--json') ? JSON.stringify(result, null, 2) : result.details.skipped_reason);
  process.exitCode = 1; // no unearned live assurance
}
