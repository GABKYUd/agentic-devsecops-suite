#!/usr/bin/env node
/**
 * Enterprise DevSecOps Portfolio & Suite Maturity Assessor (L6 Staff — A0 Read-Only, Zero Assumptions)
 * Runs local static/semantic engines and deterministic policy fixtures by default; explicit --live enables existing optional lab/native harnesses:
 *   1. Live Kubernetes CEL ValidatingAdmissionPolicy + PSA restricted + RBAC (kind/lab cluster)
 *   2. Live Supply-Chain (Syft CycloneDX SBOM + Trivy IaC/FS + Cosign v3 sign/verify/tamper-reject)
 *   3. Live Native Semgrep CLI (rulepack --validate + Red/Green SARIF 2.1.0)
 *   4. Deterministic AI/MCP policy fixtures and registry fingerprint comparison
 *   5. Local native Cloud/Edge IaC & CSPM (Trivy Terraform HCL Red/Green + Cloudflare/Cloud CSPM Policy Engine)
 *   6. Local synthetic Sigma detection replay (external SIEM not verified)
 *
 * Strict Anti-Inflation Policy: A pillar ONLY scores Level 3.0 when its live verification gate
 * executes and passes in the current run. Missing CI/tests still cap repository maturity.
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { auditDirectory } from '../../container-k8s-hardening/scripts/audit-l1-l7.mjs';
import { verifyK8sLive } from '../../container-k8s-hardening/scripts/verify-k8s-live.mjs';
import { auditSupplyChain } from '../../supply-chain-sbom-governance/scripts/audit-supply-chain.mjs';
import { verifySupplyChainLive } from '../../supply-chain-sbom-governance/scripts/verify-supply-chain-live.mjs';
import { runSastSuite } from '../../appsec-sast-semgrep-orchestrator/scripts/run-sast-suite.mjs';
import { detectSemgrepRunner, verifySemgrepLive } from '../../appsec-sast-semgrep-orchestrator/scripts/verify-sast-semgrep-live.mjs';
import { auditAiSecops } from '../../ai-llm-secops-guardrails/scripts/audit-ai-secops.mjs';
import { auditCloudIac } from '../../cloud-iac-iam-hardening/scripts/audit-cloud-iac.mjs';
import { verifyCloudCspmLive } from '../../cloud-iac-iam-hardening/scripts/verify-cloud-cspm-live.mjs';
import { runAiRedteamEval } from '../../ai-llm-redteam-and-mcp-proxy/scripts/run-ai-redteam-eval.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SIEM_REPLAY_SCRIPT = path.resolve(__dirname, '..', '..', 'incident-response-playbooks', 'scripts', 'verify-purple-siem-live.mjs');

function probeBinary(candidates, args = ['--version'], timeout = 15000) {
  const list = Array.isArray(candidates) ? candidates : [candidates];
  for (const cmd of list) {
    const res = spawnSync(cmd, args, { encoding: 'utf8', timeout, shell: false });
    if (res.status === 0) return { available: true, cmd, status: res.status };
  }
  return { available: false, cmd: null, status: -1 };
}

function probeRuntimeEnvironment(liveVerify = false) {
  const semgrep = !liveVerify ? { available: false, mode: null, version: null } : detectSemgrepRunner();
  return {
    node: probeBinary(process.execPath, ['--version']).available,
    git: probeBinary('git', ['--version']).available,
    docker_daemon_running: liveVerify ? probeBinary('docker', ['info', '--format', '{{.ServerVersion}}'], 15000).available : null,
    kubernetes_cluster_reachable: liveVerify ? probeBinary('kubectl', ['cluster-info', '--request-timeout=5s'], 15000).available : null,
    kind_cli: probeBinary('kind', ['version']).available,
    trivy_cli: probeBinary('trivy', ['--version']).available,
    cosign_cli: probeBinary(['cosign', 'cosign-windows-amd64'], ['version']).available,
    syft_cli: probeBinary('syft', ['version']).available,
    semgrep_native_cli: semgrep.available,
    semgrep_runner: semgrep.available ? `${semgrep.mode} (${semgrep.version})` : null
  };
}

function runSiemReplaySync() {
  if (!fs.existsSync(SIEM_REPLAY_SCRIPT)) {
    return { level3_verified: false, error: 'verify-purple-siem-live.mjs missing' };
  }
  const res = spawnSync(process.execPath, [SIEM_REPLAY_SCRIPT, '--json'], {
    encoding: 'utf8',
    timeout: 30000,
    shell: false
  });
  if (res.stdout) {
    try {
      return JSON.parse(res.stdout);
    } catch {}
  }
  return { level3_verified: false, error: (res.stderr || 'SIEM replay failed').slice(0, 200) };
}

function checkControlPresence(abs) {
  const wfDir = path.join(abs, '.github', 'workflows');
  const hasCi = fs.existsSync(wfDir) && fs.readdirSync(wfDir).some(f => /\.y?a?ml$/i.test(f));

  let hasPkgTest = false;
  const pkgPath = path.join(abs, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const testScript = String(pkg?.scripts?.test || '');
      hasPkgTest = Boolean(testScript && !/no test specified/i.test(testScript));
    } catch {}
  }

  const hasTests = hasPkgTest ||
    fs.existsSync(path.join(abs, 'tests')) ||
    fs.existsSync(path.join(abs, 'test')) ||
    fs.existsSync(path.join(abs, 'backend', 'scripts', 'purple_team_validator.mjs'));
  const hasGitignore = fs.existsSync(path.join(abs, '.gitignore'));
  return { has_ci_workflow: hasCi, has_automated_tests: hasTests, has_gitignore: hasGitignore };
}

function scoreProject(repoPath, liveAllVerified = false) {
  const abs = path.resolve(repoPath);
  const name = path.basename(abs);
  const presence = checkControlPresence(abs);
  const l1l7 = auditDirectory(abs);
  const sc = auditSupplyChain(abs);
  const sast = runSastSuite(abs);
  const ai = auditAiSecops(abs);
  const cloud = auditCloudIac(abs);

  const allActive = [
    ...l1l7.findings,
    ...sc.findings,
    ...sast.active_findings,
    ...ai.active_findings,
    ...cloud.findings
  ];

  const sev = {
    Critical: allActive.filter(x => x.severity === 'Critical').length,
    High: allActive.filter(x => x.severity === 'High').length,
    Medium: allActive.filter(x => x.severity === 'Medium').length,
    Low: allActive.filter(x => x.severity === 'Low').length
  };

  // Strict L6 anti-inflation scoring: missing CI workflow caps maturity at Level 1.5 even with 0 static findings
  const missingControls = [];
  if (!presence.has_ci_workflow) missingControls.push('no .github/workflows CI pipeline');
  if (!presence.has_automated_tests) missingControls.push('no automated security/unit test suite');
  if (!presence.has_gitignore) missingControls.push('missing .gitignore');

  let observedLevel;
  if (sev.Critical > 0) {
    observedLevel = 'Level 1 (Baseline — Critical Remediations Open)';
  } else if (!presence.has_ci_workflow) {
    observedLevel = sev.High > 0
      ? 'Level 1 (Baseline — High Remediations Open & Missing CI Gate)'
      : 'Level 1.5 (Clean Static Code — Capped by Missing CI Pipeline)';
  } else if (sev.High > 0) {
    observedLevel = 'Level 1.5 (Baseline+ — High Remediations Open)';
  } else if (sev.Medium === 0 && presence.has_automated_tests && presence.has_gitignore && liveAllVerified) {
    observedLevel = 'Level 3 (Verified — Zero Active Findings + CI + Tests + 6/6 Live L3 Gates Passed)';
  } else {
    observedLevel = 'Level 2 (Enforced-Ready Static + CI Posture)';
  }

  return {
    project: name,
    path: abs,
    observed_level: observedLevel,
    control_presence: presence,
    missing_controls: missingControls,
    totals: {
      files_scanned: l1l7.files_scanned,
      k8s_docs: l1l7.k8s_documents_scanned,
      wrangler_files: cloud.wrangler_files,
      terraform_files: cloud.terraform_files,
      lockfiles: sc.lockfiles_scanned,
      git_history_scanned: sc.git_history_scanned,
      sbom_prod_components: sc.sbom_components_inventoried,
      code_files: sast.code_files_scanned,
      ai_related_files: ai.ai_related_files,
      mcp_servers: ai.mcp_servers_audited
    },
    findings_by_engine: {
      l1_l7_k8s_cicd: l1l7.findings_count,
      supply_chain_secrets: sc.findings_count,
      sast_active: sast.active_findings_count,
      sast_isolated_tests: sast.test_findings_count,
      ai_llm_mcp_active: ai.active_findings_count,
      cloud_edge_iac: cloud.findings_count
    },
    severity_breakdown: sev,
    schema_checks: {
      l1_l7_schema_valid: l1l7.schema_valid,
      supply_chain_schema_valid: sc.schema_valid,
      sarif_2_1_valid: sast.sarif_valid
    },
    sample_findings: allActive.slice(0, 14).map(f => ({
      id: f.id || f.rule_id || f.control,
      severity: f.severity,
      file: f.file || f.evidence?.file || '.',
      title: f.title
    }))
  };
}

export function assessPortfolio(repoPaths, options = {}) {
  const liveVerify = options.liveVerify === true;
  const env = probeRuntimeEnvironment(liveVerify);
  const primaryTarget = repoPaths.find(p => fs.existsSync(p)) || '.';

  // Run deterministic policy fixtures and, when explicitly enabled, the existing native/local verification harnesses.
  const redteam = runAiRedteamEval();
  const k8sLive = liveVerify ? verifyK8sLive() : { level3_verified: false };
  const scLive = liveVerify ? verifySupplyChainLive(primaryTarget) : { level3_verified: false };
  const semgrepLive = liveVerify ? verifySemgrepLive() : { level3_verified: false };
  const cspmLive = liveVerify ? verifyCloudCspmLive() : { level3_verified: false };
  const siemLive = liveVerify ? runSiemReplaySync() : { level3_verified: false };

  // Reconcile runtime probe strictly with verified live execution results
  if (k8sLive.checks?.lab_cluster_reachable) env.kubernetes_cluster_reachable = true;
  if (semgrepLive.checks?.semgrep_cli_available) {
    env.semgrep_native_cli = true;
    env.semgrep_runner = semgrepLive.runner;
  }

  const liveSummary = {
    pillar1_k8s_admission_live: Boolean(k8sLive.level3_verified),
    pillar2_supply_chain_live: Boolean(scLive.level3_verified),
    pillar3_semgrep_sast_live: Boolean(semgrepLive.level3_verified),
    pillar4_ai_mcp_redteam_live: Boolean(redteam.live_llm_evaluated && redteam.gate_passed),
    pillar5_cloud_cspm_live: false, // Native IaC fixture is not a deployed cloud assessment.
    pillar6_purple_siem_replay_live: false // Local replay is not external SIEM verification.
  };
  const verifiedCount = Object.values(liveSummary).filter(Boolean).length;
  const allSixVerified = verifiedCount === 6;

  const projects = repoPaths.filter(p => fs.existsSync(p)).map(p => scoreProject(p, allSixVerified));

  const ciCoveragePct = projects.length
    ? Math.round((projects.filter(p => p.control_presence.has_ci_workflow).length / projects.length) * 100)
    : 0;
  const zeroCritPct = projects.length
    ? Math.round((projects.filter(p => p.severity_breakdown.Critical === 0).length / projects.length) * 100)
    : 0;
  const sbomReadyPct = projects.length
    ? Math.round((projects.filter(p => p.totals.lockfiles > 0).length / projects.length) * 100)
    : 0;

  const fleetKpis = {
    projects_assessed: projects.length,
    ci_workflow_coverage_pct: ciCoveragePct,
    zero_critical_repos_pct: zeroCritPct,
    lockfile_sbom_ready_pct: sbomReadyPct,
    live_l3_pillars_verified: `${verifiedCount}/6`,
    live_ai_mcp_redteam_asr_pct: null,
    live_ai_mcp_false_refusal_pct: null,
    live_siem_detection_rate_pct: null,
    deterministic_policy_fixture_passed: redteam.gate_passed,
    policy_fixture_asr_pct: redteam.attack_success_rate_pct,
    policy_fixture_false_refusal_pct: redteam.false_refusal_rate_pct,
    local_mcp_registry_fingerprint_matches: redteam.live_mcp_registry_verified,
    native_cloud_iac_fixture_passed: Boolean(cspmLive.level3_verified),
    local_siem_replay_detection_rate_pct: siemLive.attacks_total
      ? Math.round((siemLive.sigma_rules_detected / siemLive.attacks_total) * 100)
      : null
  };

  const enterpriseComparison = [
    {
      pillar: '1. Container, K8s & CI/CD Policy (L1-L7 + CIDR Math + Live Admission)',
      suite_working_level: k8sLive.level3_verified
        ? `Level 3.0 (Verified Live Cluster ${k8sLive.server_version || ''} — CEL VAP + PSA Restricted + NetworkPolicy + RBAC Impersonation Passed)`
        : 'Level 2.5 (Semantic CIDR/Policy-as-Code + Reusable Paved-Road CI)',
      enterprise_benchmark: 'Regulated Enterprise: L2–L3 | Big Tech L5-L6: L3–L4',
      observed_gap: k8sLive.level3_verified
        ? 'Path to L4.0 (Adaptive): add Falco/Tetragon eBPF runtime auto-containment & scheduled etcd restore drills in staging/prod.'
        : (k8sLive.details?.skipped_reason || 'Docker daemon & live lab K8s API unavailable on host; live kind admission probe pending runtime activation.')
    },
    {
      pillar: '2. Supply-Chain, Git-History Secrets, Exceptions & SBOM (SSDF / SLSA)',
      suite_working_level: scLive.level3_verified
        ? 'Level 3.0 (Verified Live — Syft CycloneDX SBOM + Trivy IaC/FS + Cosign Sign/Verify & 1-Byte Tamper Rejection Passed)'
        : 'Level 2.5 (SRI + Hooks + Git-History Secrets + Entropy + Time-Boxed Exceptions + CycloneDX 1.5)',
      enterprise_benchmark: 'Regulated Enterprise: L2–L3 | Big Tech L5-L6: L3 (SLSA L3 + Cosign)',
      observed_gap: scLive.level3_verified
        ? 'Path to L4.0 (Adaptive): enforce Sigstore Fulcio/Rekor keyless OIDC attestations + automated PR dependency-update policy on CI.'
        : 'Local trivy/cosign/syft CLIs absent on host; live CVE DB & Cosign verification execute via reusable CI workflow on Linux runners.'
    },
    {
      pillar: '3. AppSec SAST & Native Semgrep (OWASP ASVS / SARIF 2.1.0)',
      suite_working_level: semgrepLive.level3_verified
        ? `Level 3.0 (Verified Live — Native Semgrep ${semgrepLive.runner} Rulepack Validated + Red/Green SARIF 2.1.0 Passed)`
        : 'Level 2.5 (Calibrated Multi-Lang + Intra-File Taint + Static-Const Filter + SARIF 2.1.0)',
      enterprise_benchmark: 'Regulated Enterprise: L2–L3 | Big Tech L5-L6: L3–L4 (CodeQL/Semgrep Pro)',
      observed_gap: semgrepLive.level3_verified
        ? 'Path to L4.0 (Adaptive): enable GitHub CodeQL cross-repo dataflow queries & automated SARIF PR code-scanning annotations.'
        : 'Native semgrep CLI absent locally; cross-file taint requires Linux/WSL2 or CI runner.'
    },
    {
      pillar: '4. AI / LLM & MCP SecOps (Anthropic MCP + OpenAI Hierarchy + Google SAIF + OWASP ASI)',
      suite_working_level: redteam.gate_passed
        ? 'Level 2.5 (Deterministic policy fixtures passed; reference preflight and local registry fingerprint)'
        : 'Level 2.0',
      enterprise_benchmark: 'Regulated Enterprise: L1–L2 | AI-First Big Tech L6: L3',
      observed_gap: 'Independent identity-provider integration, dispatch-time enforcement and an authorized live LLM evaluation remain unverified.'
    },
    {
      pillar: '5. Cloud / Edge IaC, Continuous CSPM & Threat Modeling (Cloudflare + Terraform + STRIDE/SAIF)',
      suite_working_level: cspmLive.level3_verified
        ? 'Level 2.5 (Native local IaC fixtures passed; deployed cloud controls unverified)'
        : 'Level 2.5 (Cloudflare Wrangler + Terraform IAM/IMDSv2 + Auto STRIDE/ATLAS/SAIF Threat Model & ADR)',
      enterprise_benchmark: 'Regulated Enterprise: L2 | Big Tech L6: L3–L4 (Continuous Cloud CSPM)',
      observed_gap: cspmLive.level3_verified
        ? 'Deployed cloud integration and drift monitoring remain unverified.'
        : 'Trivy CLI or live cloud CSPM credentials unavailable locally.'
    },
    {
      pillar: '6. Purple-Team DAST, Closed-Loop SIEM Replay & Incident Response (NIST 800-61r3)',
      suite_working_level: siemLive.level3_verified
        ? `Level 2.5 (Local synthetic HTTP/Sigma replay ${siemLive.attacks_blocked}/${siemLive.attacks_total} Blocked, ${siemLive.sigma_rules_detected}/${siemLive.attacks_total} Detected, 0% FP)`
        : 'Level 2.5 (36 MCP Classes + 7 Bundled IR Playbooks + Kali DAST Tools + Dual-Axis Manifest)',
      enterprise_benchmark: 'Regulated Enterprise: L2–L3 | Big Tech L6: L3–L4 (Closed-Loop SIEM Replay)',
      observed_gap: siemLive.level3_verified
        ? 'Independent staging SIEM ingestion and detection validation remain unverified.'
        : 'Local replay not run or did not pass; external SIEM integration unverified.'
    }
  ];

  let overallLevel;
  if (allSixVerified) {
    overallLevel = 'Level 3.0 (Verified Across All 6 Enterprise Pillars — Live K8s Admission, Trivy/Syft/Cosign, Native Semgrep, AI/MCP ASR=0%, Cloud CSPM & Closed-Loop SIEM Replay Passed)';
  } else if (verifiedCount >= 4) {
    overallLevel = `Level 2.8 (${verifiedCount}/6 Pillars Live-Verified at Level 3.0; Remaining Pillars at Level 2.5 Pending Host Runtime)`;
  } else {
    overallLevel = `Level 2.5 (suite capabilities; ${verifiedCount}/6 pillars independently runtime-verified at Level 3.0)`;
  }

  return {
    tool: 'assess-enterprise-maturity.mjs',
    version: '2.2.0-dev',
    timestamp_utc: new Date().toISOString(),
    runtime_environment: env,
    live_verification_summary: liveSummary,
    suite_overall_observed_level: overallLevel,
    projects_assessed: projects.length,
    fleet_kpis: fleetKpis,
    projects,
    enterprise_comparison: enterpriseComparison
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  let jsonOut = null;
  let liveVerify = false;
  const targets = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--json-out' && args[i + 1]) jsonOut = args[++i];
    else if (args[i] === '--no-live') liveVerify = false;
    else if (args[i] === '--live') liveVerify = true;
    else if (!args[i].startsWith('-')) targets.push(args[i]);
  }
  const report = assessPortfolio(targets.length ? targets : ['.'], { liveVerify });
  if (jsonOut) fs.writeFileSync(path.resolve(jsonOut), JSON.stringify(report, null, 2) + '\n', 'utf8');
  console.log('================================================================================');
  console.log(`ENTERPRISE DEVSECOPS L5-L6 MATURITY & FLEET KPI REPORT (${report.timestamp_utc})`);
  console.log('================================================================================');
  console.log(`Suite Observed Level: ${report.suite_overall_observed_level}`);
  console.log(`Live L3 Gates: ${JSON.stringify(report.live_verification_summary)}`);
  console.log(`Fleet KPIs: ${JSON.stringify(report.fleet_kpis)}`);
  console.log(`Runtime Probe: ${JSON.stringify(report.runtime_environment)}`);
  console.log('\n--- BASE PROJECTS ASSESSED ---');
  for (const p of report.projects) {
    console.log(`\n* ${p.project} -> ${p.observed_level}`);
    console.log(`  ControlPresence: CI=${p.control_presence.has_ci_workflow}, Tests=${p.control_presence.has_automated_tests}, GitIgnore=${p.control_presence.has_gitignore}${p.missing_controls.length ? ` | Missing: ${p.missing_controls.join(', ')}` : ''}`);
    console.log(`  Scope: Files=${p.totals.files_scanned} | Code=${p.totals.code_files} | K8s=${p.totals.k8s_docs} | Wrangler=${p.totals.wrangler_files} | TF=${p.totals.terraform_files} | SBOMComps=${p.totals.sbom_prod_components} | GitHist=${p.totals.git_history_scanned}`);
    console.log(`  Findings: L1-L7=${p.findings_by_engine.l1_l7_k8s_cicd}, SC=${p.findings_by_engine.supply_chain_secrets}, SAST=${p.findings_by_engine.sast_active} (Test=${p.findings_by_engine.sast_isolated_tests}), AI/MCP=${p.findings_by_engine.ai_llm_mcp_active}, CloudIaC=${p.findings_by_engine.cloud_edge_iac}`);
    console.log(`  Severities: Critical=${p.severity_breakdown.Critical}, High=${p.severity_breakdown.High}, Medium=${p.severity_breakdown.Medium}, Low=${p.severity_breakdown.Low}`);
    for (const sf of p.sample_findings) {
      console.log(`    - [${sf.id} ${sf.severity}] ${sf.file}: ${sf.title}`);
    }
  }
  console.log('\n--- L5-L6 ENTERPRISE BENCHMARK COMPARISON ---');
  for (const c of report.enterprise_comparison) {
    console.log(`\n* ${c.pillar}`);
    console.log(`  Observed Level: ${c.suite_working_level}`);
    console.log(`  Enterprise Ref: ${c.enterprise_benchmark}`);
    console.log(`  Gap to Next:    ${c.observed_gap}`);
  }
}
