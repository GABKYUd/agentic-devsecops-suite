const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const scratch = (fn) => {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'kyo-hardening-fixture-'));
  try { return fn(root); } finally { fs.rmSync(root, { recursive: true, force: true }); }
};
test('signed release inventory detects changes, unexpected files and wrong signatures', async () => {
  const { buildManifest, verifyRelease } = await import('../tools/skill-integrity.mjs');
  scratch(root => {
    fs.writeFileSync(path.join(root, 'SKILL.md'), 'Synthetic local fixture');
    const manifest = buildManifest(root);
    const {privateKey, publicKey} = crypto.generateKeyPairSync('ed25519');
    const pub = publicKey.export({type:'spki',format:'pem'});
    const sig = crypto.sign(null, Buffer.from(manifest), privateKey).toString('base64url');
    assert.equal(verifyRelease(root,manifest,sig,pub),true);
    const other = crypto.generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
    assert.equal(verifyRelease(root,manifest,sig,other),false);
    fs.writeFileSync(path.join(root,'extra.md'),'Unexpected');
    assert.equal(verifyRelease(root,manifest,sig,pub),false);
    fs.unlinkSync(path.join(root,'extra.md'));
    fs.writeFileSync(path.join(root,'SKILL.md'),'Modified');
    assert.equal(verifyRelease(root,manifest,sig,pub),false);
  });
});
test('native tools use a minimal child environment with no inherited credentials', async () => {
  const {sanitizedEnvironment,spawnSanitized} = await import('../.agents/runtime/child-process.mjs');
  scratch(root => {
    const env = sanitizedEnvironment(root);
    for (const name of ['OPENAI_API_KEY','AWS_SECRET_ACCESS_KEY','GITHUB_TOKEN','KUBECONFIG','NODE_OPTIONS']) assert.equal(Object.hasOwn(env,name),false);
    assert.throws(() => sanitizedEnvironment(root,{GITHUB_TOKEN:'fixture'}), /UNAPPROVED_TOOL_ENVIRONMENT/);
    const result = spawnSanitized(process.execPath,['-e','process.stdout.write(String(Boolean(process.env.KUBECONFIG)))'],{encoding:'utf8'});
    assert.equal(result.status,0);
    assert.equal(result.stdout,'false');
  });
});
test('Kubernetes verification cannot discover or alter a cluster and does not claim live proof', async () => {
  const {verifyK8sLive} = await import('../.agents/skills/container-k8s-hardening/scripts/verify-k8s-live.mjs');
  const report = verifyK8sLive();
  assert.equal(report.level3_verified,false);
  assert.equal(report.context,null);
  assert.equal(Object.values(report.checks).some(Boolean),false);
});
test('MCP capacity reclaims expired sessions, without evicting active counters', async (t) => {
  const {McpPolicyProxy,computeToolRegistryHash} = await import('../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/mcp-policy-proxy.mjs');
  let now=10000; t.mock.method(Date,'now',()=>now);
  const issuer='https://issuer.example.test', audience='https://resource.example.test';
  const tools=[{name:'read_guidance',requiredScope:'read',inputSchema:{type:'object',properties:{},required:[],additionalProperties:false},mutating:false}];
  const proxy=new McpPolicyProxy({canonicalResourceUri:audience,trustedIssuer:issuer,trustedRegistryHash:computeToolRegistryHash(tools),tools,maxSessions:1,maxCallsPerSession:1,
    authenticate: token => ({iss:issuer,aud:audience,sub:token,sessionId:token,exp:token==='first'?11000:20000,scopes:['read'],sourceTrust:'external_data',passthrough:false})});
  const call=authToken=>proxy.evaluateCall({authToken,toolName:'read_guidance',args:{}});
  assert.equal(call('first').allowed,true);
  assert.equal(call('first').code,'CIRCUIT_BREAKER_TRIPPED');
  assert.equal(call('second').code,'SESSION_CAPACITY_REACHED');
  now=12000;
  assert.equal(call('second').allowed,true);
  assert.equal(call('first').code,'OAUTH_TOKEN_EXPIRED');
});
test('secret review covers synthetic test-path material and reports bounded coverage', async () => {
  const {auditSupplyChain} = await import('../.agents/skills/supply-chain-sbom-governance/scripts/audit-supply-chain.mjs');
  scratch(root=>{
    fs.mkdirSync(path.join(root,'tests'));
    const fixture='AKIA'+'IOSFODNN7REAL99Z';
    fs.writeFileSync(path.join(root,'tests','sample.test.js'), 'const sample = "'+fixture+'"; // example '+ ' '.repeat(2500));
    const report=auditSupplyChain(root);
    assert.ok(report.findings.some(f=>f.control==='SC-03'));
    assert.ok(!JSON.stringify(report).includes(fixture));
    assert.equal(report.secret_scan_coverage.exhaustive,false);
  });
});
