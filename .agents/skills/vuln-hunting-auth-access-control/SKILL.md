---
name: vuln-hunting-auth-access-control
description: >-
  Deep inspection heuristics for IDOR/BOLA, JWT flaws, OAuth 2.0, Mass Assignment (BOPLA), and Account Takeover.
  Use when auditing user authentication, authorization boundaries, token validations, and object-level permissions.
---

# Vulnerability Hunting: Authentication & Access Control

This skill guides deep inspection of authorization logic, token lifecycle, and object-level permissions to prevent unauthorized access and data leakage.

---

## 1. Targeted Vulnerability Classes

| ID | Class Name | CWE | MITRE ATT&CK | Primary Risk |
|---|---|---|---|---|
| `idor` | Insecure Direct Object Reference (IDOR / BOLA) | CWE-639 | T1078 | Missing tenant/user ownership check on object lookup |
| `broken_auth` | Broken Authentication & Session Hijacking | CWE-287 | T1078 | Weak session invalidation, credential stuffing, lack of lockout |
| `oauth` | OAuth 2.0 / OIDC Implementation Flaws | CWE-287 | T1556 | Missing `state` param (CSRF), redirect URI manipulation |
| `jwt` | JSON Web Token (JWT) Misconfigurations | CWE-347 | T1556 | `alg: none`, lack of signature verification, weak shared secrets |
| `mass_assignment` | Mass Assignment / Broken Property Auth (BOPLA) | CWE-915 | T1078 | Binding raw `req.body` to ORM models allowing role escalation |
| `host_credential_tampering` | Host/DB-Level Credential Tampering | CWE-345 / CWE-284 | T1098 / T1556 | Direct VPS/DB `UPDATE users SET password/role` bypassing API authz |
| `k8s_rbac_priv_esc` | Kubernetes RBAC Over-Privilege & SA Token Abuse (L6) | CWE-269 | T1078 / T1098 | Wildcard `*` verbs/resources, standing `cluster-admin`/`system:masters`, automounted SA tokens |

---

## 2. Inspection Heuristics & Search Patterns

### 2.1 IDOR / Broken Object-Level Authorization (BOLA)
- Look for endpoints with ID parameters (e.g. `/api/documents/:id`, `/api/orders/:id`):
  ```javascript
  // VULNERABLE: Only checks if record exists, not who owns it
  const document = await db.Document.findByPk(req.params.id);
  res.json(document);
  ```
- **Remediation Pattern:**
  Enforce tenant/ownership checks at the data query layer:
  ```javascript
  // SECURE: Binds query to authenticated session user ID
  const document = await db.Document.findOne({
    where: { id: req.params.id, userId: req.user.id }
  });
  if (!document) return res.status(404).json({ error: 'Document not found' });
  ```

### 2.2 JSON Web Token (JWT) Misconfigurations
- Verify token verification calls:
  - Check if algorithm is explicitly pinned: `jwt.verify(token, secret, { algorithms: ['HS256'] })`.
  - Check for fallback to `none` algorithm or accepting unsigned tokens.
  - Verify secret strength: Ensure secrets are not hardcoded or short strings susceptible to offline brute-force.

### 2.3 Mass Assignment / BOPLA
- Look for ORM updates or user creation passing raw `req.body`:
  - `User.create(req.body)`
  - `User.update(req.body, { where: { id: req.user.id } })`
- If the schema contains privileged attributes (`role`, `isAdmin`, `verified`, `balance`), an attacker can inject `{"role": "admin"}`.
- **Remediation:** Whitelist permissible fields with DTO or Zod schema:
  - `const { name, phone } = req.body; await User.update({ name, phone }, ...)`

### 2.4 OAuth 2.0 State Verification
- Ensure the `state` parameter is cryptographically generated, stored in a signed cookie or session, and verified upon callback to prevent login CSRF.

### 2.5 Host-Boundary & Credential-Row Integrity Defense (VPS / Self-Hosted DB)
- Check whether the app runtime DB user has `UPDATE` permission on `users.password`, `users.role`, or `users.two_factor_secret` — or if a local SQLite/Postgres store accepts direct row edits without cryptographic verification.
- **Remediation Pattern:**
  1. Offload authentication to an external OIDC IdP (`RS256`/`EdDSA` public-key verification) or split PostgreSQL roles (`REVOKE UPDATE (password, role, two_factor_secret, two_factor_enabled, credential_seal) ON users FROM app_runtime`).
  2. Seal user rows with an asymmetric **Ed25519** signature (private key held off-host/KMS; app VPS holds only `CREDENTIAL_SEAL_PUBLIC_KEY`) over `(id, role, password, two_factor_enabled, two_factor_secret, credential_updated_at)` and reject mismatched or `NULL` seals on every password & WebAuthn login (`403 CREDENTIAL_TAMPERING_DETECTED`).
  3. Enforce `0600` permissions on SQLite files, append-only external WORM audit logs, and hardware TEEs (AMD SEV-SNP / Intel TDX / AWS Nitro Enclaves) when defending against a hostile VPS root operator.

### 2.6 Kubernetes RBAC & Workload Identity Boundaries (L6)
- Inspect `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`, and `ServiceAccount` manifests for wildcard (`*`) rules, `cluster-admin`/`system:masters` bindings, and missing `automountServiceAccountToken: false`.
- Verify CI/CD uses OIDC workload identity (`id-token: write`) instead of static cloud keys.
- Run `node ../container-k8s-hardening/scripts/audit-l1-l7.mjs <target> --layer L6` and `kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>` (see [container-k8s-hardening](../container-k8s-hardening/SKILL.md)).

---

## 3. Benign Staging Validation Probes
- **IDOR Dual-Account Test:** Authenticate as User A, retrieve a resource ID. Authenticate as User B, request User A's resource ID. If status is 200, IDOR is confirmed.
- **Mass Assignment Test:** Send unexpected field `{"role": "admin"}` in a user profile update request and observe if the field persists in the database response.
- **Credential-Row Tamper Test:** In a staging/in-memory DB, simulate a direct host `UPDATE users SET password = <hash>` or `SET role = 'Admin'` or `SET credential_seal = NULL` and confirm login rejects with `403 CREDENTIAL_TAMPERING_DETECTED` and emits a `CRITICAL` audit event.

---

## 4. Triage & MCP Integration
- Pass all findings through the **7-Question Gate** using `evaluate_7_question_gate` via the MCP server.
- Retrieve remediation details using `lookup_vulnerability_class` with `vuln_name: "idor"`, `"mass_assignment"`, `"host_credential_tampering"`, or `"k8s_rbac_priv_esc"`.
