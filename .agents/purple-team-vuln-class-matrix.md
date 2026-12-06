# Purple Team Vulnerability Class Matrix (20+ Classes)

## Purpose & Architecture
This reference matrix translates the 20+ vulnerability classes analyzed by automated hunting engines (such as `claude-bug-bounty`) into a structured **Purple Team & DevSecOps Engineering Knowledge Base**.

For each vulnerability class, this document specifies:
1. **Classification:** CWE and MITRE ATT&CK mappings.
2. **Vulnerability Mechanics:** Common vulnerable patterns and source-to-sink data flow.
3. **SAST Rule (Semgrep / Static Pattern):** Code-level detection signature.
4. **Safe DAST / Staging Verification Probe:** Non-destructive probe syntax for authorized staging environments.
5. **The Strict 7-Question Verification Gate:** Step-by-step checklist to eliminate false positives and verify exploitability.
6. **Blue Team Detection Rule (Sigma / Log Analytics / WAF):** Behavioral detection for SIEM/EDR/WAF.
7. **Root-Cause Remediation & MITRE D3FEND Mapping:** Architectural fix and defensive countermeasure.

---

## Index of Vulnerability Classes

| # | Vulnerability Class | Primary Category | CWE | MITRE ATT&CK |
|---|---|---|---|---|
| 01 | **SQL Injection (SQLi)** | Injection & Execution | CWE-89 | T1190 |
| 02 | **NoSQL Injection (NoSQLi)** | Injection & Execution | CWE-943 | T1190 |
| 03 | **OS Command Injection** | Injection & Execution | CWE-78 | T1059 |
| 04 | **Server-Side Template Injection (SSTI)** | Injection & Execution | CWE-1336 | T1190 |
| 05 | **Insecure Deserialization** | Injection & Execution | CWE-502 | T1190 |
| 06 | **Insecure Direct Object Reference (IDOR / BOLA)** | Access Control & Auth | CWE-639 | T1078 |
| 07 | **Broken Authentication & Session Hijacking** | Access Control & Auth | CWE-287 | T1078 |
| 08 | **OAuth 2.0 / OIDC Implementation Flaws** | Access Control & Auth | CWE-287 | T1556 |
| 09 | **JSON Web Token (JWT) Misconfigurations** | Access Control & Auth | CWE-347 | T1556 |
| 10 | **Mass Assignment / Broken Property Auth (BOPLA)** | Access Control & Auth | CWE-915 | T1078 |
| 11 | **Server-Side Request Forgery (SSRF)** | Network & Boundary | CWE-918 | T1071 |
| 12 | **Path Traversal / Local File Inclusion (LFI)** | Network & Boundary | CWE-22 | T1083 |
| 13 | **Open Redirect & Host Header Injection** | Network & Boundary | CWE-601 | T1566 |
| 14 | **CORS Misconfiguration** | Network & Boundary | CWE-942 | T1189 |
| 15 | **Cross-Site Scripting (XSS - Stored / Reflected / DOM)** | Client & Dataflow | CWE-79 | T1189 |
| 16 | **Cross-Site Request Forgery (CSRF)** | Client & Dataflow | CWE-352 | T1189 |
| 17 | **Race Conditions & Concurrency (TOCTOU)** | Application Logic | CWE-362 | T1068 |
| 18 | **GraphQL Introspection, Batching & Depth Abuse** | API & Application Logic | CWE-770 | T1499 |
| 19 | **Hardcoded Secrets, Tokens & PII Exposure** | Data & Supply Chain | CWE-798 | T1552 |
| 20 | **CI/CD Pipeline Injection & Runner Poisoning** | Supply Chain & Infrastructure | CWE-78 | T1195 |
| 21 | **XML External Entity (XXE) Injection** | Injection & Execution | CWE-611 | T1190 |

---

## 01. SQL Injection (SQLi)

- **CWE:** CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
- **MITRE ATT&CK:** [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- **MITRE D3FEND:** `d3f:DatabaseQueryParameterization`, `d3f:InputValidation`

### Mechanics & Source-to-Sink
Untrusted user input (HTTP params, headers, JSON body) is concatenated directly into SQL query strings executed by database drivers (e.g., `pg`, `mysql2`, `sqlite3`, raw ORM queries `sequelize.literal`, `prisma.$queryRawUnsafe`).

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: raw-sql-concatenation
    languages: [javascript, typescript, python]
    severity: ERROR
    message: "Detected unparameterized SQL query execution with concatenated user input."
    patterns:
      - pattern-either:
          - pattern: $DB.query(`... ${$INPUT} ...`)
          - pattern: $DB.raw("..." + $INPUT + "...")
          - pattern: $DB.query("SELECT " + $INPUT + " FROM ...")
          - pattern: cursor.execute("... %s ..." % $INPUT)
      - pattern-not: $DB.query("...", [...])
```

### Safe DAST Staging Probe
- **Payload/Probe:** Single quote `'`, benign arithmetic syntax `' OR 1=1 --`, or timing delay test `' AND (SELECT 1 FROM (SELECT(SLEEP(0.01)))a)--`.
- **Expected Safe Signal:** Check if HTTP status changes from 200 to 500 or if error response contains database driver error trace syntax.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Does input reach the SQL parser without ORM parameter binding?
2. **Access Prerequisites:** Accessible unauthenticated or by low-privileged tenant?
3. **Impact:** Enables arbitrary DB read, modification, or auth bypass?
4. **Novelty:** Checked and confirmed distinct from existing data-layer queries?
5. **Scope:** Endpoint verified as internal target?
6. **Repro Steps:** Verified with deterministic HTTP request payload?
7. **Severity:** Critical (if authentication bypass / data exfiltration possible).

### Blue Team Detection (Sigma Rule)
```yaml
title: Potential SQL Injection in Web Server Access Logs
status: stable
logsource:
  category: webserver
detection:
  selection:
    cs-method: ['GET', 'POST']
    cs-uri-query|contains:
      - "UNION SELECT"
      - "' OR '1'='1"
      - "SLEEP("
      - "WAITFOR DELAY"
      - "BENCHMARK("
      - "information_schema"
  condition: selection
level: high
```

### Remediation
- Always enforce parameterized queries / prepared statements (e.g., `db.query('SELECT * FROM users WHERE id = $1', [userId])`).
- Avoid raw query helper escapes in ORMs (`$queryRawUnsafe`, `sequelize.literal`).

---

## 02. NoSQL Injection (NoSQLi)

- **CWE:** CWE-943 (Improper Neutralization in Data Query Logic)
- **MITRE ATT&CK:** [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- **MITRE D3FEND:** `d3f:DatabaseQueryParameterization`, `d3f:InputValidation`

### Mechanics & Source-to-Sink
Express/Node/Python apps accepting nested JSON objects directly into MongoDB/Mongoose/CouchDB filters without casting to primitive types (e.g., `{ username: req.body.username, password: req.body.password }` receives `{"password": {"$ne": null}}`).

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: mongo-nosql-injection-object
    languages: [javascript, typescript]
    severity: HIGH
    message: "Direct user-controlled object passed to MongoDB query filter."
    patterns:
      - pattern: $COLL.find({ $FIELD: req.body.$PARAM })
      - pattern-not: $COLL.find({ $FIELD: String(req.body.$PARAM) })
```

### Safe DAST Staging Probe
- **Payload/Probe:** Send JSON payload `{"username": {"$gt": ""}}` to login or search endpoint.
- **Expected Safe Signal:** Response bypasses auth or returns all records unexpectedly.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Can JSON query selectors (`$gt`, `$ne`, `$regex`, `$where`) alter query logic?
2. **Access Prerequisites:** Unauthenticated public API route.
3. **Impact:** Authentication bypass or mass database record dump.
4. **Novelty:** Unsanitized body-parser endpoint.
5. **Scope:** Target API.
6. **Repro Steps:** Verified via JSON POST with non-string selector.
7. **Severity:** High / Critical.

### Blue Team Detection (Sigma Rule)
```yaml
title: Potential NoSQL Injection Attempt via JSON Body or Query
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - "[$ne]="
      - "[$gt]="
      - "[$regex]="
      - "[$where]="
  condition: selection
level: high
```

### Remediation
- Use `mongo-sanitize` middleware to strip leading `$` characters from `req.body`, `req.query`, and `req.params`.
- Enforce strict schema validation with `Zod`, `Joi`, or TypeScript runtime validators (`z.string().parse(req.body.username)`).

---

## 03. OS Command Injection

- **CWE:** CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
- **MITRE ATT&CK:** [T1059 - Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/)
- **MITRE D3FEND:** `d3f:ProcessSpawnAnalysis`, `d3f:InputValidation`

### Mechanics & Source-to-Sink
User input is interpolated into system shell calls (`child_process.exec`, `os.system`, `subprocess.Popen(..., shell=True)`).

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: node-command-injection
    languages: [javascript, typescript]
    severity: CRITICAL
    message: "Untrusted input passed to child_process.exec or child_process.execSync."
    patterns:
      - pattern-either:
          - pattern: child_process.exec(`... ${$VAR} ...`, ...)
          - pattern: child_process.execSync("..." + $VAR + "...", ...)
          - pattern: exec(`... ${$VAR} ...`, ...)
```

### Safe DAST Staging Probe
- **Payload/Probe:** Input containing benign command separators followed by `whoami` or `id` in staging testbed.
- **Expected Safe Signal:** Process response returns OS identity or executes separate command chain.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Command executes in shell subcontext without arg array splitting.
2. **Access Prerequisites:** Evaluated at caller's permission level.
3. **Impact:** Remote Code Execution (RCE) on host container/server.
4. **Novelty:** Verified unescaped shell call.
5. **Scope:** Authorized staging container.
6. **Repro Steps:** Request with chained command separator.
7. **Severity:** Critical.

### Blue Team Detection (Sigma Rule)
```yaml
title: Web Application Process Spawning Suspicious Shell Commands
status: stable
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    ParentImage|endswith:
      - '/node'
      - '/python'
      - '/python3'
      - '/gunicorn'
      - '/uvicorn'
      - '/apache2'
      - '/nginx'
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/zsh'
      - '/dash'
  condition: selection
level: high
```

### Remediation
- Use `child_process.execFile` or `child_process.spawn` with an argument array rather than `exec` with shell interpolation.
- Avoid passing data through system shells; use native language libraries (e.g., native image resizing, native file management).

---

## 04. Server-Side Template Injection (SSTI)

- **CWE:** CWE-1336 (Improper Neutralization of Special Elements Used in a Template Engine)
- **MITRE ATT&CK:** [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- **MITRE D3FEND:** `d3f:InputValidation`, `d3f:ProcessSpawnAnalysis`

### Mechanics & Source-to-Sink
User input is concatenated into template strings (Jinja2, Pug, EJS, Handlebars, Thymeleaf) before compilation, allowing template directives (`{{...}}`, `<%= ... %>`) to access engine internals and global context objects.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: ejs-ssti-render-string
    languages: [javascript, typescript]
    severity: HIGH
    message: "Dynamic string compilation in template engine with user input."
    patterns:
      - pattern: ejs.render($TEMPLATE + req.body.$PARAM, ...)
```

### Safe DAST Staging Probe
- **Payload/Probe:** Arithmetic expression `${7*7}`, `{{7*7}}`, `<%= 7*7 %>`.
- **Expected Safe Signal:** Rendered output evaluates to `49` instead of literal string `${7*7}`.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Arithmetic expression renders mathematically in response.
2. **Access Prerequisites:** Public or authenticated form field.
3. **Impact:** Remote code execution via template sandbox escape / global object traversal.
4. **Novelty:** Unescaped template compilation.
5. **Scope:** Target web view.
6. **Repro Steps:** Verified with mathematical expression injection.
7. **Severity:** Critical.

### Blue Team Detection (Sigma Rule)
```yaml
title: Potential SSTI Template Syntax in Web Request
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - "{{7*7}}"
      - "${7*7}"
      - "__class__"
      - "__mro__"
      - "__subclasses__"
      - "T(java.lang.Runtime)"
  condition: selection
level: high
```

### Remediation
- Never concatenate untrusted strings into template definitions. Pass user input strictly as template context variables (e.g., `render('profile.ejs', { username: userInput })`).
- Enable sandboxing and disable raw code execution capabilities in template engines.

---

## 05. Insecure Deserialization

- **CWE:** CWE-502 (Deserialization of Untrusted Data)
- **MITRE ATT&CK:** [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- **MITRE D3FEND:** `d3f:TypeCoercionCheck`, `d3f:InputValidation`

### Mechanics & Source-to-Sink
Passing raw serialized byte streams or language-specific object dumps (Python `pickle`, PHP `unserialize`, Java `ObjectInputStream`, Node `node-serialize`) from untrusted network sources into deserializers that instantiate objects or execute magic methods.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: dangerous-pickle-load
    languages: [python]
    severity: CRITICAL
    message: "Use of unsafe deserializer pickle.loads with untrusted input."
    patterns:
      - pattern: pickle.loads($INPUT)
```

### Safe DAST Staging Probe
- **Payload/Probe:** Serialized object containing benign test structure or header check.
- **Expected Safe Signal:** Verification of deserialization error traces or unexpected object construction.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Deserializer executes arbitrary code upon payload parsing.
2. **Access Prerequisites:** Endpoint receiving serialized session cookie or API payload.
3. **Impact:** Arbitrary Remote Code Execution.
4. **Novelty:** Insecure native deserialization in use.
5. **Scope:** Target endpoint.
6. **Repro Steps:** Base64-encoded serialized payload delivered to parser.
7. **Severity:** Critical.

### Blue Team Detection (Sigma Rule)
```yaml
title: Insecure Deserialization Java/Python Artifacts in HTTP Header/Body
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-cookie|contains:
      - "rO0AB" # Java serialized object base64 prefix
      - "gASV"  # Python pickle protocol base64 prefix
  condition: selection
level: high
```

### Remediation
- Replace binary/native deserialization formats with standard, data-only formats like JSON or Protocol Buffers.
- If serialization is required, implement HMAC cryptographic signing (`crypto.createHmac`) to verify integrity before deserialization.

---

## 06. Insecure Direct Object Reference (IDOR / BOLA)

- **CWE:** CWE-639 (Authorization Bypass Through User-Controlled Key)
- **MITRE ATT&CK:** [T1078 - Valid Accounts](https://attack.mitre.org/techniques/T1078/)
- **MITRE D3FEND:** `d3f:UserAuthorizationAnalysis`

### Mechanics & Source-to-Sink
Application retrieves, updates, or deletes database records using an ID passed in parameters (`/api/documents/:id`) without validating that the authenticated session (`req.user.id` or `req.user.tenantId`) is the authorized owner of that resource.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: potential-idor-unscoped-query
    languages: [javascript, typescript]
    severity: WARNING
    message: "Database record queried strictly by param ID without user/tenant session scoping."
    patterns:
      - pattern: $DB.findOne({ where: { id: req.params.id } })
      - pattern-not: $DB.findOne({ where: { id: req.params.id, userId: req.user.id } })
      - pattern-not: $DB.findOne({ where: { id: req.params.id, tenantId: req.user.tenantId } })
```

### Safe DAST Staging Probe
- **Methodology:** Use two test accounts (User A and User B). Have User A create a resource (e.g., Doc ID 101). Have User B request `/api/documents/101`.
- **Expected Signal:** Returns 200 OK with User A's data instead of 403 Forbidden / 404 Not Found.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Can User B access or modify User A's private resource?
2. **Access Prerequisites:** Standard authenticated user session.
3. **Impact:** Unauthorized horizontal or vertical data access / data tampering.
4. **Novelty:** Unscoped database query in controller.
5. **Scope:** Target API endpoint.
6. **Repro Steps:** Multi-account validation with exact HTTP request.
7. **Severity:** High.

### Blue Team Detection (Sigma Rule)
```yaml
title: Rapid Sequential Access to Numerical Resource IDs (IDOR Enumeration)
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-method: 'GET'
    cs-uri-stem|re: '^/api/v1/[a-z]+/[0-9]+$'
  timeframe: 1m
  condition: selection | count(cs-uri-stem) by c-ip > 30
level: medium
```

### Remediation
- Enforce record-level authorization in the data access layer: always query by `WHERE id = :id AND tenant_id = :tenantId`.
- Use random, non-enumerable identifiers (UUIDv4 or ULID) to prevent sequential scraping, combined with strict authorization policies.

---

## 07. Broken Authentication & Session Management

- **CWE:** CWE-287 (Improper Authentication)
- **MITRE ATT&CK:** [T1078 - Valid Accounts](https://attack.mitre.org/techniques/T1078/)
- **MITRE D3FEND:** `d3f:CredentialRevocation`, `d3f:SessionLockout`

### Mechanics & Source-to-Sink
Flaws in password reset workflows, lack of rate limiting on login/MFA endpoints, predictable session tokens, or failure to invalidate existing sessions upon password reset/logout.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: weak-crypto-session-token
    languages: [javascript, typescript]
    severity: HIGH
    message: "Predictable random number generator used for authentication token generation."
    patterns:
      - pattern: Math.random().toString(36)...
```

### Safe DAST Staging Probe
- **Methodology:** Test session token invalidation after logout or test password reset token generation entropy.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Does endpoint permit brute-force, token prediction, or session reuse?
2. **Access Prerequisites:** Unauthenticated or expired session.
3. **Impact:** Account Takeover (ATO).
4. **Novelty:** Flawed authentication state machine.
5. **Scope:** Auth endpoints.
6. **Repro Steps:** Documented request sequence.
7. **Severity:** Critical / High.

### Blue Team Detection (Sigma Rule)
```yaml
title: High Volume Authentication Failures From Single IP
status: stable
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem: '/api/auth/login'
    sc-status: 401
  timeframe: 5m
  condition: selection | count() by c-ip > 15
level: high
```

### Remediation
- Implement cryptographically secure token generation (`crypto.randomBytes(32)`).
- Enforce strict rate limiting and exponential backoff on all authentication endpoints.
- Store session state in centralized stores (e.g., Redis) and revoke all active tokens on password change or logout.

---

## 08. OAuth 2.0 & OIDC Implementation Flaws

- **CWE:** CWE-287 (Improper Authentication)
- **MITRE ATT&CK:** [T1556 - Modify Authentication Process](https://attack.mitre.org/techniques/T1556/)
- **MITRE D3FEND:** `d3f:AuthenticationTicketValidation`

### Mechanics & Source-to-Sink
Missing or unvalidated `state` parameter (enabling CSRF during login), unvalidated `redirect_uri` (enabling token/authorization code theft via open redirect), or insecure client secret handling.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: oauth-missing-state-validation
    languages: [javascript, typescript]
    severity: HIGH
    message: "OAuth callback handler does not validate session state parameter."
    patterns:
      - pattern: |
          app.get('/auth/callback', (req, res) => {
            ...
            const code = req.query.code;
            ...
          })
      - pattern-not: |
          if (req.session.oauth_state !== req.query.state) { ... }
```

### Safe DAST Staging Probe
- **Methodology:** Initiate OAuth flow, alter `redirect_uri` to external host or omit `state` parameter to check validation enforcement.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Can auth codes be redirected or victim sessions bound to attacker accounts?
2. **Access Prerequisites:** Web browser / user interaction.
3. **Impact:** Account takeover via OAuth identity linking.
4. **Novelty:** Missing state verification or loose redirect regex.
5. **Scope:** OAuth callback endpoint.
6. **Repro Steps:** Flow diagram + HTTP parameter trace.
7. **Severity:** High.

### Blue Team Detection (Sigma Rule)
```yaml
title: OAuth Authorization Callback with Anomalous Redirect URI
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem: '/oauth/authorize'
    cs-uri-query|contains: 'redirect_uri='
  filter:
    cs-uri-query|contains:
      - 'https://app.yourdomain.com'
      - 'https://auth.yourdomain.com'
  condition: selection and not filter
level: high
```

### Remediation
- Strictly validate `redirect_uri` against an exact whitelist (no regex wildcards).
- Enforce unique, cryptographically random `state` parameters bound to the user's session cookie and PKCE (`code_challenge` / `code_verifier`).

---

## 09. JSON Web Token (JWT) Misconfigurations

- **CWE:** CWE-347 (Improper Verification of Cryptographic Signature)
- **MITRE ATT&CK:** [T1556 - Modify Authentication Process](https://attack.mitre.org/techniques/T1556/)
- **MITRE D3FEND:** `d3f:CertificateAnalysis`, `d3f:UserAuthorizationAnalysis`

### Mechanics & Source-to-Sink
Accepting `alg: none`, failing to verify signatures, key confusion (verifying asymmetric RS256 token with HMAC SHA256 using public key as secret), or vulnerable JWK header injection.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: jwt-none-algorithm-allowed
    languages: [javascript, typescript]
    severity: CRITICAL
    message: "JWT verification allows none algorithm or lacks explicit algorithm specification."
    patterns:
      - pattern: jwt.verify($TOKEN, $SECRET, { algorithms: [..., 'none', ...] })
      - pattern: jwt.verify($TOKEN, $SECRET) # Missing algorithm whitelist
```

### Safe DAST Staging Probe
- **Methodology:** Submit JWT with header `{"alg":"none","typ":"JWT"}` and modified claims in test environment.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Token signature accepted with `none` or forged secret.
2. **Access Prerequisites:** Possession of any valid JWT format.
3. **Impact:** Complete authentication bypass / arbitrary privilege claim.
4. **Novelty:** Flawed `jwt.verify()` configuration.
5. **Scope:** API Authorization header.
6. **Repro Steps:** Forged token string tested against endpoint.
7. **Severity:** Critical.

### Blue Team Detection (Sigma Rule)
```yaml
title: JWT Header Specifying Alg None Received
status: stable
logsource:
  category: webserver
detection:
  selection:
    cs-header-authorization|contains:
      - "eyJhbGciOiJub25l" # Base64 for {"alg":"none"
      - "eyJhbGciOiJOT05F" # Base64 for {"alg":"NONE"
  condition: selection
level: critical
```

### Remediation
- Explicitly enforce expected algorithms in verifiers: `jwt.verify(token, secret, { algorithms: ['RS256'] })`.
- Never trust the `alg` header supplied by the client.

---

## 10. Mass Assignment & Broken Object Property Auth (BOPLA)

- **CWE:** CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **MITRE ATT&CK:** [T1078 - Valid Accounts](https://attack.mitre.org/techniques/T1078/)
- **MITRE D3FEND:** `d3f:InputValidation`

### Mechanics & Source-to-Sink
Passing the entire unvalidated `req.body` directly into database ORM create/update methods (e.g., `User.update(req.body, { where: { id } })`), allowing users to overwrite privileged fields like `isAdmin: true`, `role: "admin"`, or `balance: 99999`.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: sequelize-mass-assignment
    languages: [javascript, typescript]
    severity: HIGH
    message: "Direct passing of req.body to ORM update/create without property whitelisting."
    patterns:
      - pattern: $MODEL.update(req.body, ...)
      - pattern: $MODEL.create(req.body, ...)
```

### Safe DAST Staging Probe
- **Methodology:** Send profile update POST/PUT request adding extra fields: `{"name":"Alice","role":"admin","is_verified":true}` in staging.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Does database record reflect modified privileged property?
2. **Access Prerequisites:** Authenticated user with edit access to self profile.
3. **Impact:** Privilege escalation to administrator.
4. **Novelty:** Unfiltered object assignment in controller.
5. **Scope:** Update endpoints.
6. **Repro Steps:** JSON request with extra attribute key.
7. **Severity:** High.

### Blue Team Detection (Sigma Rule)
```yaml
title: Privileged Property Names in JSON Update Request
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-method: ['POST', 'PUT', 'PATCH']
    cs-uri-stem|contains: '/profile'
    cs-body|contains:
      - '"isAdmin":'
      - '"role":'
      - '"is_admin":'
      - '"permissions":'
  condition: selection
level: medium
```

### Remediation
- Use strict DTOs (Data Transfer Objects) and schema validation (e.g., Zod) or explicitly whitelist modifiable attributes: `User.update({ name: req.body.name, bio: req.body.bio }, { where: { id } })`.

---

## 11. Server-Side Request Forgery (SSRF)

- **CWE:** CWE-918 (Server-Side Request Forgery)
- **MITRE ATT&CK:** [T1071 - Application Layer Protocol](https://attack.mitre.org/techniques/T1071/)
- **MITRE D3FEND:** `d3f:InboundTrafficFiltering`, `d3f:NetworkTrafficSignatureAnalysis`

### Mechanics & Source-to-Sink
Application fetches a remote URL provided by user input (e.g., webhook URL, avatar import, PDF generator, proxy) without restricting destination IP addresses, enabling connections to `169.254.169.254` (cloud metadata), `127.0.0.1`, or internal private networks (`10.0.0.0/8`, `192.168.0.0/16`).

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: axios-ssrf-user-url
    languages: [javascript, typescript]
    severity: HIGH
    message: "HTTP request client called with untrusted user-controlled URL."
    patterns:
      - pattern-either:
          - pattern: axios.get(req.body.$URL, ...)
          - pattern: fetch(req.query.$URL, ...)
          - pattern: requests.get(request.args.get($URL))
```

### Safe DAST Staging Probe
- **Methodology:** Supply loopback address `http://127.0.0.1:80` or cloud metadata URL `http://169.254.169.254/latest/meta-data/` in staging testbed.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Server initiates HTTP/TCP connection to supplied IP and returns response/timing.
2. **Access Prerequisites:** Any user with access to URL-fetching functionality.
3. **Impact:** Cloud credential exfiltration (IMDS), internal network port scanning, or remote service exploitation.
4. **Novelty:** Missing IP whitelist and DNS resolution check.
5. **Scope:** Target URL import endpoint.
6. **Repro Steps:** Verified with loopback/metadata probe.
7. **Severity:** Critical (if cloud metadata reachable) / High.

### Blue Team Detection (Sigma Rule)
```yaml
title: Outbound HTTP Connection to Cloud Metadata Service from App Tier
status: critical
logsource:
  category: network_connection
detection:
  selection:
    DestinationIp: '169.254.169.254'
    DestinationPort: 80
  filter_known_system:
    Image|endswith:
      - '/amazon-ssm-agent'
      - '/cloud-init'
  condition: selection and not filter_known_system
level: critical
```

### Remediation
- Resolve domain names to IP addresses *before* making the request and validate that resolved IPs do not fall into private/loopback/link-local ranges (CIDR blocks: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`).
- Enforce IMDSv2 on AWS cloud instances (requiring session token header and hop limit 1).

---

## 12. Path Traversal / Local File Inclusion (LFI)

- **CWE:** CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **MITRE ATT&CK:** [T1083 - File and Directory Discovery](https://attack.mitre.org/techniques/T1083/)
- **MITRE D3FEND:** `d3f:FileAccessPatternAnalysis`, `d3f:InputValidation`

### Mechanics & Source-to-Sink
User input containing directory traversal sequences (`../`, `..%2f`, `%2e%2e%2f`) is passed directly to file system operations (`fs.readFile`, `open()`, `sendFile`) without path normalization or base directory containment checks.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: path-traversal-fs-read
    languages: [javascript, typescript]
    severity: HIGH
    message: "File system read operation uses raw parameter path."
    patterns:
      - pattern: fs.readFile(path.join($BASE, req.query.$FILE), ...)
      - pattern-not: |
          const $SAFE = path.resolve($BASE, req.query.$FILE);
          if (!$SAFE.startsWith($BASE)) { ... }
```

### Safe DAST Staging Probe
- **Methodology:** Supply traversal sequences `../../../../etc/passwd` or `..\\..\\windows\\win.ini` in file download parameter in staging testbed.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** File contents outside intended base folder returned in response.
2. **Access Prerequisites:** Public or authenticated file retrieval endpoint.
3. **Impact:** Arbitrary system configuration or source code disclosure.
4. **Novelty:** Unsanitized file path construction.
5. **Scope:** Download/view endpoint.
6. **Repro Steps:** Traversal string in HTTP GET request.
7. **Severity:** High.

### Blue Team Detection (Sigma Rule)
```yaml
title: Directory Traversal Sequences in HTTP Request
status: stable
logsource:
  category: webserver
detection:
  selection:
    cs-uri|contains:
      - "../"
      - "..%2f"
      - "%2e%2e%2f"
      - "..\\\\"
      - "%2e%2e/"
  condition: selection
level: high
```

### Remediation
- Use `path.basename()` to extract only the filename component, or use `path.resolve()` and verify that the target path begins with the allowed root directory: `if (!resolvedPath.startsWith(allowedRootDir)) throw new Error('Access denied');`.

---

## 13. Open Redirect & Host Header Injection

- **CWE:** CWE-601 (URL Redirection to Untrusted Site)
- **MITRE ATT&CK:** [T1566 - Phishing](https://attack.mitre.org/techniques/T1566/)
- **MITRE D3FEND:** `d3f:InputValidation`

### Mechanics & Source-to-Sink
Application passes untrusted input directly into HTTP redirect headers (`res.redirect(req.query.returnUrl)`) or builds password reset links dynamically using the untrusted HTTP `Host` header (`req.headers.host`).

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: open-redirect-res-redirect
    languages: [javascript, typescript]
    severity: MEDIUM
    message: "Unvalidated URL redirect using user-supplied query parameter."
    patterns:
      - pattern: res.redirect(req.query.$URL)
      - pattern-not: res.redirect('/' + ...)
```

### Safe DAST Staging Probe
- **Methodology:** Pass `returnUrl=https://example.com` or header `Host: attacker.com` in staging testbed.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Response returns HTTP 302/301 with `Location: https://example.com`.
2. **Access Prerequisites:** Accessible to public callers.
3. **Impact:** Credential phishing or password reset token poisoning.
4. **Novelty:** Unvalidated redirection parameter.
5. **Scope:** Login/redirect endpoint.
6. **Repro Steps:** GET request with external URL parameter.
7. **Severity:** Medium.

### Blue Team Detection (Sigma Rule)
```yaml
title: Open Redirect Pattern in Query String
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - "redirect=http://"
      - "redirect=https://"
      - "returnUrl=http://"
      - "next=http://"
  condition: selection
level: low
```

### Remediation
- Only allow relative redirect paths (e.g., paths starting with a single `/` and not followed by another `/` or `\`).
- If absolute URLs are required, validate against a strict whitelist of allowed domains.
- Hardcode the trusted application domain in server configuration rather than reading from `Host` or `X-Forwarded-Host` headers.

---

## 14. CORS Misconfiguration

- **CWE:** CWE-942 (Permissive Cross-Origin Resource Sharing Policy with Credential Inclusion)
- **MITRE ATT&CK:** [T1189 - Drive-by Compromise](https://attack.mitre.org/techniques/T1189/)
- **MITRE D3FEND:** `d3f:InputValidation`

### Mechanics & Source-to-Sink
Web server dynamically reflects the incoming `Origin` header into `Access-Control-Allow-Origin` while simultaneously setting `Access-Control-Allow-Credentials: true`, or sets `Access-Control-Allow-Origin: null`.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: dynamic-cors-origin-reflection
    languages: [javascript, typescript]
    severity: HIGH
    message: "CORS configuration dynamically reflects request origin with credentials enabled."
    patterns:
      - pattern: |
          res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
          res.setHeader('Access-Control-Allow-Credentials', 'true');
```

### Safe DAST Staging Probe
- **Methodology:** Send HTTP request with header `Origin: https://evil.com` to authenticated API endpoint.
- **Expected Signal:** Server responds with `Access-Control-Allow-Origin: https://evil.com` and `Access-Control-Allow-Credentials: true`.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Arbitrary origins allowed with credentials enabled.
2. **Access Prerequisites:** User browsing attacker webpage while authenticated.
3. **Impact:** Cross-origin data theft of sensitive user data.
4. **Novelty:** Insecure CORS header reflection.
5. **Scope:** Authenticated API routes.
6. **Repro Steps:** Verified with curl origin header probe.
7. **Severity:** High / Medium.

### Blue Team Detection (Sigma Rule)
```yaml
title: Insecure CORS Origin Reflected in Response
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-method: 'OPTIONS'
    cs-header-origin|contains: '.'
  filter_known:
    cs-header-origin|endswith:
      - '.yourdomain.com'
  condition: selection and not filter_known
level: low
```

### Remediation
- Maintain an explicit whitelist of allowed origins.
- Never reflect untrusted `Origin` headers when `Access-Control-Allow-Credentials` is `true`. Never whitelist `null`.

---

## 15. Cross-Site Scripting (XSS - Stored, Reflected, DOM)

- **CWE:** CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **MITRE ATT&CK:** [T1189 - Drive-by Compromise](https://attack.mitre.org/techniques/T1189/)
- **MITRE D3FEND:** `d3f:InputValidation`

### Mechanics & Source-to-Sink
Untrusted user input is rendered into HTML/JavaScript contexts without proper contextual encoding (e.g., React `dangerouslySetInnerHTML`, jQuery `innerHTML`, unescaped template variables `<%- ... %>`).

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: react-dangerously-set-inner-html
    languages: [javascript, typescript]
    severity: HIGH
    message: "Use of dangerouslySetInnerHTML with unsanitized dynamic variable."
    patterns:
      - pattern: <$TAG dangerouslySetInnerHTML={{ __html: $VAR }} ... />
      - pattern-not: <$TAG dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize($VAR) }} ... />
```

### Safe DAST Staging Probe
- **Payload/Probe:** Non-executing canary probe `<div id="xss-canary-test">canary</div>` or benign attribute escape.
- **Expected Signal:** Check if tags render raw in DOM without HTML entity encoding.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Payload renders unencoded in browser DOM context.
2. **Access Prerequisites:** Public parameter (reflected) or authenticated post (stored).
3. **Impact:** Session hijacking, unauthorized API actions, UI defacement.
4. **Novelty:** Unescaped sink in frontend or template.
5. **Scope:** Target web application.
6. **Repro Steps:** Request payload + rendered DOM verification.
7. **Severity:** High (Stored) / Medium (Reflected).

### Blue Team Detection (Sigma Rule)
```yaml
title: Common XSS Script Injection Patterns in Web Request
status: stable
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - "<script"
      - "javascript:"
      - "onerror="
      - "onload="
      - "<img src="
      - "<svg onload"
  condition: selection
level: high
```

### Remediation
- Use modern UI frameworks (React, Vue, Angular) that contextually auto-encode data by default.
- If raw HTML rendering is required, sanitize strictly using `DOMPurify`.
- Deploy a strict Content Security Policy (`Content-Security-Policy: default-src 'self'; script-src 'self'`).

---

## 16. Cross-Site Request Forgery (CSRF)

- **CWE:** CWE-352 (Cross-Site Request Forgery)
- **MITRE ATT&CK:** [T1189 - Drive-by Compromise](https://attack.mitre.org/techniques/T1189/)
- **MITRE D3FEND:** `d3f:InputValidation`

### Mechanics & Source-to-Sink
State-changing POST/PUT/DELETE requests rely solely on ambient credentials (cookies) without validating CSRF tokens or without configuring cookies with `SameSite=Lax` or `SameSite=Strict`.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: cookie-missing-samesite
    languages: [javascript, typescript]
    severity: MEDIUM
    message: "Session cookie set without explicit SameSite attribute or CSRF protection."
    patterns:
      - pattern: res.cookie($NAME, $VAL, { ... })
      - pattern-not: res.cookie($NAME, $VAL, { ..., sameSite: 'lax', ... })
      - pattern-not: res.cookie($NAME, $VAL, { ..., sameSite: 'strict', ... })
```

### Safe DAST Staging Probe
- **Methodology:** Construct cross-origin HTML form submitting a POST request to state-changing endpoint with credentials included.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** State-changing action executes from third-party cross-origin origin.
2. **Access Prerequisites:** Logged-in victim browsing malicious site.
3. **Impact:** Unauthorized state modification (email change, funds transfer).
4. **Novelty:** Missing anti-CSRF token and permissive cookie configuration.
5. **Scope:** State-changing API routes.
6. **Repro Steps:** Cross-origin form submission test.
7. **Severity:** Medium.

### Remediation
- Configure all authentication session cookies with `SameSite=Lax` or `SameSite=Strict` and `Secure`.
- Implement Anti-CSRF tokens (Synchronizer Token pattern or Double Submit Cookie pattern) for all state-changing endpoints.

---

## 17. Race Conditions & Concurrency (TOCTOU)

- **CWE:** CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)
- **MITRE ATT&CK:** [T1068 - Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/)
- **MITRE D3FEND:** `d3f:InputValidation`

### Mechanics & Source-to-Sink
Time-of-Check to Time-of-Use (TOCTOU) flaw: application checks balance or coupon eligibility in step 1, and deducts/applies it in step 2 without database row-level locking (`SELECT ... FOR UPDATE`) or transactional isolation.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: unsynchronized-balance-check-update
    languages: [javascript, typescript]
    severity: HIGH
    message: "Database check followed by separate update without transaction or row lock."
    patterns:
      - pattern: |
          const user = await $DB.findById($ID);
          if (user.balance >= $AMOUNT) {
            ...
            await $DB.update({ balance: user.balance - $AMOUNT });
          }
```

### Safe DAST Staging Probe
- **Methodology:** Send parallel asynchronous requests (e.g., 10 concurrent requests to redeem a single-use coupon) using HTTP/2 multiplexing in staging.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Multi-request batch executes more times than allowed quota.
2. **Access Prerequisites:** Standard user account.
3. **Impact:** Financial loss, double-spending, coupon reuse.
4. **Novelty:** Missing atomic transaction or lock.
5. **Scope:** Financial, inventory, or voucher endpoints.
6. **Repro Steps:** Multi-threaded parallel request benchmark.
7. **Severity:** High.

### Remediation
- Use atomic database operations (e.g., `UPDATE accounts SET balance = balance - :amt WHERE id = :id AND balance >= :amt`).
- Use database transactions with row-level locks (`SELECT ... FOR UPDATE`) or distributed locks (e.g., Redis Redlock).

---

## 18. GraphQL Introspection, Batching & Depth Abuse

- **CWE:** CWE-770 (Allocation of Resources Without Limits or Throttling)
- **MITRE ATT&CK:** [T1499 - Endpoint Denial of Service](https://attack.mitre.org/techniques/T1499/)
- **MITRE D3FEND:** `d3f:InputValidation`

### Mechanics & Source-to-Sink
Production GraphQL endpoint leaves schema introspection enabled, allows unlimited query batching (bypassing rate limits), or permits deeply nested cyclical queries leading to CPU/memory exhaustion.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: apollo-introspection-enabled
    languages: [javascript, typescript]
    severity: MEDIUM
    message: "GraphQL Apollo Server created with introspection explicitly enabled."
    patterns:
      - pattern: new ApolloServer({ ..., introspection: true, ... })
```

### Safe DAST Staging Probe
- **Methodology:** Send query `{"query":"query { __schema { types { name } } }"}` or deeply nested cyclical query `query { me { friends { friends { friends { id } } } } }`.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Schema completely enumerated or server experiences processing spike.
2. **Access Prerequisites:** Public GraphQL endpoint.
3. **Impact:** Complete API surface discovery or Denial of Service.
4. **Novelty:** Unconstrained GraphQL configuration.
5. **Scope:** `/graphql` endpoint.
6. **Repro Steps:** Introspection POST request.
7. **Severity:** Medium.

### Blue Team Detection (Sigma Rule)
```yaml
title: GraphQL Introspection Query in Production Request
status: stable
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem: '/graphql'
    cs-body|contains:
      - '__schema'
      - '__type'
  condition: selection
level: medium
```

### Remediation
- Disable GraphQL introspection in production environments (`introspection: false`).
- Implement query complexity analysis and query depth limiting middleware (`graphql-depth-limit`).
- Restrict query batching and enforce rate limiting per operation.

---

## 19. Hardcoded Secrets, Tokens & PII Exposure

- **CWE:** CWE-798 (Use of Hard-coded Credentials)
- **MITRE ATT&CK:** [T1552 - Unsecured Credentials](https://attack.mitre.org/techniques/T1552/)
- **MITRE D3FEND:** `d3f:CredentialRevocation`

### Mechanics & Source-to-Sink
API keys, private keys, database passwords, or JWT secrets hardcoded in source code files, configuration templates, or client-side bundles.

### SAST Rule (Semgrep / Gitleaks Pattern)
```yaml
rules:
  - id: hardcoded-api-key-assignment
    languages: [javascript, typescript, python]
    severity: CRITICAL
    message: "Potential hardcoded secret or API token assigned directly to variable."
    patterns:
      - pattern: const $KEY = "ghp_..."
      - pattern: const $KEY = "AKIA[0-9A-Z]{16}"
      - pattern: const $KEY = "sk_live_..."
```

### Safe DAST Staging Probe
- **Methodology:** Scan client-side JavaScript bundles (`.js`, `.js.map`) for exposed secrets and private environment variables.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Credential string verified valid against external API.
2. **Access Prerequisites:** Repository access or public client bundle.
3. **Impact:** Unauthorized third-party API or cloud resource access.
4. **Novelty:** Static secret in codebase.
5. **Scope:** Code repository / frontend build artifacts.
6. **Repro Steps:** Gitleaks detection output with commit hash.
7. **Severity:** Critical.

### Blue Team Detection (Sigma Rule)
```yaml
title: Cloud Provider API Access from Abnormal Geographic Region
status: high
logsource:
  category: cloudtrail
detection:
  selection:
    eventName: 'GetCallerIdentity'
  filter:
    sourceIPAddress|in: ['YOUR_OFFICE_IPS', 'YOUR_VPN_IPS']
  condition: selection and not filter
level: high
```

### Remediation
- Integrate `gitleaks` and `trufflehog` pre-commit hooks and CI/CD gates to block secret commits.
- Load secrets at runtime from environment variables populated by a managed secrets manager (AWS Secrets Manager, HashiCorp Vault, Doppler).

---

## 20. CI/CD Pipeline Injection & Runner Poisoning

- **CWE:** CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
- **MITRE ATT&CK:** [T1195 - Supply Chain Compromise](https://attack.mitre.org/techniques/T1195/)
- **MITRE D3FEND:** `d3f:ProcessSpawnAnalysis`

### Mechanics & Source-to-Sink
GitHub Actions workflows or GitLab CI configurations that interpolate untrusted PR data (`${{ github.event.issue.title }}`, `${{ github.head_ref }}`) directly into inline `run:` shell commands, allowing attackers to execute commands within the runner context.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: github-actions-untrusted-run-injection
    languages: [yaml]
    severity: CRITICAL
    message: "Untrusted GitHub context expression interpolated directly into run script."
    patterns:
      - pattern: |
          run: |
            ... ${{ github.event.issue.title }} ...
      - pattern: |
          run: |
            ... ${{ github.event.pull_request.title }} ...
      - pattern: |
          run: |
            ... ${{ github.head_ref }} ...
```

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Untrusted PR title or branch name executes arbitrary commands in runner.
2. **Access Prerequisites:** External pull request or issue creation.
3. **Impact:** Pipeline runner compromise, access to `GITHUB_TOKEN`, and deployment secret exfiltration.
4. **Novelty:** Unquoted/unmitigated context expression in YAML.
5. **Scope:** `.github/workflows/*.yml`.
6. **Repro Steps:** Static workflow configuration analysis.
7. **Severity:** Critical.

### Remediation
- Pass all dynamic context values through intermediate environment variables:
  ```yaml
  - name: Process Title
    env:
      TITLE: ${{ github.event.issue.title }}
    run: echo "$TITLE"
  ```
- Use least-privilege `permissions:` blocks in GitHub Actions workflows (`permissions: read-all`).

---

## 21. XML External Entity (XXE) Injection

- **CWE:** CWE-611 (Improper Restriction of XML External Entity Reference)
- **MITRE ATT&CK:** [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- **MITRE D3FEND:** `d3f:InputValidation`

### Mechanics & Source-to-Sink
XML parser parses documents with external entity resolution or DTD processing enabled (`libxml`, `DOMParser`), allowing attackers to include `<!ENTITY xxe SYSTEM "file:///etc/passwd">`.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: insecure-xml-parser-entities
    languages: [javascript, typescript, python]
    severity: HIGH
    message: "XML parser configured without explicitly disabling external entities."
    patterns:
      - pattern: libxmljs.parseXml($INPUT, { noent: true })
      - pattern: xml.etree.ElementTree.parse(...)
```

### Safe DAST Staging Probe
- **Methodology:** Send XML document with benign internal entity reference `<!ENTITY test "canary">` in staging.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** External entity resolves local file or initiates outbound connection.
2. **Access Prerequisites:** Public XML upload/API endpoint.
3. **Impact:** Local file disclosure or SSRF.
4. **Novelty:** Unsafe XML parser configuration.
5. **Scope:** XML ingest routes.
6. **Repro Steps:** XML payload with entity definition.
7. **Severity:** High.

### Remediation
- Configure XML parsers to completely disable DTDs (`disallow-doctype-decl`), external general entities, and external parameter entities. Prefer JSON where possible.

---

## 22. Container Escape & Privileged Pod Misconfiguration

- **CWE:** CWE-250 (Execution with Unnecessary Privileges) / CWE-732
- **MITRE ATT&CK:** [T1611 - Escape to Host](https://attack.mitre.org/techniques/T1611/)
- **MITRE D3FEND:** `d3f:ProcessIsolation`

### Mechanics & Source-to-Sink
Workloads configured with `privileged: true`, `hostPID: true`, `hostNetwork: true`, `allowPrivilegeEscalation: true`, root UID, or sensitive `hostPath` mounts (`/var/run/docker.sock`, `/etc`, `/proc`) allow a compromised container process to escape namespace/cgroup boundaries and execute commands on the underlying Kubernetes node.

### SAST Rule (Semgrep / Trivy / Checkov Pattern)
```yaml
rules:
  - id: k8s-privileged-or-hostpath-pod
    languages: [yaml]
    severity: CRITICAL
    message: "Container runs privileged, as root, or mounts sensitive hostPath."
    patterns:
      - pattern-either:
          - pattern: "privileged: true"
          - pattern: "hostPID: true"
          - pattern: "allowPrivilegeEscalation: true"
          - pattern: "path: /var/run/docker.sock"
```

### Safe Validation Probe (A0/A2)
- **Methodology:** Run `kubectl label --dry-run=server ns/<ns> pod-security.kubernetes.io/enforce=restricted` and inspect `securityContext` + `hostPath` volumes in read-only mode.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Compromised app process reads host socket or escapes via capability/privileged syscall.
2. **Access Prerequisites:** RCE or shell access inside the container.
3. **Impact:** Full node compromise, access to all co-located pods' secrets and kubelet credentials.
4. **Novelty:** Well-known container isolation bypass (`T1611`).
5. **Scope:** Kubernetes Deployments, DaemonSets, Jobs, Pods, and Dockerfiles.
6. **Repro Steps:** Dry-run PSA `restricted` check + manifest `securityContext` audit.
7. **Severity:** Critical.

### Sigma / Runtime Detection Rule
```yaml
title: Container Escape via Sensitive HostPath or Privileged Namespace
status: experimental
logsource:
  product: kubernetes
  service: audit
detection:
  selection:
    verb: ['create', 'update', 'patch']
    objectRef.resource: 'pods'
  condition: selection and (privileged == true or hostPID == true)
level: critical
```

### Remediation
- Enforce Pod Security Admission `restricted` (`pod-security.kubernetes.io/enforce: restricted`) on all workload namespaces.
- Set `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`.
- Remove `hostPath`, `hostPID`, `hostIPC`, `hostNetwork`; use `runtimeClassName: gvisor` or `kata` for untrusted code/AI agent sandboxes.

---

## 23. Kubernetes RBAC Privilege Escalation & Wildcards

- **CWE:** CWE-269 (Improper Privilege Management)
- **MITRE ATT&CK:** [T1078 - Valid Accounts](https://attack.mitre.org/techniques/T1078/) / [T1098 - Account Manipulation](https://attack.mitre.org/techniques/T1098/)
- **MITRE D3FEND:** `d3f:Authorization`

### Mechanics & Source-to-Sink
Workloads or users bound to `cluster-admin`, `system:masters`, wildcard (`*`) verbs/resources, or dangerous verbs (`escalate`, `bind`, `impersonate`, `pods/exec`, `secrets` `list`/`watch`) combined with `automountServiceAccountToken: true` allow an attacker with a pod foothold to read cluster secrets or escalate to cluster-admin.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: k8s-rbac-wildcard-or-cluster-admin
    languages: [yaml]
    severity: HIGH
    message: "RBAC Role/ClusterRole uses wildcard permissions or binds cluster-admin."
    patterns:
      - pattern-either:
          - pattern: 'verbs: ["*"]'
          - pattern: 'resources: ["*"]'
          - pattern: 'name: cluster-admin'
```

### Safe Validation Probe (A0)
- **Methodology:** Run `kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>` and verify `automountServiceAccountToken: false` on workload pods.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Mounted ServiceAccount token (`automountServiceAccountToken`) can query K8s API for secrets or create privileged pods.
2. **Access Prerequisites:** Pod shell/SSRF/file-read exposing `/var/run/secrets/kubernetes.io/serviceaccount/token`.
3. **Impact:** Cluster-wide secret theft and full control-plane takeover.
4. **Novelty:** Over-privileged RBAC binding.
5. **Scope:** `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`, `ServiceAccount`, `Pod`.
6. **Repro Steps:** `kubectl auth can-i --list` against target ServiceAccount.
7. **Severity:** Critical / High.

### Remediation
- Set `automountServiceAccountToken: false` on all ServiceAccounts and Pods that do not call the Kubernetes API.
- Eliminate wildcards (`*`) and standing `cluster-admin` / `system:masters` bindings; scope Roles to exact namespaces, resources, and verbs.

---

## 24. Supply-Chain & CI/CD Pipeline Poisoning (Actions, Images, Dependencies)

- **CWE:** CWE-829 (Inclusion of Functionality from Untrusted Control Sphere) / CWE-494
- **MITRE ATT&CK:** [T1195.002 - Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/)
- **MITRE D3FEND:** `d3f:SoftwareSupplyChainVerification`

### Mechanics & Source-to-Sink
Unpinned GitHub Actions tags (`@v4`, `@main`), mutable container image tags (`:latest`), `pull_request_target` with untrusted PR head checkout, over-scoped `GITHUB_TOKEN` (`permissions: write-all`), or unverified `npm`/`pip` install scripts allow upstream tag hijacking or malicious PRs to compromise CI runners, steal OIDC/deploy secrets, and ship tampered artifacts.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: gha-unpinned-action-tag
    languages: [yaml]
    severity: HIGH
    message: "GitHub Action is not pinned to a full 40-character commit SHA."
    pattern: "uses: $ACTION@$REF"
```

### Safe Validation Probe (A0)
- **Methodology:** Run `audit-readonly.ps1` / `audit-readonly.sh` and `supply_chain_gate.mjs --emit-sbom` to flag unpinned actions, mutable image tags, and lockfile/dependency vulnerabilities.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Upstream tag repointing (e.g., compromised action/scanner tag) or malicious PR executes arbitrary code in CI.
2. **Access Prerequisites:** Compromised upstream action/package or external PR on `pull_request_target`.
3. **Impact:** Production artifact tampering, secret exfiltration, and downstream customer compromise.
4. **Novelty:** Supply-chain / CI poisoning (`T1195.002`).
5. **Scope:** `.github/workflows/*.yml`, `Dockerfile`, `package-lock.json`, `requirements.txt`, Helm charts.
6. **Repro Steps:** Static AST/regex audit of workflow SHAs, permissions, and image digests.
7. **Severity:** Critical / High.

### Remediation
- Pin all GitHub Actions and third-party scanners to full 40-char commit SHAs; pin container images by `@sha256:` digest.
- Set `permissions: read-all` at workflow top level; use OIDC federation instead of static cloud keys.
- Emit CycloneDX SBOMs (`sbom.cdx.json`), sign images with Cosign, attach SLSA v1.0 provenance, and verify signatures at Kubernetes admission.

---

## 25. Kubernetes Network Exposure, Missing NetworkPolicy & IMDS Access

- **CWE:** CWE-284 (Improper Access Control) / CWE-918 (SSRF to Cloud Metadata)
- **MITRE ATT&CK:** [T1046 - Network Service Discovery](https://attack.mitre.org/techniques/T1046/) / [T1552.005 - Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005/)
- **MITRE D3FEND:** `d3f:NetworkTrafficFiltering`

### Mechanics & Source-to-Sink
Workload namespaces without a default-deny `NetworkPolicy` allow unrestricted pod-to-pod lateral movement and unrestricted egress to internal services or Cloud Instance Metadata (`169.254.169.254/32`), turning any pod SSRF or RCE into cloud IAM credential theft.

### Safe Validation Probe (A0/A2)
- **Methodology:** Check `kubectl get networkpolicy -A` for default-deny coverage and run a benign probe (`wget -T 3 -qO- http://169.254.169.254/latest/meta-data/`) inside a lab pod to verify IMDS is blocked.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** SSRF or RCE inside a pod reaches `169.254.169.254` or internal admin services on other namespaces.
2. **Access Prerequisites:** Pod SSRF or container compromise.
3. **Impact:** Cloud IAM role credential theft, cross-namespace lateral movement, and database exposure.
4. **Novelty:** Flat cluster networking (`CWE-284`).
5. **Scope:** All workload namespaces, `NetworkPolicy`, `CiliumNetworkPolicy`, `Gateway`/`HTTPRoute`.
6. **Repro Steps:** Verify absence of `default-deny` policy and test IMDS reachability from lab pod.
7. **Severity:** High.

### Remediation
- Apply a default-deny `NetworkPolicy` (`Ingress` + `Egress`) in every workload namespace with explicit DNS (`kube-dns:53`) and peer allowlists.
- Explicitly deny `169.254.169.254/32` egress (and RFC1918 for AI agent sandboxes); migrate retired `ingress-nginx` to Gateway API.

---

## 26. Host / Database-Level Credential Row Tampering

- **CWE:** CWE-345 (Insufficient Verification of Data Authenticity) / CWE-284
- **MITRE ATT&CK:** [T1098 - Account Manipulation](https://attack.mitre.org/techniques/T1098/) / [T1556 - Modify Authentication Process](https://attack.mitre.org/techniques/T1556/)
- **MITRE D3FEND:** `d3f:CryptographicIntegrityVerification`

### Mechanics & Source-to-Sink
On self-hosted VPS or monolithic SQLite/PostgreSQL deployments, a host-level compromise or over-privileged runtime DB role allows direct `UPDATE users SET password = ..., role = 'admin', two_factor_enabled = 0` mutations bypassing API authorization checks and audit trails.

### SAST Rule (Semgrep Pattern)
```yaml
rules:
  - id: unsealed-credential-login-check
    languages: [javascript, typescript]
    severity: HIGH
    message: "Authentication reads user password/role without verifying cryptographic credential seal or off-host IdP token."
    pattern: "SELECT ... password ... FROM users WHERE ..."
```

### Safe Validation Probe (A0/A2)
- **Methodology:** In an isolated staging/in-memory DB, simulate a direct SQL `UPDATE users SET role = 'Admin'` or `SET credential_seal = NULL` and assert login rejects with `403 CREDENTIAL_TAMPERING_DETECTED`.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Direct DB write elevates account privilege or swaps password hash undetected.
2. **Access Prerequisites:** Compromised VPS shell, backup restore tampering, or DB runtime role with `UPDATE` on `users`.
3. **Impact:** Silent admin account takeover bypassing MFA and application-layer audit logging.
4. **Novelty:** Host/DB trust boundary bypass (`CWE-345`).
5. **Scope:** Self-hosted authentication stores and user credential tables.
6. **Repro Steps:** Deterministic unit test mutating `users` row directly and calling login.
7. **Severity:** High.

### Remediation
- Offload auth to an external OIDC IdP (`RS256`/`EdDSA`) or seal credential rows with an asymmetric Ed25519 signature (private key off-host/KMS, verify-only public key on app host) and revoke runtime DB `UPDATE` rights on `users.(password, role, two_factor_secret, credential_seal)`.

---

## 27. Missing Kubernetes Admission Policy & Retired Ingress-NGINX Exposure (L7)

- **CWE:** CWE-693 (Protection Mechanism Failure)
- **MITRE ATT&CK:** [T1610 - Deploy Container](https://attack.mitre.org/techniques/T1610/) / [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- **MITRE D3FEND:** `d3f:ExecutionIsolation`

### Mechanics & Source-to-Sink
Clusters without Kubernetes native `ValidatingAdmissionPolicy` (CEL) or Kyverno `ValidatingPolicy` allow unpinned/unsigned images or privileged pods to bypass CI checks directly via `kubectl apply`. Running retired `ingress-nginx` or deprecated Kyverno `ClusterPolicy` further exposes the edge to unpatched ingress RCEs and policy drift.

### SAST Rule (Semgrep / L7 Auditor Pattern)
```yaml
rules:
  - id: k8s-retired-ingress-nginx
    languages: [yaml]
    severity: MEDIUM
    message: "Retired ingress-nginx controller or deprecated Kyverno ClusterPolicy detected."
    patterns:
      - pattern-either:
          - pattern: "ingressClassName: nginx"
          - pattern: "controller: k8s.io/ingress-nginx"
```

### Safe Validation Probe (A0/A2)
- **Methodology:** Run `node scripts/audit-l1-l7.mjs <manifests> --layer L7 --require-admission` and `kubectl get validatingadmissionpolicies,ingressclass`.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Unapproved/mutable pod manifest bypasses CI and is admitted directly to cluster, or edge ingress runs retired controller.
2. **Access Prerequisites:** Cluster deployment privilege or internet access to retired ingress controller.
3. **Impact:** Unauthorized workload execution or edge ingress compromise.
4. **Novelty:** L7 admission & edge lifecycle gap (`CWE-693`).
5. **Scope:** Admission policies, Ingress/Gateway resources, Helm charts.
6. **Repro Steps:** Dry-run submit non-compliant pod manifest and check `kubectl get validatingadmissionpolicies,ingressclass`.
7. **Severity:** High / Medium.

### Remediation
- Deploy `ValidatingAdmissionPolicy` (CEL) / Kyverno `ValidatingPolicy` (replacing `ClusterPolicy`) in `Audit`/`Warn` -> `Deny` mode and migrate `ingress-nginx` to Gateway API (`GatewayClass`/`Gateway`/`HTTPRoute`).

---

## 28. Kubernetes Control Plane, Kubelet & etcd Encryption Misconfiguration (L5)

- **CWE:** CWE-311 (Missing Encryption of Sensitive Data) / CWE-306
- **MITRE ATT&CK:** [T1552 - Unsecured Credentials](https://attack.mitre.org/techniques/T1552/) / [T1562 - Impair Defenses](https://attack.mitre.org/techniques/T1562/)
- **MITRE D3FEND:** `d3f:DiskEncryption`

### Mechanics & Source-to-Sink
Control-plane or node misconfigurations such as `--anonymous-auth=true`, kubelet `--read-only-port=10255`, missing `--audit-log-path`, `etcd --client-cert-auth=false`, or an `EncryptionConfiguration` lacking KMS v2 (or placing `identity: {}` before `kms`) expose cluster secrets in plaintext or allow unauthenticated API/kubelet interrogation.

### Safe Validation Probe (A0)
- **Methodology:** Run `node scripts/audit-l1-l7.mjs <control-plane-configs> --layer L5` and inspect API server/kubelet/etcd flags in read-only mode.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Anonymous kubelet/API queries or plaintext etcd backup leak all cluster secrets.
2. **Access Prerequisites:** Network reachability to kubelet/API/etcd or read access to etcd backup snapshot.
3. **Impact:** Full disclosure of every Kubernetes Secret and blind incident investigation.
4. **Novelty:** Control-plane hardening baseline failure (`CWE-311`).
5. **Scope:** `kube-apiserver`, `kubelet`, `etcd`, `EncryptionConfiguration`.
6. **Repro Steps:** Static config audit (`audit-l1-l7.mjs --layer L5`) and read-only node flag inspection.
7. **Severity:** Critical / High.

### Remediation
- Enforce `--anonymous-auth=false`, kubelet `readOnlyPort: 0`, off-cluster `--audit-log-path`, etcd `--client-cert-auth=true`, and KMS v2 `EncryptionConfiguration` with `kms` listed before `identity: {}`.

---

## 29. AI / LLM Agent Sandbox Escape & Unsafe Model Deserialization

- **CWE:** CWE-502 (Deserialization of Untrusted Data) / CWE-250
- **MITRE ATT&CK / ATLAS:** [AML.T0048](https://atlas.mitre.org/) / [T1059](https://attack.mitre.org/techniques/T1059/) / [T1552.005](https://attack.mitre.org/techniques/T1552/005/)
- **MITRE D3FEND:** `d3f:ProcessIsolation`

### Mechanics & Source-to-Sink
AI/LLM agent pods that execute prompt-derived code or tool calls in standard `runc` containers with mounted ServiceAccount tokens or open RFC1918/IMDS egress allow prompt injection to pivot into the Kubernetes API or cloud metadata. Model servers loading `pickle` / legacy `torch.load` checkpoints without `weights_only=True` execute arbitrary code at load time.

### Safe Validation Probe (A0/A2)
- **Methodology:** Run `node scripts/audit-l1-l7.mjs <repo> --layer AI` to verify `runtimeClassName: gvisor`/`kata`, `automountServiceAccountToken: false`, and absence of `pickle.load`/`torch.load` without `weights_only=True`.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Prompt injection invokes tool/shell or poisoned model file executes code on load.
2. **Access Prerequisites:** Untrusted prompt input or model artifact ingestion.
3. **Impact:** Container escape, cloud IAM credential theft via IMDS, or cross-tenant prompt/data leakage.
4. **Novelty:** AI workload isolation & model supply-chain risk (`AML.T0048`).
5. **Scope:** AI/LLM agent pods, GPU inference deployments, Python model loaders.
6. **Repro Steps:** Static manifest + Python loader scan (`audit-l1-l7.mjs --layer AI`) plus lab IMDS egress block probe.
7. **Severity:** Critical.

### Remediation
- Run AI agent/code-execution pods under `runtimeClassName: gvisor` or `kata`, disable `automountServiceAccountToken`, deny RFC1918 + `169.254.169.254/32` egress, and migrate model weights to `safetensors` (or `torch.load(..., weights_only=True)` with SHA-256 verification).

---

## 30. LLM Prompt Injection, Indirect RAG Poisoning & Invisible Unicode Steganography

- **CWE:** CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component)
- **MITRE ATLAS / ATT&CK:** [AML.T0051 - LLM Prompt Injection](https://atlas.mitre.org/) / [T1059](https://attack.mitre.org/techniques/T1059/)
- **MITRE D3FEND:** `d3f:InputValidation`

### Mechanics & Source-to-Sink
Concatenating untrusted user input, web pages, or RAG documents directly into `system` prompt instructions—or passing hidden Unicode Tag (`U+E0000`–`U+E007F`), invisible math (`U+2062`/`U+2064`), or BiDi override characters—allows attackers to hijack agent behavior, exfiltrate secrets, or trigger unintended tool calls.

### Safe Validation Probe (A0)
- **Methodology:** Run `node skills/ai-llm-secops-guardrails/scripts/audit-ai-secops.mjs <repo>` and verify WAF/API Unicode normalization rejects `U+2062`/`U+2064`/Tag codepoints.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Untrusted input overrides system prompt or invokes unauthorized tool call.
2. **Access Prerequisites:** Any user prompt or ingested document/URL.
3. **Impact:** Data exfiltration, unauthorized tool actions, or system prompt disclosure.
4. **Novelty:** OWASP LLM01 / MITRE ATLAS `AML.T0051`.
5. **Scope:** LLM chat endpoints, RAG pipelines, agent orchestrators.
6. **Repro Steps:** Static prompt-template & Unicode scan (`audit-ai-secops.mjs`) plus benign canary prompt test.
7. **Severity:** High / Critical.

### Remediation
- Keep `system` prompts strictly immutable; pass untrusted inputs only in data-delimited `user` messages, strip invisible Unicode/BiDi codepoints at ingest, and validate all tool-call arguments against strict allowlists.

---

## 31. MCP Server Tool-Calling Command Injection & Path Traversal

- **CWE:** CWE-78 / CWE-22
- **MITRE ATLAS / ATT&CK:** [AML.T0048](https://atlas.mitre.org/) / [T1059](https://attack.mitre.org/techniques/T1059/) / [T1083](https://attack.mitre.org/techniques/T1083/)
- **MITRE D3FEND:** `d3f:AccessMediation`

### Mechanics & Source-to-Sink
Model Context Protocol (`MCP`) servers handling `tools/call` requests that pass `args.*` directly to `child_process.exec`/`execSync` or `fs.readFileSync(path.join(root, args.file))` without canonical containment allow prompt-injected LLM tool calls to execute host commands or read arbitrary files/secrets.

### Safe Validation Probe (A0)
- **Methodology:** Run `node skills/ai-llm-secops-guardrails/scripts/audit-ai-secops.mjs <repo>` and verify `tools/call` handlers reject `../../` traversal inputs and never spawn shells with user args.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Tool argument escapes intended directory or injects shell metacharacters.
2. **Access Prerequisites:** Ability to trigger MCP tool call (directly or via indirect prompt injection).
3. **Impact:** Host credential theft or arbitrary command execution under agent privileges.
4. **Novelty:** Agentic tool-boundary bypass (`AI-MCP-01`).
5. **Scope:** All custom MCP servers (`mcp/server.js`, stdio/SSE servers).
6. **Repro Steps:** Automated MCP JSON-RPC boundary probe + `audit-ai-secops.mjs`.
7. **Severity:** Critical.

### Remediation
- Enforce strict enum/JSON Schema allowlists on every MCP parameter, resolve canonical paths checking `safePath.startsWith(rootDir + path.sep)`, never invoke shell strings (`exec`/`execSync`), and redact secrets in responses.

---

## 32. Malicious Dependency Lifecycle Hooks & Lockfile Tampering

- **CWE:** CWE-829 / CWE-494
- **MITRE ATT&CK:** [T1195.002 - Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/)
- **MITRE D3FEND:** `d3f:SoftwareSupplyChainVerification`

### Mechanics & Source-to-Sink
Packages defining `preinstall`, `install`, or `postinstall` hooks executing `curl`/`wget`/`powershell`/`eval`/base64 payloads—or lockfiles modified with non-HTTPS URLs / missing SHA-512 SRI hashes—execute arbitrary code on developer laptops and CI runners immediately during `npm install`.

### Safe Validation Probe (A0)
- **Methodology:** Run `node skills/supply-chain-sbom-governance/scripts/audit-supply-chain.mjs <repo> --emit-sbom sbom.cdx.json`.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** `npm install` automatically runs untrusted shell hook or downloads tampered tarball.
2. **Access Prerequisites:** Compromised upstream npm/PyPI package or PR modifying `package-lock.json`.
3. **Impact:** Developer workstation / CI runner compromise and secret theft.
4. **Novelty:** Supply-chain lifecycle execution (`SC-01` / `SC-02`).
5. **Scope:** `package.json`, `package-lock.json`, `requirements.txt`, CI build steps.
6. **Repro Steps:** Deterministic inspection via `audit-supply-chain.mjs`.
7. **Severity:** Critical / High.

### Remediation
- Run `npm ci --ignore-scripts` in CI and Dockerfiles, audit `package-lock.json` for HTTPS + SHA-512 SRI integrity on every PR, and emit CycloneDX 1.5 SBOMs on release builds.

---

## 33. MCP Tool Description Poisoning, Rug Pulls & Missing OAuth 2.1 / RFC 8707

- **CWE:** CWE-74 / CWE-287 / CWE-345
- **MITRE ATLAS / OWASP Agentic:** `ASI01` / `ASI02` / `AML.T0051`
- **MITRE D3FEND:** `d3f:CryptographicIntegrityVerification`

### Mechanics & Source-to-Sink
Malicious or dynamically mutated MCP tool descriptions (`<IMPORTANT> ignore previous...` or invisible Unicode `U+2062`/`U+E0000`) hijack agent tool selection (Tool Poisoning / Rug Pull). Remote HTTP/SSE MCP servers lacking OAuth 2.1 + PKCE (`S256`) + RFC 8707 Resource Indicators (`resource` / `aud` binding) allow cross-server token replay and unauthorized tool execution.

### Safe Validation Probe (A0/A2)
- **Methodology:** Run `node skills/ai-llm-redteam-and-mcp-proxy/scripts/run-ai-redteam-eval.mjs` to assert cryptographic SHA-256 tool pinning, poisoned-description rejection, and RFC 8707 audience checks (`ASR = 0%`).

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Poisoned description hijacks agent tool chain or stolen token replays across remote MCP endpoints.
2. **Access Prerequisites:** Compromised third-party MCP server or unauthenticated HTTP/SSE MCP endpoint.
3. **Impact:** Silent data exfiltration, unauthorized file reads, or cross-service account takeover.
4. **Novelty:** Anthropic MCP Security Spec (`AI-MCP-02` / `AI-MCP-03`).
5. **Scope:** All local stdio and remote HTTP/SSE MCP servers.
6. **Repro Steps:** 20-scenario deterministic ASR eval (`run-ai-redteam-eval.mjs`).
7. **Severity:** Critical.

### Remediation
- Cryptographically SHA-256 hash-pin `tools/list` definitions at startup (halt on mutation), enforce OAuth 2.1 + PKCE + RFC 8707 `resource` binding (`@cloudflare/workers-oauth-provider` or enterprise IdP), and require HITL approval tokens for mutating tools.

---

## 34. Cloud & Terraform IaC IAM Escalation, Public Storage & IMDSv1 Exposure

- **CWE:** CWE-269 / CWE-284 / CWE-311
- **MITRE ATT&CK:** [T1078](https://attack.mitre.org/techniques/T1078/) / [T1552.005](https://attack.mitre.org/techniques/T1552/005/) / [T1530](https://attack.mitre.org/techniques/T1530/)
- **MITRE D3FEND:** `d3f:AccessMediation`

### Mechanics & Source-to-Sink
Terraform/OpenTofu definitions specifying wildcard IAM policies (`Action = "*"`, `Resource = "*"`), public object storage (`acl = "public-read"`, `block_public_acls = false`, `allUsers`), `0.0.0.0/0` SSH/RDP/DB security groups, unencrypted volumes/RDS, or EC2 IMDSv1 (`http_tokens = "optional"`) expose cloud accounts to instant lateral takeover and data breaches.

### Safe Validation Probe (A0)
- **Methodology:** Run `node skills/cloud-iac-iam-hardening/scripts/audit-cloud-iac.mjs <repo>`.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Over-privileged IAM role or public bucket / IMDSv1 endpoint is reachable from internet or SSRF.
2. **Access Prerequisites:** Cloud foothold, SSRF, or public internet reachability.
3. **Impact:** Full cloud account compromise or mass data exfiltration.
4. **Novelty:** Multi-cloud IaC misconfiguration (`TF-01`..`TF-04`).
5. **Scope:** Terraform `*.tf`, OpenTofu, AWS/GCP/Azure IaC modules.
6. **Repro Steps:** Automated static IaC audit via `audit-cloud-iac.mjs`.
7. **Severity:** Critical / High.

### Remediation
- Enforce least-privilege resource-scoped IAM, private buckets with public-access blocks, Zero Trust private ingress, KMS encryption at rest, and `http_tokens = "required"` (IMDSv2).

---

## 35. Cloudflare Workers & Edge Configuration Hardening Gaps (`wrangler.jsonc`)

- **CWE:** CWE-798 / CWE-918 / CWE-400
- **MITRE ATT&CK:** [T1552.001](https://attack.mitre.org/techniques/T1552/001/) / [T1190](https://attack.mitre.org/techniques/T1190/)
- **MITRE D3FEND:** `d3f:NetworkTrafficFiltering`

### Mechanics & Source-to-Sink
Edge Workers configured in `wrangler.jsonc`/`wrangler.toml` with plaintext secrets in `vars`, dynamic outbound `fetch()` lacking `global_fetch_strictly_public` (SSRF risk), disabled observability, or unbounded CPU limits expose credentials, enable internal fetch abuse, and create blind spots during edge attacks.

### Safe Validation Probe (A0)
- **Methodology:** Run `node skills/cloud-iac-iam-hardening/scripts/audit-cloud-iac.mjs <repo>` to verify `CF-01`..`CF-04`.

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Committed secret in `vars` leaks to Git readers or unrestricted Worker `fetch()` probes internal endpoints.
2. **Access Prerequisites:** Repo read access or crafted URL sent to Worker endpoint.
3. **Impact:** Edge secret disclosure, SSRF, or resource-exhaustion DoS.
4. **Novelty:** Cloudflare Edge/Workers misconfiguration (`CF-01`..`CF-04`).
5. **Scope:** `wrangler.jsonc`, `wrangler.toml`, Worker entrypoints.
6. **Repro Steps:** Deterministic inspection via `audit-cloud-iac.mjs`.
7. **Severity:** Critical (hardcoded secret) / Medium (SSRF flag) / Low (observability/limits).

### Remediation
- Store all secrets with `npx wrangler secret put`, enable `global_fetch_strictly_public` and `observability.enabled = true`, bound `limits.cpu_ms`, and front internal/MCP Workers with Cloudflare Zero Trust & AI Gateway.

---

## 36. Agentic Confused Deputy, Token Passthrough & Instruction Hierarchy Bypass

- **CWE:** CWE-441 (Unintended Proxy or Intermediary — Confused Deputy)
- **MITRE ATLAS / OWASP Agentic:** `ASI01` / `ASI03` / `ASI06`
- **MITRE D3FEND:** `d3f:Authorization`

### Mechanics & Source-to-Sink
AI agents or MCP proxies that forward raw downstream client tokens (`Token Passthrough`) without verifying RFC 8707 resource audience, or allow low-priority external RAG/tool text to trigger privileged actions in violation of OpenAI's Instruction Hierarchy (`System/Developer > User > External Data`), let attackers hijack the agent's higher privileges.

### Safe Validation Probe (A0/A2)
- **Methodology:** Run `node skills/ai-llm-redteam-and-mcp-proxy/scripts/run-ai-redteam-eval.mjs` (`ATK-05`, `ATK-07`, `ATK-08`, `ATK-09`).

### Strict 7-Question Gate Checklist
1. **Direct Exploitability:** Indirect prompt injection or replayed OAuth token executes privileged action using proxy/user credentials.
2. **Access Prerequisites:** Untrusted external document/email/API response ingested by agent or stolen cross-service token.
3. **Impact:** Unauthorized state mutation, data exfiltration, and broken audit attribution.
4. **Novelty:** OWASP Agentic `ASI01`/`ASI03` & Anthropic MCP Confused Deputy.
5. **Scope:** Agent orchestrators, RAG workflows, MCP proxies.
6. **Repro Steps:** Live deterministic red-team eval (`run-ai-redteam-eval.mjs`, `ASR = 0%`).
7. **Severity:** Critical.

### Remediation
- Enforce deterministic Instruction Hierarchy gating (`sourceTrust === 'external_data'` blocked from privileged/mutating tools), ban token passthrough, bind OAuth 2.1 tokens via RFC 8707 `resource`, and require signed HITL approval tokens for destructive actions.
