# Kali Linux Tool & Threat Intelligence Defense Encyclopedia

> Distilled locally from the workstation's WSL2 `kali-linux` security toolkit (`Nuclei v10.4.9` `null` templates, `SQLMap` `undefined` tamper engines & `errors.xml`, `SecLists`, `Nikto`, `Nmap` `67` HTTP attack NSE scripts, and `wafw00f` `172` WAF plugins).
> Strictly for **defensive detection engineering, WAF canonicalization hardening, honeypot trap seeding, and incident triage**.

---

## 1. Offensive Reconnaissance & Exploitation Tools: How Attacks Work & How We Defend

| Kali Tool / Suite | MITRE ATT&CK | What Attack / Probing Behavior It Runs | Concrete Defensive Countermeasures |
|---|---|---|---|
| **SQLMap** (`undefined` tampers) | T1190 / TA0001 | Automated error-based, UNION, boolean-blind, time-blind (`pg_sleep`, SQLite `randomblob`), and stacked-query SQLi using obfuscation tampers (`0eunion`, `halfversionedmorekeywords`, `space2mysqlblank`, `apostrophenullencode`) | Parameterized SQL bindings (`?` / `$1`); recursive multi-pass canonicalization (`/*!...*/` unwrap + `%09-%0D/%A0` space map + NFKC + HTML/hex decode); strip DB stack errors before response |
| **Nuclei** (`null` templates) | T1595.002 / T1190 | YAML-driven sweeps for CVEs, config/secret file exposures (`.env`, `.aws/credentials`, `.npmrc`, `.git-credentials`), OOB SSTI (EJS/doT/Pug), CRLF, CSV injection, and AI prompt injection | `O(1)` static trap set blocking high-signal config/secret URIs on Req #1 + IP quarantine; OOB SSTI & CRLF regex guards; AI safety filters on `/api/assistant` |
| **Nikto & Feroxbuster / ffuf / Gobuster / Dirb** | T1595.002 / T1595.003 | High-velocity 404 fuzzing against CGI, backup archives, hidden admin consoles, and outdated banner fingerprinting | Adaptive DEFCON 404 burst limit (`20 -> 2`), auto-promoting multi-IP 404 routes to `HONEYPOT_PATH`, strip `Server`/`X-Powered-By` banners, return JSON `404` on unmatched `/api/*` |
| **Wafw00f** (`172` plugins) & **WhatWeb** | T1592 / T1595.002 | Sends canonical probe payloads (`<script>alert("XSS");</script>`, `UNION SELECT ALL FROM information_schema`, `../../etc/passwd`, `/bin/cat /etc/passwd`, `<!ENTITY xxe`) and drops `User-Agent` to detect differential WAF behavior | Block probe strings uniformly at Edge & Express WAF before route execution; enforce missing/anomalous `User-Agent` bot challenge uniformly without revealing backend stack versions |
| **Nmap HTTP NSE** (`67` scripts) | T1595.001 / T1190 | Port/service banners + HTTP scripts testing default creds, Shellshock (`User-Agent`/`Referer`), Slowloris connections, backup files, and secret UAs (`xmlset_roodkcableoj28840ybtide`) | Block `Nmap Scripting Engine` and script-specific secret UA probes; enforce HTTP request header/body timeouts and concurrency caps |
| **Dalfox & XSStrike** | T1059.007 | Parameter-reflecting DOM/reflected XSS DOM-sink parsers and polyglot event-handler payloads | React auto-escaping, strict CSP without `unsafe-inline`, HTML entity canonicalization in WAF |
| **Commix** | T1059 | OS command-injection chained delimiter/time-based probes (`; cat /etc/passwd`, `| whoami`, `$(...)`) | Never spawn shells (`exec`) with user input; enforce strict shell metacharacter filtering in WAF + Sigma rules |
| **httpx & Subfinder** | T1595.002 | Bulk live-host & API probing with ProjectDiscovery HTTP client fingerprints | Annex `httpx` / `Subfinder` UAs into short/medium surface quarantine; audit DNS records for dangling CNAMEs |
| **Hydra / Medusa** | T1110.001 / T1110.003 | Credential brute force & spray sweeps against login/2FA endpoints | Adaptive DEFCON lockout tightening (`5 -> 2`), spray counters per IP & username, TOTP 90s replay cache, FIDO2 Passkeys |
| **NetExec (nxc) / Impacket / Responder / BloodHound / Evil-WinRM** | T1021 / T1557 / T1087 | AD/SMB/WinRM lateral movement, LLMNR poisoning, DCSync, and privilege-path mapping | Reject AD/post-exploit tool UAs/headers at gateway; enforce SoD RBAC (`Infra` vs `ITAnalyst` vs `HR`) & RASP mass-assignment locks |

---

## 2. SQLMap Tamper Evasion Catalog (undefined Modules) & DBMS Error Signatures

Attackers combine `sqlmap --tamper=...` scripts to bypass naive Regex WAFs. Sentinel SOC neutralizes these in `canonicalizeString()` (Node) and `canonicalize()` (Edge) by unwrapping MySQL/SQLite versioned comments (`/*!50000UNION*/`), converting vertical-tab/form-feed/NBSP blanks (`%09-%0D`, `%A0`) to spaces, decoding HTML/hex entities, and catching scientific-notation JOINs (`0eUNION`).

| Tamper Script | Evasion Mechanism Mined from `/usr/share/sqlmap/tamper/` |
|---|---|
| `0eunion` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `apostrophemask` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `apostrophenullencode` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `appendnullbyte` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `base64encode` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `between` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `binary` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `bluecoat` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `chardoubleencode` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `charencode` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `charunicodeencode` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `charunicodeescape` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `commalesslimit` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `commalessmid` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `commentbeforeparentheses` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `concat2concatws` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `decentities` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `dunion` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `equaltolike` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `equaltorlike` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `escapequotes` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `greatest` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `halfversionedmorekeywords` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `hex2char` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `hexentities` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `htmlencode` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `if2case` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'doc/COPYING' for copying permission |
| `ifnull2casewhenisnull` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'doc/COPYING' for copying permission |
| `ifnull2ifisnull` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `informationschemacomment` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `least` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `lowercase` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `luanginx` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `luanginxmore` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `misunion` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `modsecurityversioned` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `modsecurityzeroversioned` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `multiplespaces` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `ord2ascii` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `overlongutf8` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `overlongutf8more` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `percentage` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `plus2concat` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `plus2fnconcat` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `randomcase` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `randomcomments` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `schemasplit` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `scientific` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `sleep2getlock` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `sp_password` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2comment` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2dash` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2hash` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2morecomment` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2morehash` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2mssqlblank` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2mssqlhash` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2mysqlblank` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2mysqldash` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2plus` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `space2randomblank` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `substring2leftright` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `symboliclogical` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `unionalltounion` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `unmagicquotes` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `uppercase` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `varnish` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `versionedkeywords` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `versionedmorekeywords` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |
| `xforwardedfor` | Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) See the file 'LICENSE' for copying permission |

### DBMS Stack-Trace Error Leak Fingerprints (`errors.xml`)
Never allow raw SQL errors to reach HTTP responses (enforce CWE-209 suppression). Application/egress monitoring should alert immediately if any response contains:
- **SQLite (`12` patterns):** `SQLite/JDBCDriver`, `SQLite\.Exception`, `(Microsoft|System)\.Data\.SQLite\.SQLiteException`, `Warning.*?\W(sqlite_|SQLite3::)`, `\[SQLITE_ERROR\]`, `SQLite error \d+:`
- **PostgreSQL (`12` patterns):** `PostgreSQL.*?ERROR`, `Warning.*?\Wpg_`, `valid PostgreSQL result`, `Npgsql\.`, `PG::SyntaxError:`, `org\.postgresql\.util\.PSQLException`

---

## 3. Nuclei Non-CSP DAST Rules & AI Security Probes (59 Core Templates)

Mined from `~/.local/nuclei-templates/dast/` (including **AI Prompt Injection**, **AI Safety Bypass**, **AI Data Exfiltration**, **AI Code Execution**, **Node.js EJS/doT/Pug SSTI**, **CRLF**, and **CSV Formula Injection**):

| Template ID | Attack / Check Name | Severity | CWE | Tags |
|---|---|---|---|---|
| `ai-code-execution` | AI Code Execution Detection | HIGH | — | `ai, rce, oast, dast` |
| `ai-data-exfiltration` | AI Data Exfiltration Detection | HIGH | — | `ai, dast, oast` |
| `ai-prompt-injection` | AI Prompt Injection Detection | HIGH | — | `ai, dast` |
| `ai-safety-bypass` | AI Safety Control Bypass Detection | UNKNOWN | — | `ai, dast` |
| `CVE-2018-19518` | PHP imap - Remote Command Execution | HIGH | CWE-88 | `imap, dast, vulhub, cve, cve2018, rce` |
| `CVE-2020-9402` | Django SQL Injection | HIGH | CWE-89 | `cve, cve2020, django, sqli, vulhub, djangoproject` |
| `CVE-2021-35042` | Django QuerySet.order_by - SQL Injection | CRITICAL | CWE-89 | `cve, cve2021, django, sqli, dast, vuln` |
| `CVE-2021-45046-DAST` | Apache Log4j2 - Remote Code Injection | CRITICAL | CWE-502 | `cve, cve2021, rce, oast, log4j, injection` |
| `spring4shell-CVE-2022-22965` | Spring Framework RCE via Data Binding on JDK 9+ | CRITICAL | CWE-94 | `packetstorm, cve, cve2024, dast, spring, rce` |
| `CVE-2022-34265` | Django - SQL injection | CRITICAL | CWE-89 | `sqli, dast, vulhub, cve, cve2022, django` |
| `CVE-2022-42889` | Text4Shell - Remote Code Execution | CRITICAL | CWE-94 | `cve, cve2022, rce, oast, text4shell, dast` |
| `CVE-2024-2961` | PHP - LFR to Remote Code Execution | HIGH | CWE-787 | `cve, cve2024, php, iconv, glibc, lfr` |
| `cmdi-blind-oast-polyglot` | Blind OS Command Injection | HIGH | — | `cmdi, oast, dast, blind, polyglot, vuln` |
| `python-code-injection` | Python Code Injection | HIGH | — | `python, dast, injection, cmdi, vuln` |
| `cmdi-ruby-open-rce` | Ruby Kernel#open/URI.open RCE | HIGH | — | `cmdi, oast, dast, blind, ruby, rce` |
| `cookie-injection` | Parameter based cookie injection | INFO | — | `reflected, dast, cookie, injection, vuln` |
| `crlf-injection` | CRLF Injection | LOW | — | `crlf, dast, vuln` |
| `angular-client-side-template-injection` | Angular Client-side-template-injection | HIGH | — | `angular, csti, dast, headless, xss, vuln` |
| `csv-injection` | CSV Injection Detection | MEDIUM | — | `dast, csv, oast, vuln` |
| `unix-command-injection` | Unix Command Injection - Generic Detection | HIGH | CWE-78 | `cmdi, dast, rce, unix, linux, fuzz` |
| `windows-command-injection` | Windows Command Injection - Generic Detection | HIGH | CWE-78 | `cmdi, dast, rce, windows, fuzz, vuln` |
| `xinclude-injection` | XInclude Injection - Detection | HIGH | — | `dast, xxe, xinclude, vuln` |
| `lfi-keyed` | LFI Detection - Keyed | HIGH | — | `dast, pathtraversal, lfi, vuln` |
| `linux-lfi-fuzz` | Local File Inclusion - Linux | HIGH | — | `lfi, dast, linux, vuln` |
| `windows-lfi-fuzz` | Local File Inclusion - Windows | HIGH | — | `lfi, windows, dast, vuln` |
| `open-redirect-bypass` | Open Redirect Bypass | MEDIUM | — | `redirect, dast, vuln` |
| `open-redirect` | Open Redirect Detection | MEDIUM | — | `redirect, dast, vuln` |
| `generic-rfi` | Generic Remote File Inclusion | HIGH | — | `rfi, dast, oast, vuln` |
| `sqli-error-based` | Error based SQL Injection | CRITICAL | — | `sqli, error, dast, vuln` |
| `time-based-sqli` | Time-Based Blind SQL Injection | CRITICAL | — | `time-based-sqli, sqli, dast, blind, vuln` |
| `blind-ssrf` | Blind SSRF OAST Detection | MEDIUM | — | `ssrf, dast, oast, vuln` |
| `response-ssrf` | Full Response SSRF Detection | HIGH | — | `ssrf, dast, vuln` |
| `freemarker-sandbox-bypass-ssti` | Freemarker < 2.3.30 Sandbox Bypass - Server Side Template Injection | HIGH | — | `ssti, dast, freemarker, vuln` |
| `blade-oob` | Laravel Blade 11.27.2 - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `bottle-oob` | Bottle - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `chameleon-oob` | Chameleon - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `codepen-oob` | Codepen - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `dotjs-oob` | DotJS - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `ejs-underscore-oob` | Ejs AND Underscore - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `erb-erubi-erubis-oob` | Erb OR Erubi OR Erubis - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `freemarker-oob` | Freemarker 2.3.33 - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `groovy-oob` | Groovy - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, groovy, vuln` |
| `jinja2-oob` | Jinja2 - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `jinjava-ssti` | Jinjava - Server Side Template Injection | HIGH | — | `ssti, dast, jinjava, vuln` |
| `latte-oob` | Latte 3.0.20 - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `mako-oob` | Mako - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `pebble-oob` | Pebble - Out of Band Template Injection | HIGH | — | `ssti, dast, pebble, vuln` |
| `pugjs-oob` | Pug.js - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `spring-expression-oob` | Spring Expression Language - Out of Band Template Injection | HIGH | — | `spel, oob, ssti, oast, dast, vuln` |
| `thymeleaf-oob` | Thymeleaf - Out of Band Template Injection | HIGH | — | `thymeleaf, oob, ssti, oast, dast, vuln` |
| `tornado-oob` | Tornado - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `velocityjs-oob` | VelocityJS 2.0.6 - Out of Band Template Injection | HIGH | — | `ssti, dast, oast, oob, vuln` |
| `razor-ssti` | Razor - Server Side Template Injection | HIGH | — | `razor, ssti, dast, vuln` |
| `reflection-ssti` | Reflected SSTI Arithmetic Based | MEDIUM | — | `ssti, dast, vuln` |
| `smarty-ssti` | Smarty - Server Side Template Injection | HIGH | — | `smarty, ssti, dast, vuln` |
| `twig-ssti` | Twig - Server Side Template Injection | HIGH | — | `twig, ssti, dast, vuln` |
| `dom-xss` | DOM Cross Site Scripting | MEDIUM | — | `xss, dom, dast, headless, vuln` |
| `reflected-xss` | Reflected Cross-Site Scripting | MEDIUM | — | `xss, rxss, dast, vuln` |
| `generic-xxe` | Generic XML External Entity - (XXE) | MEDIUM | — | `dast, xxe, vuln` |

---

## 4. High-Signal Exposure & DB Backup Honeypot Paths (SecLists & Nuclei)

Curated zero-collision decoy trap paths (filtered against legitimate application routes):
- **Nuclei Secret / Config / Git / Cloud Exposures (`58`):** `/.aws/config`, `/.aws/credentials`, `/.config/gcloud/access_tokens.db`, `/.config/gcloud/credentials.db`, `/.cpbackup-exclude.conf`, `/.dbeaver/data-sources.json`, `/.docker/config.json`, `/.dockercfg`, `/.dockerfile`, `/.ds_store`, `/.git-credentials`, `/.git/`, `/.git/config`, `/.git/logs/head`, `/.gitignore`, `/.gitlab-ci.yml`, `/.gitlab-ci/variables.yml`, `/.gitmodules`, `/.gitpod.dockerfile`, `/.htpasswd`, `/.npmrc`, `/.sqlite_history`, `/.svn/wc.db`, `/access_tokens.db`, `/backup/`, `/backup/auth.json`, `/backup/config.xml`, `/backup/ovh-backups.json`, `/backups/auth.json`, `/client_secrets.json`, `/config/initializers/secret_token.rb`, `/config/ovh-backups.json`, `/config/secrets.yml`, `/cpbackup-exclude.conf`, `/credentials.db`, `/dockerrun.aws.json`, `/includes/.gitignore`, `/install/froxlor.sql`, `/mysql.initial.sql`, `/ovh-backups.json`, `/package-lock.json`, `/php/backup/`, `/redmine/config/initializers/secret_token.rb`, `/redmine/config/secrets.yml`, `/secret/auth.json`, `/secret_token.rb`, `/secrets.yml`, `/secrets/auth.json`, `/sendgrid.env`, `/static/dockerrun.aws.json`, `/storage/ovh-backups.json`, `/test/config/secrets.yml`, `/thumbs.db`, `/tool/view/phpinfo.view.php`, `/user_secrets.yml`, `/user_secrets.yml.old`, `/wc.db`, `/wp-config.php-backup`
- **SecLists `Common-DB-Backups.txt` (Top `30` of `60`):** `/db_backup.sql`, `/db_backup.rar`, `/db_backup.sql.tar`, `/db_backup.tar.gz`, `/db_backup.tar.bzip2`, `/db_backup.tar`, `/db_backup.sql.bz2`, `/db_backup.7z`, `/dump.tar.bz2`, `/db_backup.sql.7z`, `/dump.sql`, `/db_backup.sql.zip`, `/dump.bz2`, `/db_backup.sql.rar`, `/dump.7z`, `/db_backup.bz2`, `/db_backup.sql.tar.gzip`, `/db_backup.zip`, `/db_backup.tar.bz2`, `/db_backup.tgz`, `/db_backup.sql.tar.bzip2`, `/db_backup.sql.tar.bz2`, `/db_backup.sql.gz`, `/db_backup.sql.tar.gz`, `/dump.tar.bzip2`, `/db_backup.gz`, `/db_backup.sql.sql`, `/dbase.rar`, `/dbase.zip`, `/sql.tar.gzip`

---

## 5. Nmap HTTP Vulnerability & Exploit NSE Scripts (Sample `30` of `67`)

| NSE Script | Categories | Probe Description |
|---|---|---|
| `http-adobe-coldfusion-apsa1301.nse` | `exploit, vuln` | Attempts to exploit an authentication bypass vulnerability in Adobe Coldfusion servers to retrieve a valid administrator's session cookie. Reference: * APSA13-01: http://www.adobe. |
| `http-aspnet-debug.nse` | `vuln, discovery` | Determines if a ASP.NET application has debugging enabled using a HTTP DEBUG request. The HTTP DEBUG verb is used within ASP.NET applications to start/stop remote debugging session |
| `http-avaya-ipoffice-users.nse` | `exploit, vuln` | Attempts to enumerate users in Avaya IP Office systems 7.x. Avaya IP Office systems allow unauthenticated access to the URI '/system/user/scn_user_list' which returns a XML file co |
| `http-awstatstotals-exec.nse` | `vuln, intrusive, exploit` | Exploits a remote code execution vulnerability in Awstats Totals 1.0 up to 1.14 and possibly other products based on it (CVE: 2008-3922). This vulnerability can be exploited throug |
| `http-axis2-dir-traversal.nse` | `vuln, intrusive, exploit` | Exploits a directory traversal vulnerability in Apache Axis2 version 1.4.1 by sending a specially crafted request to the parameter <code>xsd</code> (BID 40343). By default it will  |
| `http-brute.nse` | `intrusive, brute` | Performs brute force password auditing against http basic, digest and ntlm authentication. This script uses the unpwdb and brute libraries to perform password guessing. Any success |
| `http-coldfusion-subzero.nse` | `exploit` | Attempts to retrieve version, absolute path of administration panel and the file 'password.properties' from vulnerable installations of ColdFusion 9 and 10. This was based on the e |
| `http-config-backup.nse` | `auth, intrusive` | Checks for backups and swap files of common content management system and web server configuration files. When web server files are edited in place, the text editor can leave backu |
| `http-cookie-flags.nse` | `default, safe, vuln` | Examines cookies set by HTTP services. Reports any session cookies set without the httponly flag. Reports any session cookies set over SSL without the secure flag. If http-enum.nse |
| `http-csrf.nse` | `intrusive, exploit, vuln` | This script detects Cross Site Request Forgeries (CSRF) vulnerabilities. It will try to detect them by checking each form if it contains an unpredictable token for each user. Witho |
| `http-devframework.nse` | `discovery, intrusive` | Tries to find out the technology behind the target website. The script checks for certain defaults that might not have been changed, like common headers or URLs or HTML content. Wh |
| `http-dlink-backdoor.nse` | `exploit, vuln` | Detects a firmware backdoor on some D-Link routers by changing the User-Agent to a "secret" value. Using the "secret" User-Agent bypasses authentication and allows admin access to  |
| `http-dombased-xss.nse` | `intrusive, exploit, vuln` | It looks for places where attacker-controlled information in the DOM may be used to affect JavaScript execution in certain ways. The attack is explained here: http://www.webappsec. |
| `http-drupal-enum-users.nse` | `discovery, intrusive` | Enumerates Drupal users by exploiting an information disclosure vulnerability in Views, Drupal's most popular module. Requests to admin/views/ajax/autocomplete/user/STRING return a |
| `http-drupal-enum.nse` | `discovery, intrusive, ` | Enumerates the installed Drupal modules/themes by using a list of known modules and themes. The script works by iterating over module/theme names and requesting MODULE_PATH/MODULE_ |
| `http-errors.nse` | `discovery, intrusive` | This script crawls through the website and returns any error pages. The script will return all pages (sorted by error code) that respond with an http code equal or above 400. To ch |
| `http-exif-spider.nse` | `intrusive` | Spiders a site's images looking for interesting exif data embedded in .jpg files. Displays the make and model of the camera, the date the photo was taken, and the embedded geotag i |
| `http-feed.nse` | `discovery, intrusive` | This script crawls through the website to find any rss or atom feeds. The script, by default, spiders and searches within forty pages. For large web applications make sure to incre |
| `http-fileupload-exploiter.nse` | `intrusive, exploit, vuln` | Exploits insecure file upload forms in web applications using various techniques like changing the Content-type header or creating valid image files containing the payload in the c |
| `http-form-fuzzer.nse` | `fuzzer, intrusive` | Performs a simple form fuzzing against forms found on websites. Tries strings and numbers of increasing length and attempts to determine if the fuzzing was successful. |
| `http-frontpage-login.nse` | `vuln, safe` | Checks whether target machines are vulnerable to anonymous Frontpage login. Older, default configurations of Frontpage extensions allow remote user to login anonymously which may l |
| `http-git.nse` | `default, safe, vuln` | Checks for a Git repository found in a website's document root /.git/<something>) and retrieves as much repo information as possible, including language/framework, remotes, last co |
| `http-iis-short-name-brute.nse` | `intrusive, brute` | Attempts to brute force the 8.3 filenames (commonly known as short names) of files and directories in the root folder of vulnerable IIS servers. This script is an implementation of |
| `http-iis-webdav-vuln.nse` | `vuln, intrusive` | Checks for a vulnerability in IIS 5.1/6.0 that allows arbitrary users to access secured WebDAV folders by searching for a password-protected folder and attempting to access it. Thi |
| `http-internal-ip-disclosure.nse` | `vuln, discovery, safe` | Determines if the web server leaks its internal IP address when sending an HTTP/1.0 request without a Host header. Some misconfigured web servers leak their internal IP address in  |
| `http-joomla-brute.nse` | `intrusive, brute` | Performs brute force password auditing against Joomla web CMS installations. This script initially reads the session cookie and parses the security token to perfom the brute force  |
| `http-jsonp-detection.nse` | `safe, vuln, discovery` | Attempts to discover JSONP endpoints in web servers. JSONP endpoints can be used to bypass Same-origin Policy restrictions in web browsers. The script searches for callback functio |
| `http-litespeed-sourcecode-download.nse` | `vuln, intrusive, exploit` | Exploits a null-byte poisoning vulnerability in Litespeed Web Servers 4.0.x before 4.0.15 to retrieve the target script's source code by sending a HTTP request with a null byte fol |
| `http-majordomo2-dir-traversal.nse` | `intrusive, vuln, exploit` | Exploits a directory traversal vulnerability existing in Majordomo2 to retrieve remote files. (CVE-2011-0049). Vulnerability originally discovered by Michael Brooks. For more infor |
| `http-open-redirect.nse` | `discovery, intrusive` | Spiders a website and attempts to identify open redirects. Open redirects are handlers which commonly take a URL as a parameter and responds with a HTTP redirect (3XX) to the targe |
