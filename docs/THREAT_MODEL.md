# Threat model

System: a public agency (case study) publishes person-level census data
(UCI Adult; second dataset UCI Bank Marketing) through this web app.

## Assets
| Asset | Where | Why it matters |
|---|---|---|
| Raw dataset with direct identifiers | `data/*.enc`, memory | full identities + sensitive values |
| Sensitive attribute (income / loan) | every release | what an attacker wants to learn |
| Published releases | `instance/releases/*.csv.enc` | public, so they must already be safe |
| Master key | `instance/master.key` | decrypts everything at rest |
| Accounts, TOTP secrets | `instance/users.json.enc` | control who can publish |
| Audit log | `instance/audit.log` | evidence for incident response |

## Adversaries
1. **Outside linker** (main threat). Has the public release plus an
   external register (a voter list) with names and the same quasi-identifiers.
2. **Curious data user** (researcher role). Tries to run attacks or download
   unpublished data.
3. **Insider** (analyst) tries to publish a weak release or hide their actions.
4. **Network or web attacker**: session theft, CSRF, XSS, password guessing.

## STRIDE (system) and LINDDUN (privacy) mapping
| Threat | Example | Control built | Where |
|---|---|---|---|
| Linkability / Identifiability (LINDDUN) | unique QI combination matched to a register name | generalisation + suppression + k-anonymity | `core/anonymize.py` |
| Disclosure of information (LINDDUN) | everyone in a group has income >50K | l-diversity | `core/anonymize.py` |
| Disclosure (skewness) | group is 90% >50K vs 24% overall | t-closeness (EMD) | `core/anonymize.py` |
| Spoofing | guessed or stolen password | scrypt hashes, TOTP MFA, lockout after 5 failures | `security/users.py`, `security/totp.py` |
| Spoofing | replayed MFA code | used TOTP counters rejected | `security/totp.py` |
| Spoofing / denial of service | password spraying, or locking a real user out | IP rate limiting: 10 failed sign-ins or MFA codes per IP in 5 min block that IP (HTTP 429) | `security/ratelimit.py` |
| Tampering | someone edits the audit log | HMAC hash chain + verify button | `security/audit.py` |
| Tampering | encrypted file swapped or modified | AES-GCM tag + file name bound as AAD | `security/crypto_store.py` |
| Repudiation | "I didn't publish that" | every login, denial, publish, withdraw and incident step is logged with user, role, IP | `app.py` |
| Information disclosure | stolen disk or backup | AES-256-GCM at rest for data, users, releases, incidents | `security/crypto_store.py` |
| Information disclosure | sniffing | HTTPS: nginx reverse proxy (TLS 1.2/1.3) in Docker, self-signed certificate locally (`tools/make_cert.py`); Secure + HttpOnly + SameSite=Strict cookies, HSTS | `DevOps/nginx.conf`, `app.py` |
| Elevation of privilege | researcher calls `/api/evaluate` directly | RBAC checked on the server for every route | `security/rbac.py` |
| Elevation of privilege | analyst publishes k=2 | only steward may publish, and the policy gate blocks weak releases | `governance.py` |
| CSRF / XSS / clickjacking | forged POST, injected HTML | CSRF token header, CSP `script-src 'self'`, output escaping, `X-Frame-Options: DENY` | `app.py`, `app.js` |
| Denial of service | huge request | 64 KB request limit, k/l/t inputs clamped | `app.py` |

## Risk assessment (likelihood x impact, 1-5)
| Risk | L | I | Score | After controls |
|---|---|---|---|---|
| Linkage re-identification of masked-only release | 5 | 5 | 25 | 1 x 5 = 5 (exact re-ID 0%, expected re-ID <= 1%) |
| Homogeneity disclosure | 4 | 4 | 16 | 1 x 4 = 4 (l = 2 enforced by policy) |
| Weak release published by mistake | 3 | 5 | 15 | 1 x 5 = 5 (policy gate + steward only) |
| Account takeover | 3 | 5 | 15 | 1 x 5 = 5 (MFA, lockout, IP rate limiting) |
| New external dataset makes old release linkable | 2 | 5 | 10 | handled by the incident workflow (contain, assess with a stronger attacker, re-release) |
| Loss or leak of master key | 2 | 4 | 8 | 1 x 4 = 4 (key backed up offline; rotation runbook in the contingency plan) |

## Residual risks (be honest in the discussion)
* k-anonymity assumes the attacker's quasi-identifiers are the ones we chose.
  Extra attributes such as occupation would need re-analysis.
* Expected re-identification is never 0 while data is released. The policy accepts <= 1%.
* Local runs use the Flask development server. The Docker deployment runs gunicorn
  behind the nginx proxy, but with a self-signed certificate; production would use a
  certificate from a CA (e.g. Let's Encrypt).
* Rate limiting is per IP: people behind one shared IP (e.g. university Wi-Fi) share
  a limit, and an attacker with many IPs can spread attempts. Per-account lockout
  can still be used to lock a known username for 5 minutes.
* `tools/totp_now.py` exists for the live demo only.
