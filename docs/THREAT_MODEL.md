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
1. **Outside linker** (main threat, Option H). Has the public release plus an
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
| Tampering | someone edits the audit log | HMAC hash chain + verify button | `security/audit.py` |
| Tampering | encrypted file swapped or modified | AES-GCM tag + file name bound as AAD | `security/crypto_store.py` |
| Repudiation | "I didn't publish that" | every login, denial, publish, withdraw and incident step is logged with user, role, IP | `app.py` |
| Information disclosure | stolen disk or backup | AES-256-GCM at rest for data, users, releases, incidents | `security/crypto_store.py` |
| Information disclosure | sniffing | HTTPS (`tools/make_cert.py`), Secure + HttpOnly + SameSite=Strict cookies, HSTS | `app.py` |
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
| Account takeover | 3 | 5 | 15 | 1 x 5 = 5 (MFA, lockout) |
| New external dataset makes old release linkable | 2 | 5 | 10 | handled by the incident workflow (contain, assess with a stronger attacker, re-release) |
| Loss of master key | 2 | 4 | 8 | key backed up offline; raw data can be re-downloaded |

## Residual risks (be honest in the discussion)
* k-anonymity assumes the attacker's quasi-identifiers are the ones we chose.
  Extra attributes such as occupation would need re-analysis.
* Expected re-identification is never 0 while data is released. The policy accepts <= 1%.
* The Flask dev server is for the demo. Production would put gunicorn
  (Docker image) behind a reverse proxy with a CA certificate.
* `tools/totp_now.py` exists for the live demo only.
