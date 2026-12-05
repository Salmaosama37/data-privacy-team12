# Contingency and business continuity plan: re-identification found after release

Scope: a person in a published release has been (or plausibly could be)
re-identified, e.g. a journalist links a record to a named person, or a new
public dataset appears that shares our quasi-identifiers.
Every step below is a button or command in the system we built.

## Roles
| Role | Person | Responsibility |
|---|---|---|
| Incident lead | Jomana | decides and coordinates, signs off the re-release |
| Data steward | Salma | operates the system: opens the incident, records each step, publishes the new release |
| Technical assessor | Jana | re-runs the attacks, finds the cause, proposes stronger settings |
| Communications + records | Nermeen | notifications, keeps the record, screenshots for the report |

## Timeline
| When | Step | How, in the system |
|---|---|---|
| 0-15 min | **Detect + report** | report from a user, journalist or monitoring. Steward: *Incident response* tab, choose the release, describe it, severity |
| immediately | **Contain** | opening the incident **withdraws the release automatically**. Downloads return HTTP 410. The incident lists everyone who downloaded it (`downloaded_by`) |
| < 4 h | **Assess** | *Assess* re-runs the identical attack on the withdrawn release with (a) the original register and (b) a stronger attacker whose register covers every released person. This audits what new external data could do. Compare exact, expected, max risk, homogeneity, inference |
| < 24 h | **Find the cause** | wrong QI set? k too small? no l-diversity? skewed groups (t)? check with `tools/verify_release.py` on the release file |
| < 72 h | **Notify** | Personal Data Protection Center within 72 h of becoming aware (Egypt PDPL 151/2020 and Executive Regulations 2025; GDPR Art. 33 is also 72 h). Affected individuals within 3 working days after that. DPO and data owner at once. Ask every downloader to delete copies. Record each one with the *Record notifications* button (timestamped, audited) |
| < 1 week | **Strengthen + re-release** | system suggests k x 2 (min 10), l >= 2, t = 0.3 (or t - 0.1). The policy gate must pass. *Strengthen and re-release* publishes a new release linked to the incident |
| < 2 weeks | **Close + lessons** | lessons learned are required to close. Update `POLICY` in `backend/governance.py` (e.g. raise min k), and re-check all other published releases |

## Recovery objectives
* **RTO** (data service back): 1 week, with the strengthened release.
* **RPO**: none. Releases are regenerated from the encrypted raw data and the
  recorded parameters (dataset, seed, k, l, t, suppression).

## Continuity: what if parts of the system fail
| Failure | Action |
|---|---|
| App down | releases are files: `instance/releases/*.csv.enc`. Run with Docker (`DevOps/docker-compose.yml`) on another machine with the same `instance/` folder. Recorded results stay available offline in `docs/demo_backup.html` |
| Master key lost | `.enc` files cannot be read. Restore the key from the offline backup; if none, re-download UCI data, re-encrypt, and regenerate releases from the recorded parameters |
| Master key leaked | treat as a breach: new key, re-encrypt (`tools/encrypt_dataset.py`), reset all passwords and MFA (`tools/reset_password.py --reset-mfa`), review the audit log |
| Steward locked out | `python tools/reset_password.py steward --reset-mfa` (needs server access + key). Logged as `users.cli_reset` |
| MFA secret suspected leaked | Admin tab: *reset MFA* (ends the user's sessions at once) |
| Audit log tampered | *Verify integrity* shows the first broken line. Keep the file as evidence and compare with backups |

## Test it (tabletop + live)
1. Steward publishes k=5, l=2. 2. Researcher downloads it. 3. Incident lead announces the scenario; steward opens an incident.
4. Researcher download now fails (410). 5. Assess, notify (DPO, regulator), strengthen (suggested k=10, l=2, t=0.3), close with lessons learned.
6. Show the timeline and the audit log, then *Verify integrity*.
7. Record the date, duration, what worked and what changed in `docs/BUILD_LOG.md` and report Section 4.
