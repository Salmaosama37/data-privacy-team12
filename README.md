# De-identification Lab 

A web app that anonymises a released dataset and attacks it before and after:

* **Pipeline**: masking, generalisation hierarchies, suppression, k-anonymity,
  l-diversity, t-closeness, with a lattice search that picks the least lossy
  generalisation for every (k, l, t).
* **Attacks**: exact linkage, expected (random-pick) re-identification, homogeneity,
  attribute inference. The same code runs on every release.
* **Utility**: classifier accuracy, aggregate query error, information loss, suppression.
* **Security**: login with password and TOTP MFA, account lockout and IP rate limiting,
  3 roles enforced on the server, AES-256-GCM encryption at rest, HTTPS (nginx
  reverse proxy in Docker), CSRF protection, security headers, and a tamper-evident
  audit log.
* **Contingency built in**: release policy, publish/withdraw, and an incident
  workflow (contain, assess, notify, strengthen, close).
* **Datasets**: UCI Adult (main) and UCI Bank Marketing (second dataset).

## Folder layout

```
backend/            Flask app
  app.py            routes + security middleware
  config.py         paths and settings (all overridable by environment variables)
  governance.py     release policy, releases, incidents
  core/             datasets, data (clean + mask + split), anonymize, attack, utility, engine
  security/         crypto_store, totp, users, rbac, ratelimit, audit
frontend/           templates/index.html, static/app.js, static/style.css
tools/              command-line tools (see below)
notebooks/          analysis.ipynb (same code, step by step, matplotlib)
DevOps/             Dockerfile, docker-compose.yml (app + nginx), nginx.conf, entrypoint.sh, pinned requirements, tests/
.github/workflows/  CI: tests, security scan (bandit, pip-audit, secret check), docker build
docs/               threat model, contingency plan, demo script, recorded results, demo backup page, build log
data/               put the datasets here (never committed)
instance/           created on first run: master key, users, releases, audit log (SECRET, never committed)
```

## 1. Datasets

* Adult: https://archive.ics.uci.edu/dataset/2/adult. Put `adult.data` and `adult.test` in `data/`.
* Bank Marketing (optional second dataset): https://archive.ics.uci.edu/dataset/222/bank+marketing.
  The download contains `bank.zip`. Open it and copy `bank-full.csv` into `data/`.

## 2. Run locally (Windows PowerShell)

```powershell
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\activate
pip install -r DevOps/requirements.txt
python backend\app.py
```

On the **first run** the terminal prints one password per account (steward,
analyst, researcher), **once**. Copy them somewhere safe. Open http://localhost:5000.
At each account's first login, add it to an authenticator app (Google or
Microsoft Authenticator: `+`, then *Enter a setup key*, type *time-based*) and
type the 6-digit code.

Use another port: `$env:PORT=8000` before `python backend\app.py`.

## 3. Turn on the security features for the demo

```powershell
python tools\encrypt_dataset.py --delete-plaintext   # data\*.enc (AES-256-GCM); app decrypts in memory
type data\adult.data.enc                             # shows unreadable bytes
python tools\make_cert.py                            # self-signed certificate, then restart the app
python backend\app.py                                # now https://localhost:5000 (accept the warning)
```

Keep a copy of the original dataset download. Without `instance\master.key`
the `.enc` files cannot be decrypted.

## 4. Tools

| Command | What it does |
|---|---|
| `python tools\make_charts.py --l 2 --t 0.3` | sweep over k, saves PNG + CSV to `docs/figures/` for the report |
| `python tools\arx_export.py` | exports the release + hierarchies in ARX format (`arx/adult/`) |
| `python tools\verify_release.py file.csv --k 5 --l 2 --t 0.3` | independently checks k/l/t of any CSV (ours or ARX's) and re-runs our attack on it |
| `python tools\totp_now.py analyst` | demo backup only: prints the current MFA code |
| `python tools\reset_password.py steward --reset-mfa` | recovery if a password is lost |
| `python tools\make_demo_backup.py` | records results to `docs/demo_backup.html` (offline backup for the live demo) |
| `python tools\make_sample_data.py tmp` | SYNTHETIC data for tests only |

## 5. Tests, Docker, CI

```powershell
python -m pytest DevOps/tests -q          # 35 tests (34 + 1 skipped where the real data is absent, e.g. CI)
python tools\make_cert.py                 # certificate for nginx (once)
cd DevOps; docker compose up --build       # https://localhost:8443 (http://localhost:8080 redirects)
```

In Docker the app is reachable only through the nginx TLS proxy; its own port 5000
is not published. Data is mounted read-only and `instance/` holds the secrets.

GitHub Actions runs the tests, `bandit`, `pip-audit`, a committed-secrets
check, and a Docker build on every pull request and every push to `main`.
Recorded results for the report are in `docs/RESULTS.md`.

## 6. Roles

| Role | Can |
|---|---|
| steward | everything: publish/withdraw releases, incident response, users, audit log, sees the internal (unmasked) table |
| analyst | prepare data, run attacks/anonymisation/sweeps, download candidate CSVs |
| researcher | download the currently published release only |

Release policy (`backend/governance.py`): k >= 5, l >= 2, exact re-identification = 0%,
expected re-identification <= 1%.
