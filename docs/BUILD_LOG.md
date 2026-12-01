# Build log (5%): fill this in yourselves as you work

Short record of what was built and how: setup notes, key commands/config,
and what each member worked on. Add a dated line every time you work.

| Date | Who | What was done | Commands / config | Evidence |
|---|---|---|---|---|
| 2026-11-30 | Salma | Set up the project on my laptop and ran it; signed in as steward; encrypted the 3 datasets. Problems: python not found (used py), sign-in button did nothing because Windows served .js as text/plain and our nosniff header blocked it (fixed via registry .js Content Type; permanent fix in app.py), venv broken after re-running setup (deleted and rebuilt .venv) | py -m venv .venv; pip install -r DevOps/requirements.txt; python backend\app.py; python tools\encrypt_dataset.py --delete-plaintext | 30 passed; screenshots of app + encrypted files |
| 2026-12-01 | Salma | Created private GitHub repo data-privacy-team12 and added the team; hardened .gitignore (.venv-pin, .env, *.pem, *.key) after testing it with fake secrets; added .gitattributes so .sh/Dockerfile/yml keep LF endings; updated CI actions to checkout@v6 and setup-python@v6 to clear Node.js 20 warnings; pinned all 8 dependencies after checking wheels exist for Python 3.12 (CI/Docker) and Windows | git init; git push -u origin main; pip freeze; pip install in fresh .venv-pin; pytest | CI runs #1 and #5 green (test, security, docker); first PR merged |

## Setup notes
- Python version:
- How the dataset was obtained:
- Problems met and how they were fixed:

## Who did what
| Member | Areas |
|---|---|
| Jomana | |

| 2026-12-01 | Jomana | Cloned repo; fixed .js/.css MIME types so sign-in works on Windows | git clone; mimetypes.add_type | PR: js-mime-fix |

| 2026-12-01 | Jomana | IP rate limiting (10 failures / 5 min per IP) + freeze tests for the attack; fixed an indentation error from pasting into app.py | security/ratelimit.py, app.py login/mfa hooks, DevOps/tests/test_extras.py | PR: rate-limit-and-freeze, 35 tests passed, 2 screenshots |

| 2026-12-01 | Jomana | Recorded final results on Adult and Bank (seed 42); Adult matches the frozen numbers; found Bank accuracy equals the majority baseline | app Lab tab; docs/RESULTS.md | PR: final-results, 14 screenshots |

| Jana | |
| Nermeen | |
| Salma | GitHub repo + CI, pinned dependencies, login/MFA/session timeout, demo + rehearsals |
| 2026-12-01 | Salma | Created private GitHub repo and added team; hardened .gitignore (.venv-pin, .env, *.pem) and added .gitattributes (LF for .sh/Dockerfile/yml); updated CI actions to v6 (Node.js 24 warnings); pinned all 8 dependencies after checking Python 3.12 + Windows wheels; 30 tests pass | git push; pytest; pip download checks | Actions screenshots |


| 2026-12-01 | Jana | Set up project locally; tested Docker for the first time (app runs in container, numbers match: 47,985 cleaned, 18.1% unique) | py -m venv .venv; pip install -r DevOps/requirements.txt; docker compose up --build | screenshots docker-terminal.png, docker-app.png |
| 2026-12-01 | Jana | Added nginx TLS reverse proxy (HTTPS on 8443, 8080 redirects, app port 5000 no longer reachable). Problem: read-only container made gunicorn fail to create its control socket in /home/app; fixed by setting HOME=/tmp (tmpfs). Audit log shows Docker gateway IP 172.19.0.1, so forwarded IP works | tools/make_cert.py; docker compose up --build | PR jana/reverse-proxy, proxy-https.png |