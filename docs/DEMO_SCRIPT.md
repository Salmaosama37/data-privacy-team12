# Live demo script (8-10 min, everyone speaks)

Before: app running, accounts enrolled in phones, `tools/totp_now.py` as backup,
`data/*.enc` encrypted, HTTPS certificate made. 15 minutes before: *Load and prepare*
and *Run sweep* once so results are cached. Keep `docs/demo_backup.html` open in a
background tab: if the live app fails, switch to it.

1. **Jomana: the problem (1.5 min)**. Analyst login (password + MFA). Prepare.
   Show 18% unique QI combinations, and the masking table (names, phone, national ID gone).
   *Attack masked-only release*: about 12.6% exact, about 22% expected re-identification.
2. **Jana: the pipeline (2 min)**. k=5, then *Anonymise and re-attack*: exact 0%,
   expected about 1.3%. Move the k slider (live update) and the numbers fall. Turn on l=2:
   homogeneity goes to 0. Add t=0.3: inference goes down to the baseline. Show the
   generalisation chosen.
3. **Nermeen: the cost (1.5 min)**. *Run sweep*: charts of accuracy, query
   error, info loss, suppression. State the trade-off with numbers.
4. **Salma: governance + contingency (3 min)**. Steward login. Try publishing
   k=2 (blocked by policy), then publish k=5, l=2. Researcher downloads it, and the
   researcher's *Try to run the attack* is blocked with 403. Steward opens an incident:
   release withdrawn, researcher download now gives 410. Assess, notify, strengthen, close.
   Admin tab: audit log, *Verify integrity*.
5. **Anyone: security evidence (1 min)**. `type data\adult.data.enc` (unreadable),
   HTTPS badge, `python -m pytest DevOps/tests -q` (35 passed).
