"""Independent check of a release CSV: ours (candidate download) or ARX's.

    python tools/verify_release.py release.csv --dataset adult --k 5 --l 2 --t 0.3

It reports what the file ACTUALLY satisfies (smallest group = k, fewest
distinct sensitive values = l, largest distance to the overall distribution
= t), and if the file still has record_token it re-runs OUR attack on it, so
our anonymiser and ARX can be compared on the same numbers.
Rows whose quasi-identifiers are all '*' are counted as suppressed.
"""
import argparse

import pandas as pd

from _common import experiment
from core.anonymize import release_stats
from core.attack import run_attacks
from core.datasets import SUPPRESSED


def infer_node(df, spec, domain):
    """Find, per QI, the hierarchy level whose labels match the file."""
    node = {}
    for q in spec.qis:
        vals = set(df[q].astype(str)) - {SUPPRESSED}
        node[q] = spec.depth(q) - 1
        if not vals:                      # whole column is '*'
            continue
        for lvl in range(spec.depth(q) - 1):
            labels = {str(spec.generalise(q, v, lvl)) for v in domain[q]}
            if vals <= labels:
                node[q] = lvl
                break
    return node


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--dataset", default="adult")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--k", type=int, default=1)
    ap.add_argument("--l", type=int, default=1)
    ap.add_argument("--t", type=float, default=None)
    a = ap.parse_args()

    e = experiment(a.dataset, a.seed)
    spec = e.spec
    domain = {q: e.released[q].unique() for q in spec.qis}
    df = pd.read_csv(a.csv, dtype=str, keep_default_na=False, sep=None, engine="python")  # , or ; (ARX)
    missing = [c for c in spec.qis + [spec.sensitive] if c not in df.columns]
    if missing:
        raise SystemExit("columns missing from file: %s" % missing)
    supp = (df[spec.qis] == SUPPRESSED).all(axis=1)
    kept = df[~supp]
    st = release_stats(kept, spec, e.P)
    print("Rows: %d   suppressed (all '*'): %d (%.2f%%)" % (len(df), supp.sum(), 100 * supp.mean()))
    print("Groups: %d   smallest group (k): %d   fewest distinct sensitive values (l): %d   "
          "largest distance (t): %.3f" % (st["classes"], st["min_class"], st["min_distinct"], st["max_emd"]))
    checks = [("k-anonymity", st["min_class"] >= a.k, "k >= %d" % a.k),
              ("l-diversity", st["min_distinct"] >= a.l, "l >= %d" % a.l)]
    if a.t is not None:
        checks.append(("t-closeness", st["max_emd"] <= a.t + 1e-9, "t <= %.2f" % a.t))
    for name, ok, rule in checks:
        print("  %-12s %-9s %s" % (name, rule, "PASS" if ok else "FAIL"))

    if "record_token" in df.columns:
        node = infer_node(kept, spec, domain)
        tok = e.released.set_index("record_token")["_pid"]
        kept = kept.assign(_pid=kept["record_token"].map(tok))
        if kept["_pid"].isna().any():
            print("record_token values do not match this dataset/seed: attack skipped")
            return
        r = run_attacks(kept, e.aux, spec, node, e.truth, e.global_majority)
        print("Generalisation detected:", node)
        print("Our attack on this file: exact re-ID %.2f%%  expected re-ID %.2f%%  "
              "homogeneity %.2f%%  inference %.1f%% (baseline %.1f%%)" % (
                  100 * r["reid_rate"], 100 * r["expected_reid"], 100 * r["exposure_rate"],
                  100 * r["inference_accuracy"], 100 * r["inference_baseline"]))


if __name__ == "__main__":
    main()
