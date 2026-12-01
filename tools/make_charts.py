"""Run the privacy/utility sweep and save matplotlib charts + a CSV table
for the report (docs/figures/).

    python tools/make_charts.py --dataset adult --l 1
    python tools/make_charts.py --dataset adult --l 2 --t 0.3
"""
import argparse
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt   # noqa: E402
import pandas as pd               # noqa: E402

from _common import ROOT, experiment   # noqa: E402

KS = [1, 2, 3, 5, 10, 20, 50, 100]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="adult")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--l", type=int, default=1)
    ap.add_argument("--t", type=float, default=None)
    ap.add_argument("--max-suppress", type=float, default=5.0)
    a = ap.parse_args()
    e = experiment(a.dataset, a.seed)
    t = 1.0 if a.t is None else a.t
    rows = pd.DataFrame(e.sweep(KS, a.l, t, a.max_suppress / 100))
    tag = "%s_l%d_t%s" % (a.dataset, a.l, "off" if a.t is None else a.t)
    out = os.path.join(ROOT, "docs", "figures")
    os.makedirs(out, exist_ok=True)
    cols = ["k", "reid_rate", "expected_reid", "max_risk", "attribute_exposure",
            "inference_accuracy", "inference_baseline", "accuracy", "query_error",
            "info_loss", "suppression_share", "released_rows"]
    rows[cols].round(3).to_csv(os.path.join(out, "sweep_%s.csv" % tag), index=False)

    fig, ax = plt.subplots(2, 2, figsize=(11, 8))
    x = rows["k"].astype(str)
    ax[0, 0].plot(x, rows["reid_rate"], "o-", label="exact (unique match)")
    ax[0, 0].plot(x, rows["expected_reid"], "s-", label="expected (random pick in group)")
    ax[0, 0].set_title("Re-identification rate (%)")
    ax[0, 1].plot(x, rows["attribute_exposure"], "o-", label="homogeneity exposure")
    ax[0, 1].plot(x, rows["inference_accuracy"], "s-", label="attribute inference")
    ax[0, 1].plot(x, rows["inference_baseline"], "--", label="baseline (overall majority)")
    ax[0, 1].set_title("Attribute disclosure (%)")
    ax[1, 0].plot(x, rows["accuracy"], "o-", label="classifier accuracy")
    ax[1, 0].set_title("Classifier accuracy (%)")
    ax[1, 1].plot(x, rows["query_error"], "o-", label="query error (pp)")
    ax[1, 1].plot(x, rows["info_loss"] / 10, "s-", label="information loss (%/10)")
    ax[1, 1].plot(x, rows["suppression_share"], "^-", label="suppressed (%)")
    ax[1, 1].set_title("Utility cost")
    for axis in ax.flat:
        axis.set_xlabel("k")
        axis.grid(alpha=.3)
        axis.legend(fontsize=8)
    fig.suptitle("Privacy vs utility - %s, l=%d, t=%s" % (e.spec.title, a.l, a.t or "off"))
    fig.tight_layout()
    path = os.path.join(out, "sweep_%s.png" % tag)
    fig.savefig(path, dpi=150)
    print(rows[cols].round(2).to_string(index=False))
    print("Saved", path)


if __name__ == "__main__":
    main()
