"""Demo backup mode: record the results NOW, so the demo still works if the
live app fails (laptop, port, Wi-Fi, a crash).

    python tools/make_demo_backup.py

Writes docs/demo_backup.html: ONE self-contained file (charts embedded),
no server, no internet, no data rows, only aggregate results. Open it by
double-clicking. Re-run it whenever the code or results change.
"""
import base64
import html
import io
import os
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt   # noqa: E402

from _common import ROOT, experiment   # noqa: E402

KS = [1, 2, 5, 10, 20, 50]
SETTINGS = [("Masked only", 1, 1), ("k = 5", 5, 1), ("k = 5, l = 2", 5, 2)]
ROWS = [("Exact re-identification %", "reid_rate"), ("Expected re-identification %", "expected_reid"),
        ("Highest individual risk %", "max_risk"), ("Homogeneity exposure %", "attribute_exposure"),
        ("Attribute inference %", "inference_accuracy"), ("Classifier accuracy %", "accuracy"),
        ("Query error (pp)", "query_error"), ("Information loss %", "info_loss"),
        ("Records suppressed %", "suppression_share")]


def chart(sweep):
    x = [str(r["k"]) for r in sweep]
    fig, ax = plt.subplots(1, 3, figsize=(13, 3.6))
    ax[0].plot(x, [r["reid_rate"] for r in sweep], "o-", label="exact")
    ax[0].plot(x, [r["expected_reid"] for r in sweep], "s-", label="expected")
    ax[0].set_title("Re-identification (%)")
    ax[1].plot(x, [r["accuracy"] for r in sweep], "o-")
    ax[1].set_title("Classifier accuracy (%)")
    ax[2].plot(x, [r["query_error"] for r in sweep], "o-", label="query error (pp)")
    ax[2].plot(x, [r["suppression_share"] for r in sweep], "^-", label="suppressed (%)")
    ax[2].set_title("Utility cost")
    for a in ax:
        a.set_xlabel("k")
        a.grid(alpha=.3)
    ax[0].legend()
    ax[2].legend()
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=110)
    plt.close(fig)
    return base64.b64encode(buf.getvalue()).decode()


def section(dataset):
    try:
        e = experiment(dataset, 42)
    except FileNotFoundError:
        return "<h2>%s</h2><p>Dataset not on this laptop, skipped.</p>" % html.escape(dataset)
    res = [e.evaluate(k, l) for _, k, l in SETTINGS]
    sweep = e.sweep(KS)
    head = "".join("<th>%s</th>" % html.escape(n) for n, _, _ in SETTINGS)
    body = "".join("<tr><td>%s</td>%s</tr>" % (html.escape(label), "".join(
        "<td>%.2f</td>" % r[key] for r in res)) for label, key in ROWS)
    sw = "".join("<tr><td>%d</td><td>%.2f</td><td>%.2f</td><td>%.1f</td><td>%.2f</td><td>%.1f</td></tr>" % (
        r["k"], r["reid_rate"], r["expected_reid"], r["accuracy"], r["query_error"],
        r["suppression_share"]) for r in sweep)
    return ("<h2>%s</h2><p>%d released rows, %d in the attacker's register. Seed 42.</p>"
            "<table><tr><th></th>%s</tr>%s</table>"
            "<h3>Sweep over k</h3><img alt='sweep charts' src='data:image/png;base64,%s'>"
            "<table><tr><th>k</th><th>Exact %%</th><th>Expected %%</th><th>Accuracy %%</th>"
            "<th>Query error</th><th>Suppressed %%</th></tr>%s</table>") % (
        html.escape(e.spec.title), e.n, len(e.aux), head, body, chart(sweep), sw)


def main():
    page = ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Demo backup</title><style>"
            "body{font-family:system-ui,sans-serif;max-width:1100px;margin:24px auto;padding:0 16px;color:#1d2733}"
            "table{border-collapse:collapse;margin:10px 0 24px}td,th{border:1px solid #dde3ea;padding:5px 10px;text-align:right}"
            "td:first-child,th:first-child{text-align:left}th{background:#f1f4f7}img{max-width:100%%}"
            ".note{background:#fdf2e9;padding:10px 14px;border-radius:6px}</style></head><body>"
            "<h1>De-identification Lab: recorded results</h1>"
            "<p class='note'>Backup for the live demo, recorded %s. Same code and seed as the app.</p>%s%s"
            "</body></html>") % (datetime.now().strftime("%Y-%m-%d %H:%M"), section("adult"), section("bank"))
    out = os.path.join(ROOT, "docs", "demo_backup.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(page)
    print("Wrote", out)


if __name__ == "__main__":
    main()
