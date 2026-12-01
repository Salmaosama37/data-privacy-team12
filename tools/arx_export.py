"""Export the masked release + our generalisation hierarchies in ARX format,
so the anonymisation can be repeated independently in ARX and compared.

    python tools/arx_export.py --dataset adult --seed 42
    -> arx/adult/input.csv and arx/adult/hierarchies/<qi>.csv

In ARX (https://arx.deidentifier.org):
  1. File > New project, File > Import data > input.csv (comma separated, header).
  2. For each quasi-identifier: set type "Quasi-identifying" and
     load the matching hierarchies/<qi>.csv (semicolon separated).
  3. Set the sensitive column to "Sensitive"; record_token to "Insensitive"
     (it is copied unchanged, so we can score ARX's output with our attack).
  4. Privacy models: k-Anonymity (k), optionally distinct-l-diversity (l) and
     t-closeness with "equal ground distance" (t). Suppression limit = 5%.
     Quality model: Loss (the same Loss Metric our lattice search uses).
  5. Anonymise, then File > Export data > arx_output.csv
  6. python tools/verify_release.py arx_output.csv --dataset adult --k 5 --l 2
"""
import argparse
import os

from _common import ROOT, experiment


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="adult")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    e = experiment(a.dataset, a.seed)
    spec = e.spec
    out = os.path.join(ROOT, "arx", spec.key)
    os.makedirs(os.path.join(out, "hierarchies"), exist_ok=True)
    cols = ["record_token"] + spec.qis + [spec.sensitive]
    e.released[cols].to_csv(os.path.join(out, "input.csv"), index=False)
    for q in spec.qis:
        rows = []
        for v in sorted(e.released[q].unique(), key=lambda x: (str(type(x)), x)):
            rows.append(";".join(str(spec.generalise(q, v, lvl)) for lvl in range(spec.depth(q))))
        with open(os.path.join(out, "hierarchies", q + ".csv"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n")
    print("Wrote", os.path.join(out, "input.csv"), "(%d rows) and %d hierarchy files"
          % (len(e.released), len(spec.qis)))


if __name__ == "__main__":
    main()
