"""De-identification: generalisation, suppression, k-anonymity,
l-diversity and t-closeness.

How it works (same idea as ARX / Incognito, simplified):

  * Every QI has a hierarchy, e.g. age: exact -> 5y -> 10y -> 20y -> *.
  * A "node" picks one level per QI, e.g. (age=2, sex=0, race=1, ...).
    All nodes together form the generalisation lattice.
  * Each node has an information loss, measured with the Loss Metric (LM,
    Iyengar 2002, also used by ARX): a generalised cell that covers m of the
    D possible raw values of its column costs (m - 1) / (D - 1). Exact
    value = 0, '*' = 1, the 10-year band "30-39" of age costs about 9/72.
    Node loss = average cell cost over all QI cells (0% raw, 100% all '*').
  * For a given (k, l, t) we walk the nodes from LOWEST to HIGHEST loss and
    take the first one where the rows that still break the rules are at most
    `max_suppress` of the data. Those rows are then suppressed (deleted).

  Rules for every equivalence class (rows sharing all generalised QIs):
    k-anonymity : class size >= k
    l-diversity : at least l distinct sensitive values in the class
    t-closeness : distance between the class's sensitive distribution and the
                  whole table's distribution <= t. We use the Earth Mover's
                  Distance with equal ground distance (= half the L1 distance);
                  for a yes/no attribute this is |p_class - p_table|.

Because each (k, l, t) can land on a different node, the numbers change
with every setting instead of jumping between 4 global levels.
"""
import itertools

import numpy as np
import pandas as pd

T_OFF = 1.0   # t = 1 means "no t-closeness" (EMD can never exceed 1)


class Lattice:
    def __init__(self, released, spec):
        self.spec = spec
        self.qis = spec.qis
        self.df = released
        self.n = len(released)
        self.depths = [spec.depth(q) for q in self.qis]
        self.labels, self.codes, self.lm = {}, {}, {}
        for q in self.qis:
            uniq = released[q].unique()
            D = len(uniq)
            for lvl in range(spec.depth(q)):
                m = {u: spec.generalise(q, u, lvl) for u in uniq}
                lab = released[q].map(m).to_numpy()
                codes, cats = pd.factorize(lab)
                self.labels[(q, lvl)] = lab
                self.codes[(q, lvl)] = (codes.astype(np.int64), len(cats))
                # leaves covered by each generalised value -> LM cell cost
                covered = pd.Series(list(m.values())).value_counts()
                cell = pd.Series(lab).map(covered).to_numpy()
                self.lm[(q, lvl)] = float(((cell - 1) / max(D - 1, 1)).mean())
        self.s_codes, self.s_values = pd.factorize(released[spec.sensitive])
        self.n_s = len(self.s_values)
        self.P = np.bincount(self.s_codes, minlength=self.n_s) / self.n
        nodes = list(itertools.product(*[range(d) for d in self.depths]))
        nodes.sort(key=lambda nd: (self.loss(nd), sum(nd), nd))
        self.nodes = nodes

    # ---------------------------------------------------------------- loss
    def loss(self, node):
        return float(np.mean([self.lm[(q, lvl)] for q, lvl in zip(self.qis, node)]))

    # ------------------------------------------------------- class metrics
    def classes(self, node, rows=None):
        """Return (class id per row, class sizes, sensitive count matrix)."""
        key = np.zeros(self.n, dtype=np.int64)
        for q, lvl in zip(self.qis, node):
            c, card = self.codes[(q, lvl)]
            key = key * card + c
        s = self.s_codes
        if rows is not None:
            key, s = key[rows], s[rows]
        inv, uniq = pd.factorize(key)
        nc = len(uniq)
        sizes = np.bincount(inv, minlength=nc)
        mat = np.bincount(inv * self.n_s + s, minlength=nc * self.n_s).reshape(nc, self.n_s)
        return inv, sizes, mat

    def violations(self, node, k, l, t):
        inv, sizes, mat = self.classes(node)
        bad = sizes < k
        if l > 1:
            bad |= (mat > 0).sum(1) < l
        if t < T_OFF:
            bad |= self.emd(mat, sizes) > t + 1e-12
        return bad[inv]

    def emd(self, mat, sizes):
        dist = mat / np.maximum(sizes, 1)[:, None]
        return 0.5 * np.abs(dist - self.P).sum(1)

    # ---------------------------------------------------------- anonymise
    def anonymise(self, k=1, l=1, t=T_OFF, max_suppress=0.05):
        """Return (anonymised DataFrame, info dict)."""
        raw = k <= 1 and l <= 1 and t >= T_OFF
        tried = 0
        if raw:
            node, bad = tuple(0 for _ in self.qis), np.zeros(self.n, bool)
        else:
            node = bad = None
            for nd in self.nodes:
                tried += 1
                b = self.violations(nd, k, l, t)
                if b.mean() <= max_suppress:
                    node, bad = nd, b
                    break
            if node is None:                       # cannot happen: top node is one class
                node = tuple(d - 1 for d in self.depths)
                bad = self.violations(node, k, l, t)
        keep = ~bad
        out = self.df.loc[keep].copy()
        for q, lvl in zip(self.qis, node):
            out[q] = self.labels[(q, lvl)][keep]
        out = out.reset_index(drop=True)
        info = {"node": dict(zip(self.qis, node)),
                "node_names": {q: self.spec.level_name(q, lvl) for q, lvl in zip(self.qis, node)},
                "info_loss": self.loss(node),
                "suppressed": int(bad.sum()),
                "suppression_share": float(bad.mean()),
                "nodes_checked": tried, "lattice_size": len(self.nodes)}
        return out, info


def release_stats(df, spec, P=None):
    """Check what a release actually satisfies (used for the UI and for the
    independent verification of any CSV, e.g. one produced by ARX)."""
    if len(df) == 0:
        return {"rows": 0, "classes": 0, "min_class": 0, "min_distinct": 0,
                "max_emd": 0.0, "unique_share": 0.0}
    g = df.groupby(spec.qis, observed=True)[spec.sensitive]
    sizes = g.size()
    distinct = g.nunique()
    if P is None:
        P = df[spec.sensitive].value_counts(normalize=True)
    dist = df.groupby(spec.qis, observed=True)[spec.sensitive] \
             .value_counts(normalize=True).unstack(fill_value=0)
    P = P.reindex(dist.columns, fill_value=0)
    emd = 0.5 * (dist - P).abs().sum(axis=1)
    return {"rows": int(len(df)), "classes": int(len(sizes)),
            "min_class": int(sizes.min()), "min_distinct": int(distinct.min()),
            "max_emd": float(emd.max()),
            "unique_share": float((sizes == 1).sum() / len(df))}
