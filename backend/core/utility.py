"""Utility measures: aggregate query error, classifier accuracy.
(Suppression share and information loss come from the anonymiser.)"""
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from .attack import generalise_register


def query_error(raw, anon, spec, node):
    """Mean absolute error, in percentage points, of answers to queries like
    "share of people with income >50K, per education level".
    Truth comes from the raw (masked) release. Each raw group is answered
    from the generalised group it falls into in the anonymised release; if
    that group was suppressed completely we fall back to the overall share."""
    sens, pos = spec.sensitive, spec.positive
    overall = (anon[sens] == pos).mean() if len(anon) else 0.0
    errs = []
    for attrs in spec.queries:
        truth = raw.groupby(attrs)[sens].agg(n="size", rate=lambda s: (s == pos).mean())
        est = anon.groupby(attrs)[sens].apply(lambda s: (s == pos).mean()) if len(anon) else None
        diffs, weights = [], []
        for key, row in truth.iterrows():
            key_t = key if isinstance(key, tuple) else (key,)
            g = tuple(spec.generalise(a, v, node[a]) for a, v in zip(attrs, key_t))
            g = g if len(attrs) > 1 else g[0]
            e = est[g] if (est is not None and g in est.index) else overall
            diffs.append(abs(e - row["rate"]))
            weights.append(row["n"])
        errs.append(np.average(diffs, weights=weights))
    return float(np.mean(errs) * 100)


def _model(qis):
    enc = ColumnTransformer([("oh", OneHotEncoder(handle_unknown="ignore"), qis)])
    return Pipeline([("enc", enc), ("clf", LogisticRegression(max_iter=500))])


def classifier_accuracy(train, test, spec, node):
    """Train on the (anonymised) training rows, test on held-out raw rows that
    are generalised with the same scheme. Returns accuracy in %."""
    sens = spec.sensitive
    majority = test[sens].mode().iat[0]
    if len(train) < 50 or train[sens].nunique() < 2:
        return float((test[sens] == majority).mean() * 100)
    X_test = generalise_register(test, spec, node)
    m = _model(spec.qis).fit(train[spec.qis].astype(str), train[sens])
    return float(m.score(X_test[spec.qis].astype(str), test[sens]) * 100)
