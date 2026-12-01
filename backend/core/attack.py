"""Re-identification attacks.

The attacker sees ONLY:
  * the released file (generalised QIs + sensitive value), and
  * a public register (name + raw QIs, e.g. a voter list),
  * plus the published generalisation scheme (the node), so they can
    generalise their register the same way.
The hidden ground truth (_pid in the release, pid in the register) is used
ONLY afterwards to score whether the attacker's claims were right.

Four measurements, all from the SAME attack code before and after:
  1. Exact linkage (unique match): claim an identity when the QI combination
     is unique in both the release and the register.
  2. Expected re-identification (prosecutor model): for every register person
     whose class exists in the release, the attacker picks one record of
     that class at random. Chance of being right = 1 / class size.
     This keeps falling as k grows (it is at most 1/k after k-anonymity),
     unlike the unique-match attack which is already 0 at k = 2.
  3. Homogeneity attack: the person's class has only ONE sensitive value,
     so the attacker learns it without knowing which record is theirs.
  4. Attribute inference: the attacker guesses the majority sensitive value
     of the person's class. Compared with guessing the overall majority, this
     shows how much the release still leaks (t-closeness targets this).
"""
import numpy as np
import pandas as pd


def generalise_register(aux, spec, node):
    out = aux.copy()
    for q in spec.qis:
        uniq = out[q].unique()
        m = {u: spec.generalise(q, u, node[q]) for u in uniq}
        out[q] = out[q].map(m)
    return out


def run_attacks(anon, aux, spec, node, truth_all, global_majority):
    """truth_all: Series _pid -> real sensitive value of the masked (pre-
    anonymisation) release. Used only for scoring."""
    n_original = len(truth_all)
    qis, sens = spec.qis, spec.sensitive
    aux_g = generalise_register(aux, spec, node)
    for q in qis:                       # labels are strings on both sides
        anon_q = anon[q].astype(str)
        anon = anon.assign(**{q: anon_q})
        aux_g[q] = aux_g[q].astype(str)

    # ---- class summary of the release
    grp = anon.groupby(qis, observed=True)[sens]
    cls = grp.size().rename("rel_n").to_frame()
    cls["distinct"] = grp.nunique()
    vc = anon.groupby(qis, observed=True)[sens].value_counts().unstack(fill_value=0)
    cls["majority"] = vc.idxmax(axis=1)
    cls = cls.reset_index()

    aux_cnt = aux_g.groupby(qis, observed=True).size().rename("aux_n").reset_index()
    aux_g = aux_g.merge(aux_cnt, on=qis)
    matched = aux_g.merge(cls, on=qis, how="inner")       # register people whose class is in the release
    released_pids = set(anon["_pid"])
    matched["in_release"] = matched["pid"].isin(released_pids)

    # 1. exact unique-match linkage
    rel_unique = anon.merge(cls[cls["rel_n"] == 1][qis], on=qis)
    claims = aux_g[aux_g["aux_n"] == 1].merge(rel_unique[qis + ["_pid"]], on=qis)
    correct = int((claims["pid"] == claims["_pid"]).sum())

    # 2. expected re-identification (random pick inside the class)
    exp_correct = float((matched["in_release"] / matched["rel_n"]).sum())
    max_risk = float(1.0 / cls["rel_n"].min()) if len(cls) else 0.0

    # 3. homogeneity
    exposed = int((matched["in_release"] & (matched["distinct"] == 1)).sum())

    # 4. attribute inference over every register person who is really in the
    #    release; people suppressed by anonymisation get the overall-majority
    #    guess (the best an attacker can do without their record).
    overlap = aux["pid"][aux["pid"].isin(truth_all.index)]
    targets = matched[matched["in_release"]]
    hit = int((targets["majority"].to_numpy() ==
               truth_all.loc[targets["pid"]].to_numpy()).sum())
    rest = overlap[~overlap.isin(set(targets["pid"]))]
    hit += int((truth_all.loc[rest].to_numpy() == global_majority).sum())
    base = int((truth_all.loc[overlap].to_numpy() == global_majority).sum())
    n_overlap = max(len(overlap), 1)

    return {
        "claims": int(len(claims)), "correct": correct,
        "reid_rate": correct / n_original,
        "precision": correct / len(claims) if len(claims) else 0.0,
        "expected_reid": exp_correct / n_original,
        "max_risk": max_risk,
        "exposed": exposed, "exposure_rate": exposed / n_original,
        "inference_accuracy": hit / n_overlap,
        "inference_baseline": base / n_overlap,
        "matched_targets": int(len(targets)),
    }

