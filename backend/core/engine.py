"""Experiment state: runs the SAME attack code before and after
anonymisation and measures the utility cost."""
import threading

import numpy as np
import pandas as pd

from .anonymize import T_OFF, Lattice, release_stats
from .attack import run_attacks
from .data import add_direct_identifiers, load_clean, make_datasets
from .datasets import DATASETS
from .utility import classifier_accuracy, query_error


def _table(df):
    """Column order survives JSON (dict keys get sorted by Flask)."""
    return {"columns": list(df.columns), "rows": df.astype(str).values.tolist()}


class Experiment:
    def __init__(self, data_dir, read_encrypted=None):
        self.data_dir = data_dir
        self.read_encrypted = read_encrypted
        self.ready = False
        self.lock = threading.Lock()

    # ---------------------------------------------------------- prepare
    def prepare(self, dataset="adult", seed=42, release_frac=0.5, aux_overlap=0.8):
        spec = DATASETS[dataset]
        clean, raw_rows = load_clean(spec, self.data_dir, self.read_encrypted)
        internal = add_direct_identifiers(clean, seed)
        released, aux, mask_report = make_datasets(internal, spec, seed,
                                                   release_frac, aux_overlap)
        with self.lock:
            self.spec, self.seed = spec, seed
            self.released, self.aux, self.mask_report = released, aux, mask_report
            self.n = len(released)
            self.truth = released.set_index("_pid")[spec.sensitive]
            self.global_majority = released[spec.sensitive].mode().iat[0]
            rng = np.random.RandomState(seed)
            is_train = rng.rand(self.n) < 0.7
            self.train_ids = set(released.loc[is_train, "_pid"])
            self.test_raw = released.loc[~is_train].reset_index(drop=True)
            self.lattice = Lattice(released, spec)
            self.P = pd.Series(self.lattice.P, index=self.lattice.s_values)
            self.cache = {}
            self.ready = True
        sizes = released.groupby(spec.qis).size()
        return {
            "dataset": spec.key, "dataset_title": spec.title,
            "quasi_identifiers": spec.qis, "sensitive": spec.sensitive,
            "sensitive_values": [str(v) for v in self.lattice.s_values],
            "raw_rows": int(raw_rows), "cleaned_rows": int(len(clean)),
            "released_rows": self.n, "auxiliary_rows": int(len(aux)),
            "overlap_rows": int(released["_pid"].isin(set(aux["pid"])).sum()),
            "unique_qi_combinations_share": float((sizes == 1).sum() / self.n * 100),
            "majority_baseline_accuracy":
                float((self.test_raw[spec.sensitive] == self.test_raw[spec.sensitive]
                       .mode().iat[0]).mean() * 100),
            "lattice_size": len(self.lattice.nodes),
            "masking": self.mask_report,
            # the SAME three people before and after masking
            "release_preview": _table(released.drop(columns=["_pid"]).head(3)),
            "internal_preview": _table(internal.set_index("pid")
                                       .loc[released["_pid"].head(3)].reset_index()),
        }

    def _check(self):
        if not self.ready:
            raise RuntimeError("Prepare the datasets first.")

    # ------------------------------------------------------- anonymise
    def anonymise(self, k=1, l=1, t=T_OFF, max_suppress=0.05):
        self._check()
        key = ("anon", k, l, round(t, 4), round(max_suppress, 4))
        if key not in self.cache:
            self.cache[key] = self.lattice.anonymise(k, l, t, max_suppress)
        return self.cache[key]

    def evaluate(self, k=1, l=1, t=T_OFF, max_suppress=0.05):
        """k=1, l=1, t=off is the masked-only release (before anonymisation)."""
        self._check()
        key = ("eval", k, l, round(t, 4), round(max_suppress, 4))
        if key in self.cache:
            return self.cache[key]
        spec = self.spec
        anon, info = self.anonymise(k, l, t, max_suppress)
        node = info["node"]
        atk = run_attacks(anon, self.aux, spec, node, self.truth, self.global_majority)
        train = anon[anon["_pid"].isin(self.train_ids)]
        stats = release_stats(anon, spec, self.P)
        res = {
            "k": k, "l": l, "t": None if t >= T_OFF else t, "max_suppress": max_suppress * 100,
            "node": node, "node_names": info["node_names"],
            "info_loss": info["info_loss"] * 100,
            "nodes_checked": info["nodes_checked"], "lattice_size": info["lattice_size"],
            "reid_rate": atk["reid_rate"] * 100, "claims": atk["claims"],
            "correct": atk["correct"], "precision": atk["precision"] * 100,
            "expected_reid": atk["expected_reid"] * 100,
            "max_risk": atk["max_risk"] * 100,
            "attribute_exposure": atk["exposure_rate"] * 100,
            "inference_accuracy": atk["inference_accuracy"] * 100,
            "inference_baseline": atk["inference_baseline"] * 100,
            "accuracy": classifier_accuracy(train, self.test_raw, spec, node),
            "query_error": query_error(self.released, anon, spec, node),
            "suppression_share": info["suppression_share"] * 100,
            "released_rows": stats["rows"], "classes": stats["classes"],
            "min_class": stats["min_class"], "min_distinct": stats["min_distinct"],
            "max_emd": stats["max_emd"],
        }
        self.cache[key] = res
        return res

    def sweep(self, ks, l=1, t=T_OFF, max_suppress=0.05):
        return [self.evaluate(k, l, t, max_suppress) for k in ks]

    def release_frame(self, k, l=1, t=T_OFF, max_suppress=0.05):
        anon, info = self.anonymise(k, l, t, max_suppress)
        return anon.drop(columns=["_pid"]), info

    def verify(self, df):
        """Independent check of any release table (ours or ARX's)."""
        self._check()
        return release_stats(df, self.spec, self.P)
