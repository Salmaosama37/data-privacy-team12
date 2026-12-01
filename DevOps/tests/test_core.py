"""Privacy properties of the anonymiser and the attacks."""
import pandas as pd
import pytest

from core.anonymize import release_stats
from core.datasets import DATASETS


def test_masking_removes_direct_identifiers(exp):
    for col in ("name", "national_id", "phone"):
        assert col not in exp.released.columns
    assert exp.released["record_token"].is_unique


def test_raw_release_is_attackable(exp):
    r = exp.evaluate(1, 1)
    assert r["reid_rate"] > 0 and r["expected_reid"] > r["reid_rate"] * 0.99


@pytest.mark.parametrize("k", [2, 3, 5, 10, 20, 50])
def test_k_anonymity_holds_and_unique_attack_fails(exp, k):
    anon, _ = exp.anonymise(k, 1)
    assert anon.groupby(exp.spec.qis).size().min() >= k
    r = exp.evaluate(k, 1)
    assert r["reid_rate"] == 0
    assert r["max_risk"] <= 100 / k + 1e-9


def test_values_change_with_k(exp):
    """The bug in v1: different k gave identical numbers."""
    rows = exp.sweep([2, 5, 10, 20])
    assert len({round(r["expected_reid"], 6) for r in rows}) == 4
    exp_rates = [r["expected_reid"] for r in rows]
    assert exp_rates == sorted(exp_rates, reverse=True)


def test_suppression_limit_respected(exp):
    for s in (0.0, 0.02, 0.05, 0.1):
        _, info = exp.anonymise(10, 1, 1.0, s)
        assert info["suppression_share"] <= s + 1e-12


def test_l_diversity(exp):
    anon, _ = exp.anonymise(5, 2)
    assert anon.groupby(exp.spec.qis)["income"].nunique().min() >= 2
    assert exp.evaluate(5, 2)["attribute_exposure"] == 0


@pytest.mark.parametrize("t", [0.3, 0.2, 0.15])
def test_t_closeness(exp, t):
    anon, _ = exp.anonymise(5, 2, t)
    st = release_stats(anon, exp.spec, exp.P)
    assert st["max_emd"] <= t + 1e-9
    assert st["min_class"] >= 5 and st["min_distinct"] >= 2


def test_t_closeness_reduces_inference(exp):
    weak = exp.evaluate(5, 1)["inference_accuracy"]
    strong = exp.evaluate(5, 2, 0.15)["inference_accuracy"]
    assert strong <= weak


def test_generalisation_hierarchy():
    spec = DATASETS["adult"]
    assert spec.generalise("age", 34, 2) == "30-39"
    assert spec.generalise("education", "Masters", 2) == "Higher"
    assert spec.generalise("marital-status", "Divorced", 1) == "Previously-married"
    assert spec.generalise("native-country", "Mexico", 2) == "Non-US"
    assert spec.generalise("sex", "Male", 1) == "*"


def test_second_dataset(data_dir):
    from core.engine import Experiment
    e = Experiment(data_dir)
    e.prepare("bank", seed=3)
    assert e.evaluate(1)["reid_rate"] > 0
    assert e.evaluate(5, 2)["reid_rate"] == 0


def test_release_export_has_no_ground_truth(exp):
    df, _ = exp.release_frame(5)
    assert "_pid" not in df.columns and "name" not in df.columns
