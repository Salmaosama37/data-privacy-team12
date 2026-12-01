"""TEST-ONLY: writes SYNTHETIC files in the exact UCI formats so the tests
and CI can run without the real datasets. Never use these results in the
report.

    python tools/make_sample_data.py <folder> [adult|bank|both]
"""
import os
import sys

import numpy as np
import pandas as pd


def adult(out_dir, n=6000, seed=0):
    rng = np.random.RandomState(seed)
    edu = ["Preschool", "1st-4th", "5th-6th", "7th-8th", "9th", "10th", "11th", "12th",
           "HS-grad", "Some-college", "Assoc-voc", "Assoc-acdm", "Bachelors",
           "Masters", "Prof-school", "Doctorate"]
    ep = np.array([.01, .02, .03, .04, .03, .04, .04, .02, .32, .22, .04, .03, .12, .05, .01, .02])
    mar = ["Married-civ-spouse", "Divorced", "Never-married", "Separated", "Widowed",
           "Married-spouse-absent", "Married-AF-spouse"]
    mp = np.array([.46, .14, .33, .03, .03, .01, .0])
    race = ["White", "Black", "Asian-Pac-Islander", "Amer-Indian-Eskimo", "Other"]
    cty = ["United-States"] * 30 + ["Mexico", "Philippines", "Germany", "Canada", "India",
                                    "England", "Cuba", "Jamaica", "China", "Italy"]
    age = np.clip(rng.gamma(9, 4.2, n).astype(int) + 17, 17, 90)
    eduv = rng.choice(edu, n, p=ep / ep.sum())
    score = (age - 17) / 50 + np.array([edu.index(e) for e in eduv]) / 8 + rng.randn(n) * .6
    df = pd.DataFrame({
        "age": age, "workclass": "Private", "fnlwgt": 100000, "education": eduv,
        "education-num": 9, "marital-status": rng.choice(mar, n, p=mp / mp.sum()),
        "occupation": "Sales", "relationship": "Husband",
        "race": rng.choice(race, n, p=[.85, .1, .03, .01, .01]),
        "sex": rng.choice(["Male", "Female"], n, p=[.67, .33]),
        "capital-gain": 0, "capital-loss": 0, "hours-per-week": 40,
        "native-country": rng.choice(cty, n),
        "income": np.where(score > 1.55, ">50K", "<=50K")})
    df.to_csv(os.path.join(out_dir, "adult.data"), header=False, index=False)


def bank(out_dir, n=5000, seed=1):
    rng = np.random.RandomState(seed)
    jobs = ["admin.", "management", "entrepreneur", "self-employed", "technician",
            "blue-collar", "services", "housemaid", "retired", "student", "unemployed", "unknown"]
    df = pd.DataFrame({
        "age": np.clip(rng.normal(41, 10, n).astype(int), 18, 95),
        "job": rng.choice(jobs, n),
        "marital": rng.choice(["married", "single", "divorced"], n, p=[.6, .28, .12]),
        "education": rng.choice(["primary", "secondary", "tertiary", "unknown"], n, p=[.15, .51, .3, .04]),
        "default": "no", "balance": rng.randint(-500, 5000, n), "housing": "yes",
        "loan": rng.choice(["no", "yes"], n, p=[.84, .16]),
        "contact": "cellular", "day": 5, "month": "may", "duration": 200, "campaign": 1,
        "pdays": -1, "previous": 0, "poutcome": "unknown", "y": "no"})
    df.to_csv(os.path.join(out_dir, "bank-full.csv"), sep=";", index=False, quoting=2)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "data"
    which = sys.argv[2] if len(sys.argv) > 2 else "both"
    os.makedirs(out, exist_ok=True)
    if which in ("adult", "both"):
        adult(out)
    if which in ("bank", "both"):
        bank(out)
    print("Synthetic TEST data written to", out)
