"""Dataset specifications.

Each dataset says:
  * which columns are quasi-identifiers (QIs) and which one is sensitive,
  * how every QI can be generalised, step by step (its hierarchy),
  * how to read the raw file(s).

The rest of the code (masking, anonymisation, attacks, utility) is generic
and only talks to a DatasetSpec, so adding a dataset = adding a spec here.
"""
import io
from dataclasses import dataclass, field
from typing import Callable

import pandas as pd

SUPPRESSED = "*"


def age_band(width):
    def f(a):
        lo = int(a) // width * width
        return "%d-%d" % (lo, lo + width - 1)
    return f


def same(v):
    return str(v)


@dataclass
class DatasetSpec:
    key: str
    title: str
    source_url: str
    files: list                      # file names expected in data/
    qis: list
    sensitive: str
    positive: str                    # sensitive value counted by queries ("share with X")
    hierarchies: dict                # qi -> [(level name, function), ...]  (level 0 = raw)
    queries: list                    # aggregate queries used for utility (lists of QIs)
    reader: Callable                 # reader(texts: dict[file -> str]) -> DataFrame
    required: list = field(default_factory=list)  # files that must exist

    def depth(self, qi):
        """Number of levels including the final '*' level."""
        return len(self.hierarchies[qi]) + 1

    def level_name(self, qi, level):
        if level >= len(self.hierarchies[qi]):
            return "suppressed (*)"
        return self.hierarchies[qi][level][0]

    def generalise(self, qi, value, level):
        steps = self.hierarchies[qi]
        if level >= len(steps):
            return SUPPRESSED
        return steps[level][1](value)


# ------------------------------------------------------------ UCI Adult ----
ADULT_COLS = ["age", "workclass", "fnlwgt", "education", "education-num",
              "marital-status", "occupation", "relationship", "race", "sex",
              "capital-gain", "capital-loss", "hours-per-week",
              "native-country", "income"]

EDU_GROUP = {
    "Preschool": "Primary", "1st-4th": "Primary", "5th-6th": "Primary",
    "7th-8th": "Primary", "9th": "Some-HS", "10th": "Some-HS",
    "11th": "Some-HS", "12th": "Some-HS", "HS-grad": "HS-grad",
    "Some-college": "College-or-Assoc", "Assoc-voc": "College-or-Assoc",
    "Assoc-acdm": "College-or-Assoc", "Bachelors": "Bachelors",
    "Masters": "Postgrad", "Prof-school": "Postgrad", "Doctorate": "Postgrad"}
EDU_COARSE = {"Primary": "Up-to-HS", "Some-HS": "Up-to-HS", "HS-grad": "Up-to-HS",
              "College-or-Assoc": "Higher", "Bachelors": "Higher",
              "Postgrad": "Higher"}
MARITAL_GROUP = {"Married-civ-spouse": "Married", "Married-spouse-absent": "Married",
                 "Married-AF-spouse": "Married", "Never-married": "Never-married",
                 "Divorced": "Previously-married", "Separated": "Previously-married",
                 "Widowed": "Previously-married"}
REGIONS = {
    "North-America": ["Canada", "Outlying-US(Guam-USVI-etc)"],
    "Latin-America": ["Mexico", "Puerto-Rico", "Cuba", "Jamaica", "Honduras",
                      "Dominican-Republic", "Ecuador", "Haiti", "Columbia",
                      "Guatemala", "Nicaragua", "El-Salvador", "Trinadad&Tobago",
                      "Peru"],
    "Asia": ["Philippines", "India", "China", "Japan", "Vietnam", "Taiwan",
             "Iran", "Thailand", "Laos", "Cambodia", "Hong", "South"],
    "Europe": ["Germany", "England", "Italy", "Poland", "Portugal", "Greece",
               "France", "Ireland", "Yugoslavia", "Hungary", "Scotland",
               "Holand-Netherlands"]}
COUNTRY_REGION = {c: r for r, cs in REGIONS.items() for c in cs}
COUNTRY_REGION["United-States"] = "United-States"


def _read_adult(texts):
    frames = []
    for name in ("adult.data", "adult.test"):
        if name not in texts:
            continue
        skip = 1 if name == "adult.test" else 0      # adult.test starts with "|1x3 Cross validator"
        frames.append(pd.read_csv(io.StringIO(texts[name]), header=None,
                                  names=ADULT_COLS, skipinitialspace=True,
                                  na_values="?", skiprows=skip))
    df = pd.concat(frames, ignore_index=True)
    df["income"] = df["income"].astype(str).str.strip().str.rstrip(".")
    return df


ADULT = DatasetSpec(
    key="adult",
    title="UCI Adult (Census Income)",
    source_url="https://archive.ics.uci.edu/dataset/2/adult",
    files=["adult.data", "adult.test"],
    required=["adult.data"],
    qis=["age", "sex", "race", "marital-status", "education", "native-country"],
    sensitive="income",
    positive=">50K",
    hierarchies={
        "age": [("exact age", lambda a: str(int(a))), ("5-year bands", age_band(5)),
                ("10-year bands", age_band(10)), ("20-year bands", age_band(20))],
        "sex": [("exact", same)],
        "race": [("exact", same),
                 ("White / Non-White", lambda v: "White" if v == "White" else "Non-White")],
        "marital-status": [("exact", same),
                           ("3 groups", lambda v: MARITAL_GROUP.get(v, "Other"))],
        "education": [("exact", same),
                      ("6 groups", lambda v: EDU_GROUP.get(v, "Other")),
                      ("Up-to-HS / Higher",
                       lambda v: EDU_COARSE.get(EDU_GROUP.get(v, ""), "Other"))],
        "native-country": [("exact", same),
                           ("world region", lambda v: COUNTRY_REGION.get(v, "Other")),
                           ("US / Non-US",
                            lambda v: "US" if v == "United-States" else "Non-US")],
    },
    queries=[["age"], ["sex"], ["race"], ["marital-status"], ["education"],
             ["native-country"], ["sex", "race"], ["sex", "marital-status"]],
    reader=_read_adult,
)

# ------------------------------------------------- UCI Bank Marketing ----
JOB_GROUP = {"admin.": "White-collar", "management": "White-collar",
             "entrepreneur": "White-collar", "self-employed": "White-collar",
             "technician": "White-collar", "blue-collar": "Blue-collar",
             "services": "Blue-collar", "housemaid": "Blue-collar",
             "retired": "Not-working", "student": "Not-working",
             "unemployed": "Not-working", "unknown": "Unknown"}
BANK_EDU = {"primary": "Up-to-secondary", "secondary": "Up-to-secondary",
            "tertiary": "Tertiary", "unknown": "Unknown"}


def _read_bank(texts):
    df = pd.read_csv(io.StringIO(texts["bank-full.csv"]), sep=";")
    df.columns = [c.strip().strip('"') for c in df.columns]
    return df


BANK = DatasetSpec(
    key="bank",
    title="UCI Bank Marketing (second dataset)",
    source_url="https://archive.ics.uci.edu/dataset/222/bank+marketing",
    files=["bank-full.csv"],
    required=["bank-full.csv"],
    qis=["age", "job", "marital", "education"],
    sensitive="loan",            # has a personal loan (yes/no)
    positive="yes",
    hierarchies={
        "age": [("exact age", lambda a: str(int(a))), ("5-year bands", age_band(5)),
                ("10-year bands", age_band(10)), ("20-year bands", age_band(20))],
        "job": [("exact", same), ("4 groups", lambda v: JOB_GROUP.get(v, "Unknown"))],
        "marital": [("exact", same),
                    ("Married / Not", lambda v: "married" if v == "married" else "not-married")],
        "education": [("exact", same), ("3 groups", lambda v: BANK_EDU.get(v, "Unknown"))],
    },
    queries=[["age"], ["job"], ["marital"], ["education"], ["job", "marital"]],
    reader=_read_bank,
)

DATASETS = {d.key: d for d in (ADULT, BANK)}
