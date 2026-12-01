"""Loading, cleaning, direct identifiers, masking, and building the
released file + the attacker's auxiliary register."""
import os

import numpy as np
import pandas as pd

FIRST = ["Ahmed", "Mohamed", "Omar", "Youssef", "Karim", "Mostafa", "Hassan",
         "Ali", "Tarek", "Khaled", "Nour", "Salma", "Jana", "Jomana", "Nermeen",
         "Mariam", "Laila", "Hana", "Farida", "Yasmin", "John", "Maria", "David",
         "Sarah", "James", "Linda", "Carlos", "Ana", "Wei", "Priya"]
LAST = ["Hassan", "Mahmoud", "Ibrahim", "Saeed", "Fawzy", "Kamel", "Naguib",
        "Adel", "Salah", "Ramadan", "Smith", "Johnson", "Garcia", "Brown",
        "Lee", "Martinez", "Wilson", "Chen", "Patel", "Kim"]

DIRECT_IDS = ["name", "national_id", "phone"]


def read_dataset_files(spec, data_dir, read_encrypted=None):
    """Return {file name: text}. Prefers an encrypted copy (<file>.enc) when
    a decrypt function is given; falls back to the plaintext file."""
    texts = {}
    for name in spec.files:
        enc = os.path.join(data_dir, name + ".enc")
        plain = os.path.join(data_dir, name)
        if read_encrypted and os.path.exists(enc):
            texts[name] = read_encrypted(enc).decode("utf-8")
        elif os.path.exists(plain):
            with open(plain, encoding="utf-8", errors="replace") as fh:
                texts[name] = fh.read()
    missing = [f for f in spec.required if f not in texts]
    if missing:
        raise FileNotFoundError(
            "%s not found in %s (looked for the file and an encrypted .enc copy). "
            "Download it from %s" % (", ".join(missing), data_dir, spec.source_url))
    return texts


def load_clean(spec, data_dir, read_encrypted=None):
    """Read, keep QIs + sensitive, drop missing values, strip text, add pid."""
    raw = spec.reader(read_dataset_files(spec, data_dir, read_encrypted))
    df = raw[spec.qis + [spec.sensitive]].copy()
    df = df.replace("?", np.nan).replace("", np.nan).dropna().reset_index(drop=True)
    for c in spec.qis + [spec.sensitive]:
        if c == "age":
            df[c] = df[c].astype(int)
        else:
            df[c] = df[c].astype(str).str.strip()
    df.insert(0, "pid", np.arange(len(df)))
    return df, len(raw)


def add_direct_identifiers(df, seed):
    """The agency's INTERNAL table also holds direct identifiers. UCI data has
    none, so we generate synthetic ones (deterministic for a given seed).
    These are what the masking step must remove."""
    rng = np.random.RandomState(seed + 100)
    n = len(df)
    out = df.copy()
    out.insert(1, "name", [FIRST[a] + " " + LAST[b] for a, b in
                           zip(rng.randint(0, len(FIRST), n), rng.randint(0, len(LAST), n))])
    # Egyptian-style 14-digit national ID and mobile number (synthetic).
    out.insert(2, "national_id", ["%d%013d" % (c, x) for c, x in
                                  zip(rng.randint(2, 4, n),
                                      rng.randint(0, 10**13, n, dtype=np.int64))])
    out.insert(3, "phone", ["01%d%08d" % (rng.choice([0, 1, 2, 5]), x)
                            for x in rng.randint(0, 10**8, n)])
    return out


def mask(internal, seed):
    """MASKING: direct identifiers never leave the agency.
       name, phone  -> removed
       national_id  -> replaced by a random record token (not derived from the
                       ID, regenerated for every release, so tokens cannot be
                       reversed or linked across releases).
       pid          -> kept only as hidden ground truth `_pid` for scoring the
                       attack; it is dropped from every exported file."""
    rng = np.random.RandomState(seed + 200)
    released = internal.drop(columns=DIRECT_IDS).rename(columns={"pid": "_pid"})
    released.insert(0, "record_token",
                    ["R%012x" % x for x in rng.randint(0, 2**47, len(released), dtype=np.int64)])
    report = {"removed": ["name", "phone"],
              "replaced": {"national_id": "random record_token (new per release)"}}
    return released.reset_index(drop=True), report


def make_datasets(internal, spec, seed=42, release_frac=0.5, aux_overlap=0.8, aux_extra=0.5):
    """released: a sample the agency publishes (after masking).
       aux:      attacker's public register (name + QIs, NO sensitive value).
                 aux_overlap of released people are in it, plus outsiders who
                 are not in the release at all (they create false matches)."""
    rel_int = internal.sample(frac=release_frac, random_state=seed)
    rest = internal.drop(rel_int.index)
    aux_in = rel_int.sample(frac=aux_overlap, random_state=seed + 1)
    n_extra = min(len(rest), int(len(aux_in) * aux_extra))
    aux_out = rest.sample(n=n_extra, random_state=seed + 2)
    aux = pd.concat([aux_in, aux_out]).sample(frac=1, random_state=seed + 3)
    aux = aux[["name", "pid"] + spec.qis].reset_index(drop=True)
    released, report = mask(rel_int.reset_index(drop=True), seed)
    return released, aux, report
