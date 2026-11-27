"""Label and feature preparation for supervised DNSGuard experiments."""
from __future__ import annotations

import pandas as pd

from .feature_extraction import FEATURE_COLUMNS, base_domain

BENIGN_TERMS = {"0", "benign", "normal", "false", "legitimate", "no"}
SUSPICIOUS_TERMS = {"1", "malicious", "suspicious", "tunnel", "dns tunneling", "true", "attack", "yes"}

def normalise_labels(series: pd.Series) -> pd.Series:
    values = series.astype(str).str.strip().str.lower()
    mapped = values.map(lambda x: 0 if x in BENIGN_TERMS else 1 if x in SUSPICIOUS_TERMS else None)
    if mapped.isna().any():
        unknown = sorted(values[mapped.isna()].unique())[:8]
        raise ValueError(f"Unrecognised class labels: {unknown}. Map them before training.")
    return mapped.astype(int)

def model_matrix(features: pd.DataFrame) -> pd.DataFrame:
    missing = [column for column in FEATURE_COLUMNS if column not in features]
    if missing:
        raise ValueError(f"Missing feature columns: {', '.join(missing)}")
    return features[FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce")

def domains(features: pd.DataFrame) -> pd.Series:
    if "base_domain" in features:
        return features["base_domain"].fillna("unknown").astype(str)
    return features["query"].map(base_domain).fillna("unknown")
