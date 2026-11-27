"""DNS query feature extraction with explicit handling of absent responses."""
from __future__ import annotations

from collections import Counter
import math
from typing import Iterable

import numpy as np
import pandas as pd


FEATURE_COLUMNS = [
    "query_length", "subdomain_length", "shannon_entropy", "label_count",
    "average_label_length", "digit_ratio", "special_character_ratio",
    "query_frequency", "unique_query_ratio", "nxdomain_ratio",
]


def normalise_query(value: object) -> str:
    return str(value or "").strip().lower().rstrip(".")


def base_domain(query: str) -> str:
    """Return a practical two-label grouping key without pretending it is a PSL parser."""
    labels = [part for part in normalise_query(query).split(".") if part]
    return ".".join(labels[-2:]) if len(labels) >= 2 else (labels[0] if labels else "")


def shannon_entropy(text: str) -> float:
    text = text.replace(".", "")
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _query_features(query: str) -> dict[str, float | int | str]:
    query = normalise_query(query)
    labels = [label for label in query.split(".") if label]
    # For a normal FQDN, the left-hand labels carry the tunnel payload.
    subdomain = ".".join(labels[:-2]) if len(labels) > 2 else (labels[0] if len(labels) == 2 else "")
    chars = "".join(labels)
    return {
        "query": query,
        "base_domain": base_domain(query),
        "query_length": len(query),
        "subdomain_length": len(subdomain),
        "shannon_entropy": round(shannon_entropy(query), 6),
        "label_count": len(labels),
        "average_label_length": round(float(np.mean([len(x) for x in labels])) if labels else 0.0, 6),
        "digit_ratio": round(sum(c.isdigit() for c in chars) / len(chars), 6) if chars else 0.0,
        "special_character_ratio": round(sum(not (c.isalnum() or c == "-") for c in chars) / len(chars), 6) if chars else 0.0,
    }


def extract_features(records: pd.DataFrame, window_seconds: int = 60) -> pd.DataFrame:
    """Extract per-query and rolling per-domain behavioural features.

    Input requires ``query``. ``timestamp`` and ``rcode`` are optional. An absent
    response yields NaN for NXDOMAIN ratio rather than an implicit negative result.
    """
    if "query" not in records.columns:
        raise ValueError("No DNS query column was found. Expected a column mapped to 'query'.")
    if records.empty:
        return pd.DataFrame(columns=[*FEATURE_COLUMNS, "query", "base_domain"])
    frame = records.copy().reset_index(drop=True)
    values = pd.DataFrame([_query_features(q) for q in frame["query"]])
    for column in ("timestamp", "rcode", "label", "source"):
        if column in frame.columns:
            values[column] = frame[column].values
    if "timestamp" in values:
        values["timestamp"] = pd.to_datetime(values["timestamp"], errors="coerce", utc=True)
    else:
        values["timestamp"] = pd.NaT

    values["query_frequency"] = 1.0
    values["unique_query_ratio"] = 1.0
    valid_time = values["timestamp"].notna()
    if valid_time.any():
        ordered = values.loc[valid_time].sort_values("timestamp").copy()
        window = pd.Timedelta(seconds=window_seconds)
        frequencies, uniqueness = [], []
        for idx, row in ordered.iterrows():
            same_domain = ordered[ordered["base_domain"] == row["base_domain"]]
            recent = same_domain[(same_domain["timestamp"] <= row["timestamp"]) & (same_domain["timestamp"] > row["timestamp"] - window)]
            frequencies.append((idx, len(recent) * (60 / window_seconds)))
            uniqueness.append((idx, recent["query"].nunique() / len(recent) if len(recent) else 1.0))
        for idx, value in frequencies:
            values.loc[idx, "query_frequency"] = value
        for idx, value in uniqueness:
            values.loc[idx, "unique_query_ratio"] = value

    values["nxdomain_ratio"] = np.nan
    if "rcode" in values.columns:
        numeric_rcode = pd.to_numeric(values["rcode"], errors="coerce")
        known = numeric_rcode.notna()
        if known.any():
            grouped = pd.DataFrame({"base_domain": values.loc[known, "base_domain"], "is_nxdomain": numeric_rcode.loc[known].eq(3)})
            ratios = grouped.groupby("base_domain")["is_nxdomain"].mean()
            values.loc[known, "nxdomain_ratio"] = values.loc[known, "base_domain"].map(ratios)
    return values
