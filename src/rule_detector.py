"""Configurable, explainable rule-based DNS tunnelling detector."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import pandas as pd


@dataclass
class RuleThresholds:
    query_length: float = 55
    entropy: float = 3.65
    subdomain_length: float = 35
    digit_ratio: float = 0.18
    query_frequency: float = 20
    unique_query_ratio: float = 0.75
    nxdomain_ratio: float = 0.35
    suspicious_score: int = 25
    highly_suspicious_score: int = 55


def calibrate_from_benign(features: pd.DataFrame, quantile: float = 0.98) -> RuleThresholds:
    """Calibrate thresholds from a benign training set; never use test traffic here."""
    defaults = RuleThresholds()
    mapping = {"query_length": "query_length", "entropy": "shannon_entropy", "subdomain_length": "subdomain_length", "digit_ratio": "digit_ratio", "query_frequency": "query_frequency", "unique_query_ratio": "unique_query_ratio", "nxdomain_ratio": "nxdomain_ratio"}
    for attr, column in mapping.items():
        if column in features and features[column].notna().any():
            value = float(features[column].quantile(quantile))
            # Preserve an understandable lower floor for conservative defaults.
            setattr(defaults, attr, max(getattr(defaults, attr), value))
    return defaults


def detect(features: pd.DataFrame, thresholds: RuleThresholds | None = None) -> pd.DataFrame:
    thresholds = thresholds or RuleThresholds()
    output = features.copy()
    scores, labels, reasons = [], [], []
    for _, row in output.iterrows():
        score, why = 0, []
        checks = [
            (row.get("query_length", 0) > thresholds.query_length, 25, f"query length {row.get('query_length')} exceeds {thresholds.query_length:.1f}"),
            (row.get("shannon_entropy", 0) > thresholds.entropy, 25, f"entropy {row.get('shannon_entropy'):.2f} exceeds {thresholds.entropy:.2f}"),
            (row.get("subdomain_length", 0) > thresholds.subdomain_length, 20, f"subdomain length {row.get('subdomain_length')} exceeds {thresholds.subdomain_length:.1f}"),
            (row.get("digit_ratio", 0) > thresholds.digit_ratio, 15, f"digit ratio {row.get('digit_ratio'):.2f} exceeds {thresholds.digit_ratio:.2f}"),
            (row.get("query_frequency", 0) > thresholds.query_frequency, 20, f"frequency {row.get('query_frequency'):.1f}/min exceeds {thresholds.query_frequency:.1f}"),
            (row.get("unique_query_ratio", 0) > thresholds.unique_query_ratio and row.get("query_frequency", 0) > 3, 10, "high ratio of unique queries in active domain window"),
        ]
        nx = row.get("nxdomain_ratio")
        if pd.notna(nx) and nx > thresholds.nxdomain_ratio:
            checks.append((True, 10, f"NXDOMAIN ratio {nx:.2f} exceeds {thresholds.nxdomain_ratio:.2f}"))
        for triggered, weight, text in checks:
            if triggered: score, why = score + weight, [*why, text]
        category = "Highly Suspicious" if score >= thresholds.highly_suspicious_score else "Suspicious" if score >= thresholds.suspicious_score else "Normal"
        scores.append(score); labels.append(category); reasons.append("; ".join(why) if why else "No rule thresholds exceeded")
    output["rule_score"], output["rule_label"], output["rule_reasons"] = scores, labels, reasons
    return output


def thresholds_dict(thresholds: RuleThresholds) -> dict:
    return asdict(thresholds)
