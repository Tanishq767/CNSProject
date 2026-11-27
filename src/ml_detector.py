"""Leakage-aware Random Forest training, persistence, and predictions."""
from __future__ import annotations

from pathlib import Path
from time import perf_counter
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import Pipeline

from .preprocessing import domains, model_matrix, normalise_labels

def _split_indices(X: pd.DataFrame, y: pd.Series, groups: pd.Series, test_size: float = .25):
    if groups.nunique() >= 4:
        splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=42)
        return next(splitter.split(X, y, groups))
    return train_test_split(np.arange(len(X)), test_size=test_size, random_state=42, stratify=y)

def metrics_for(y_true, y_pred) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {"accuracy": round(float(accuracy_score(y_true, y_pred)), 4), "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4), "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4), "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4), "false_positive_rate": round(float(fp / (fp + tn)) if fp + tn else 0.0, 4), "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]], "samples": int(len(y_true))}

def train(features: pd.DataFrame, model_path: str | Path, n_estimators: int = 250) -> dict:
    if "label" not in features:
        raise ValueError("Training data needs a label column (for example benign/suspicious or 0/1).")
    X, y, groups = model_matrix(features), normalise_labels(features["label"]), domains(features)
    if y.nunique() < 2:
        raise ValueError("Training data must contain both benign and suspicious records.")
    train_idx, test_idx = _split_indices(X, y, groups)
    pipeline = Pipeline([("imputer", SimpleImputer(strategy="median")), ("classifier", RandomForestClassifier(n_estimators=n_estimators, class_weight="balanced", random_state=42, n_jobs=-1))])
    started = perf_counter(); pipeline.fit(X.iloc[train_idx], y.iloc[train_idx]); elapsed = perf_counter() - started
    predictions = pipeline.predict(X.iloc[test_idx])
    payload = {"pipeline": pipeline, "feature_columns": list(X.columns), "metrics": metrics_for(y.iloc[test_idx], predictions), "training_rows": int(len(train_idx)), "test_rows": int(len(test_idx)), "grouped_holdout": bool(groups.nunique() >= 4)}
    payload["metrics"]["training_seconds"] = round(elapsed, 3)
    model_path = Path(model_path); model_path.parent.mkdir(parents=True, exist_ok=True); joblib.dump(payload, model_path)
    return payload

def load_model(model_path: str | Path) -> dict:
    path = Path(model_path)
    if not path.exists():
        raise FileNotFoundError("No trained model yet. Train a labelled CSV or the bundled sample dataset first.")
    return joblib.load(path)

def predict(features: pd.DataFrame, model_path: str | Path) -> pd.DataFrame:
    bundle = load_model(model_path)
    X = model_matrix(features).reindex(columns=bundle["feature_columns"])
    probability = bundle["pipeline"].predict_proba(X)[:, 1]
    output = features.copy(); output["ml_probability"] = probability.round(4); output["ml_prediction"] = np.where(probability >= .5, "Suspicious", "Benign")
    return output
