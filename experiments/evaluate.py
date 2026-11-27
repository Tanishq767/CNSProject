"""Evaluate the independently operating rule and ML detectors on labelled CSV data."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.feature_extraction import extract_features
from src.ml_detector import load_model, predict
from src.preprocessing import normalise_labels
from src.rule_detector import detect
from src.traffic_loader import load_csv

parser = argparse.ArgumentParser()
parser.add_argument("--input", default=str(ROOT / "data" / "sample" / "synthetic_dns_queries.csv"))
parser.add_argument("--model", default=str(ROOT / "models" / "random_forest.joblib"))
args = parser.parse_args()
raw, _ = load_csv(args.input)
if "label" not in raw: raise SystemExit("Evaluation needs labelled data.")
features = extract_features(raw)
y = normalise_labels(features["label"])
rules = detect(features)
ml = predict(features, args.model)
def scores(name, prediction):
    return {"detector": name, "accuracy": accuracy_score(y, prediction), "precision": precision_score(y, prediction, zero_division=0), "recall": recall_score(y, prediction, zero_division=0), "f1": f1_score(y, prediction, zero_division=0)}
rule_y = rules["rule_label"].ne("Normal").astype(int)
ml_y = ml["ml_prediction"].eq("Suspicious").astype(int)
result = pd.DataFrame([scores("Rule based", rule_y), scores("Random Forest", ml_y)])
out = ROOT / "experiments" / "results" / "evaluation.csv"; out.parent.mkdir(parents=True, exist_ok=True); result.to_csv(out, index=False)
print(result.to_string(index=False)); print(f"Saved {out}")
