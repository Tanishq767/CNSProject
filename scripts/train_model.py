"""Train DNSGuard's Random Forest from a labelled compatible CSV."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.feature_extraction import extract_features
from src.ml_detector import train
from src.traffic_loader import load_csv

parser = argparse.ArgumentParser(description="Train DNSGuard on a labelled DNS CSV.")
parser.add_argument("--input", default=str(ROOT / "data" / "sample" / "synthetic_dns_queries.csv"))
parser.add_argument("--model", default=str(ROOT / "models" / "random_forest.joblib"))
args = parser.parse_args()
raw, mapping = load_csv(args.input)
if "label" not in raw:
    raise SystemExit("Input needs a recognised label column: label, class, target, or attack.")
features = extract_features(raw)
result = train(features, args.model)
print(f"Column mapping: {mapping}")
print(f"Saved model: {args.model}")
print(f"Metrics on held-out data: {result['metrics']}")
