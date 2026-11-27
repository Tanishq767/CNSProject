"""Export analysis tables and reproducibility metadata."""
from __future__ import annotations
from pathlib import Path
from datetime import datetime, timezone
import json
import pandas as pd

def export_csv(results: pd.DataFrame) -> bytes:
    return results.to_csv(index=False).encode("utf-8")

def write_run_summary(output_dir: str | Path, results: pd.DataFrame, source: str, extra: dict | None = None) -> Path:
    output_dir = Path(output_dir); output_dir.mkdir(parents=True, exist_ok=True)
    summary = {"created_at": datetime.now(timezone.utc).isoformat(), "source": source, "total_queries": int(len(results)), "rule_counts": results.get("rule_label", pd.Series(dtype=str)).value_counts().to_dict(), **(extra or {})}
    path = output_dir / "latest_run.json"; path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return path
