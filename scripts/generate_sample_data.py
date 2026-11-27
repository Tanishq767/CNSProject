"""Create a deterministic, labelled synthetic DNS dataset for offline testing only."""
from __future__ import annotations

from pathlib import Path
import random
import string
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
rng = random.Random(2026)
BENIGN = ["www", "api", "mail", "cdn", "login", "static", "images", "docs", "shop", "account"]
DOMAINS = ["example.com", "university.edu", "cloudservice.net", "news.org", "store.co"]
TUNNEL_DOMAINS = ["collector.invalid", "dns-data.test", "control-lab.local", "tunnel.example"]
rows = []
for i in range(300):
    rows.append({"query": f"{rng.choice(BENIGN)}.{rng.choice(DOMAINS)}", "timestamp": f"2026-01-01T10:{i//60:02d}:{i%60:02d}Z", "rcode": 0, "label": "benign"})
for i in range(300):
    token = "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(rng.randint(38, 58)))
    rows.append({"query": f"{token}.{rng.choice(TUNNEL_DOMAINS)}", "timestamp": f"2026-01-01T10:{i//30:02d}:{i%60:02d}Z", "rcode": 3 if i % 3 == 0 else 0, "label": "suspicious"})
rng.shuffle(rows)
out = ROOT / "data" / "sample" / "synthetic_dns_queries.csv"
out.parent.mkdir(parents=True, exist_ok=True)
pd.DataFrame(rows).to_csv(out, index=False)
print(f"Wrote {len(rows)} synthetic labelled records to {out}")
