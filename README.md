# DNSGuard

DNSGuard is an offline, explainable DNS tunnelling detection project for a Cryptography and Network Security course. It accepts DNS PCAP files or compatible CSV files, extracts real traffic features, applies independently visible rule-based detection, and can attach predictions from a persisted Random Forest model.

## Features

- Parses DNS question packets from PCAP/PCAPNG captures using Scapy and skips malformed or unrelated packets.
- Loads CSV files after inspecting their actual columns. Supported query names include `query`, `qname`, `domain`, and `dns_query`; it reports its detected mapping instead of assuming a dataset schema.
- Calculates DNS query length, payload/subdomain length, Shannon entropy, label statistics, digit ratio, query frequency, unique-query ratio, and NXDOMAIN ratio where a response exists.
- Provides an explainable, configurable rule detector with **Normal**, **Suspicious**, and **Highly Suspicious** outcomes.
- Trains, saves, loads, and evaluates a class-balanced Random Forest. When enough domains exist, entire base domains are held out to reduce domain-memorisation leakage.
- Offers a Streamlit dashboard with visualisations, results export, model metrics, and a safe bundled synthetic sample for an offline demo.

## Setup

```powershell
cd "C:\Users\tanis\OneDrive\Desktop\CNS project"
python -m pip install -r requirements.txt
python scripts/generate_sample_data.py
python scripts/train_model.py
streamlit run app.py
```

Open the local URL Streamlit displays, usually `http://localhost:8501`.

## Classroom demonstration

1. Start the dashboard and select **Bundled synthetic sample**.
2. Run analysis and inspect the query-length and entropy charts.
3. Open flagged rows to explain the exact rules that added to the score.
4. Train the model from the **Train & evaluate** tab and rerun analysis to display the ML result alongside—not merged with—the rule result.
5. Download the complete CSV analysis report.
6. For a PCAP demo, upload an offline DNS PCAP containing DNS questions; non-DNS packets are ignored.

## Input data and research reproducibility

The included `data/sample/synthetic_dns_queries.csv` is intentionally synthetic and labelled. It is useful for verifying execution and controlled demonstrations, **not** for reporting real-world detection effectiveness. Run experiments on a documented external dataset such as CIC-Bell-DNS-EXF-2021 only after inspecting its licence, fields, and label meaning.

For a labelled compatible dataset:

```powershell
python scripts/train_model.py --input path\to\labelled_dns.csv
python experiments/evaluate.py --input path\to\labelled_dns.csv
```

Evaluation writes actual calculated metrics to `experiments/results/evaluation.csv`; no model performance values are pre-filled or fabricated.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Layout

- `app.py` — Streamlit dashboard
- `src/` — parser, feature extraction, rules, ML, reports
- `data/sample/` — reproducible synthetic DNS data
- `scripts/` — sample-data generation and model training
- `experiments/` — detector comparison script and generated results
- `tests/` — unit tests for core behaviour

## Limitations and ethical scope

DNSGuard performs offline detection and analysis only; it does not scan networks, intercept traffic, block traffic, or create tunnels. Long/high-entropy domains are signals that deserve investigation—not proof of malicious activity. Encrypted DNS, incomplete captures, public-suffix edge cases, and dataset shift may limit results.
