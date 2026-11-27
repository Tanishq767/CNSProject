"""Streamlit dashboard for offline DNS tunnelling detection and analysis."""
from __future__ import annotations

from pathlib import Path
import tempfile
import pandas as pd
import streamlit as st
import matplotlib.pyplot as plt
import seaborn as sns

from src.feature_extraction import extract_features
from src.ml_detector import load_model, predict, train
from src.report_generator import export_csv, write_run_summary
from src.rule_detector import RuleThresholds, detect
from src.traffic_loader import detect_input, load_csv, load_pcap

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "models" / "random_forest.joblib"
SAMPLE_PATH = ROOT / "data" / "sample" / "synthetic_dns_queries.csv"

st.set_page_config(page_title="DNSGuard", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
  :root { --dnsguard-ink:#102f34; --dnsguard-muted:#486167; --dnsguard-surface:#f7faf9; --dnsguard-accent:#087d72; }
  .stApp { background:var(--dnsguard-surface); }
  [data-testid="stMain"], [data-testid="stMain"] * { color:var(--dnsguard-ink); }
  [data-testid="stMain"] p, [data-testid="stMain"] .stCaption { color:var(--dnsguard-muted); }
  [data-testid="stMain"] h1, [data-testid="stMain"] h2, [data-testid="stMain"] h3 { color:#083f42; }
  [data-testid="stMain"] [data-baseweb="tab-list"] { border-bottom:1px solid #b9c9c6; }
  [data-testid="stMain"] button[role="tab"] { color:#35555a !important; }
  [data-testid="stMain"] button[role="tab"][aria-selected="true"] { color:var(--dnsguard-accent) !important; font-weight:700; }
  [data-testid="stMain"] [data-baseweb="select"] *, [data-testid="stMain"] input { color:var(--dnsguard-ink) !important; }
  [data-testid="stMain"] [data-testid="stFileUploaderDropzone"] { background:#fff; border-color:#9bbab4; }
  [data-testid="stMain"] [data-testid="stFileUploaderDropzone"] * { color:var(--dnsguard-ink) !important; }
  [data-testid="stMain"] [data-testid="stDataFrame"] { background:#fff; }
  .hero { padding:1.5rem 0 .75rem; }
  .hero h1 { color:#093d3d; }
  .pill { display:inline-block; padding:3px 9px; border-radius:99px; background:#d8f1ea; color:#096b5b !important; font-size:.8rem; font-weight:700; }
</style>
""", unsafe_allow_html=True)

def load_uploaded(uploaded):
    kind = detect_input(uploaded.name)
    if kind == "csv":
        return load_csv(uploaded)[0], "CSV"
    with tempfile.NamedTemporaryFile(suffix=Path(uploaded.name).suffix, delete=False) as tmp:
        tmp.write(uploaded.getvalue()); temp_path = tmp.name
    try:
        return load_pcap(temp_path), "PCAP"
    finally:
        Path(temp_path).unlink(missing_ok=True)

def run_analysis(raw: pd.DataFrame, source: str, thresholds: RuleThresholds):
    features = extract_features(raw)
    results = detect(features, thresholds)
    try:
        results = predict(results, MODEL_PATH)
        model_status = "Random Forest prediction enabled"
    except FileNotFoundError:
        model_status = "Rule-based analysis only — train or load a model to enable ML predictions."
    write_run_summary(ROOT / "data" / "processed", results, source, {"model_status": model_status})
    return results, model_status

def show_metrics(results: pd.DataFrame):
    counts = results["rule_label"].value_counts()
    total = len(results); suspicious = int((results["rule_label"] != "Normal").sum())
    for column, label, value in zip(st.columns(4), ["DNS queries", "Normal", "Suspicious", "Highly suspicious"], [total, int(counts.get("Normal", 0)), int(counts.get("Suspicious", 0)), int(counts.get("Highly Suspicious", 0))]):
        column.metric(label, value)
    st.caption(f"Suspicious traffic rate: **{suspicious / total * 100:.1f}%** · Rule detector and ML model remain independent.")

def show_charts(results: pd.DataFrame):
    left, right = st.columns(2)
    with left:
        fig, ax = plt.subplots(); sns.histplot(data=results, x="query_length", hue="rule_label", multiple="stack", ax=ax, palette="viridis"); ax.set_title("DNS query length distribution"); st.pyplot(fig, clear_figure=True)
    with right:
        fig, ax = plt.subplots(); sns.histplot(data=results, x="shannon_entropy", hue="rule_label", multiple="stack", ax=ax, palette="magma"); ax.set_title("Shannon entropy distribution"); st.pyplot(fig, clear_figure=True)
    if results["timestamp"].notna().any():
        time_frame = results.dropna(subset=["timestamp"]).copy(); time_frame["minute"] = pd.to_datetime(time_frame["timestamp"]).dt.floor("min")
        chart = time_frame.groupby("minute").size().rename("queries"); st.line_chart(chart, y="queries", height=220)

with st.sidebar:
    st.header("Detection settings")
    st.caption("Thresholds are visible and configurable for reproducible rule-based experiments.")
    thresholds = RuleThresholds(
        query_length=st.slider("Query length", 20, 140, 55), entropy=st.slider("Entropy", 2.0, 5.0, 3.65, .05),
        subdomain_length=st.slider("Subdomain length", 10, 100, 35), digit_ratio=st.slider("Digit ratio", 0.0, 0.9, .18, .01),
        query_frequency=st.slider("Query frequency / min", 2, 120, 20), unique_query_ratio=st.slider("Unique query ratio", 0.0, 1.0, .75, .05),
        nxdomain_ratio=st.slider("NXDOMAIN ratio", 0.0, 1.0, .35, .05),
    )
    st.divider(); st.subheader("Model")
    if MODEL_PATH.exists():
        bundle = load_model(MODEL_PATH); st.success("Random Forest loaded")
        st.caption(f"Held-out F1: {bundle['metrics']['f1']:.3f} · Test rows: {bundle['test_rows']}")
    else: st.warning("No saved model")

st.markdown("<div class='hero'><span class='pill'>OFFLINE DNS TUNNELLING ANALYSIS</span><h1>DNSGuard 🛡️</h1><p>Inspect DNS PCAPs and compatible CSV files using transparent statistical rules and an optional Random Forest classifier.</p></div>", unsafe_allow_html=True)
tab_analyse, tab_model, tab_about = st.tabs(["Analyze traffic", "Train & evaluate", "Method notes"])

with tab_analyse:
    source_choice = st.radio("Data source", ["Upload CSV or PCAP", "Bundled synthetic sample"], horizontal=True)
    uploaded = st.file_uploader("Upload DNS traffic", type=["csv", "pcap", "pcapng", "cap"], disabled=source_choice != "Upload CSV or PCAP")
    if st.button("Run DNS analysis", type="primary"):
        try:
            if source_choice == "Bundled synthetic sample": raw, source = load_csv(SAMPLE_PATH)[0], "Bundled synthetic sample"
            elif uploaded: raw, source = load_uploaded(uploaded)
            else: raise ValueError("Choose a file or select the bundled sample.")
            results, status = run_analysis(raw, source, thresholds)
            st.session_state["results"], st.session_state["source"], st.session_state["status"] = results, source, status
        except Exception as exc: st.error(f"Analysis could not run: {exc}")
    if "results" in st.session_state:
        results = st.session_state["results"]
        st.info(f"Source: {st.session_state['source']} · {st.session_state['status']}")
        show_metrics(results); show_charts(results)
        st.subheader("Flagged DNS queries")
        flagged = results[results["rule_label"] != "Normal"]
        columns = [column for column in ["query", "rule_label", "rule_score", "rule_reasons", "ml_prediction", "ml_probability", "query_length", "shannon_entropy", "query_frequency", "nxdomain_ratio"] if column in flagged]
        st.dataframe(flagged[columns], use_container_width=True, hide_index=True)
        st.download_button("Export complete analysis as CSV", export_csv(results), "dnsguard_analysis.csv", "text/csv")

with tab_model:
    st.subheader("Train a real Random Forest model")
    st.write("Training uses labelled records only. Where enough domains exist, whole base domains are held out so the model cannot merely memorise a domain name.")
    training_file = st.file_uploader("Optional labelled training CSV", type="csv", key="training")
    if st.button("Train model", type="primary"):
        try:
            raw = load_csv(training_file)[0] if training_file else load_csv(SAMPLE_PATH)[0]
            if "label" not in raw: raise ValueError("The training CSV needs a recognised label or class column.")
            result = train(extract_features(raw), MODEL_PATH)
            st.success("Model trained and saved locally."); st.json({key: value for key, value in result.items() if key != "pipeline"})
        except Exception as exc: st.error(f"Training failed: {exc}")
    if MODEL_PATH.exists():
        metric = load_model(MODEL_PATH)["metrics"]
        st.subheader("Latest held-out model metrics")
        st.json(metric)

with tab_about:
    st.markdown("""### What DNSGuard measures
Per-query features include DNS name length, subdomain length, Shannon entropy, label structure, digits, and unusual characters. Behavioural features include query frequency, uniqueness, and NXDOMAIN ratio only when response data exists.

### Important limits
High entropy or a long DNS name is an indicator, not proof of tunnelling. PCAP captures may omit responses, encrypted DNS is outside the parser's visibility, and the bundled dataset is **synthetic for reproducible testing**. Use a documented real labelled dataset for research claims and report the resulting metrics rather than assuming these sample results generalise.
""")
