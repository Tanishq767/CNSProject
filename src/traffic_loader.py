"""Offline CSV and PCAP input for DNSGuard."""
from __future__ import annotations

from pathlib import Path
import pandas as pd


QUERY_NAMES = ("query", "qname", "domain", "domain_name", "dns_query", "hostname", "host")
TIME_NAMES = ("timestamp", "time", "datetime", "date_time")
LABEL_NAMES = ("label", "class", "target", "is_malicious", "malicious", "attack")
RCODE_NAMES = ("rcode", "response_code", "dns_rcode")


def _find_column(columns: list[str], options: tuple[str, ...]) -> str | None:
    lowered = {str(column).strip().lower(): column for column in columns}
    return next((lowered[name] for name in options if name in lowered), None)


def load_csv(path_or_buffer) -> tuple[pd.DataFrame, dict[str, str]]:
    raw = pd.read_csv(path_or_buffer)
    if raw.empty:
        raise ValueError("The CSV contains no rows.")
    mapping: dict[str, str] = {}
    for output, choices in (("query", QUERY_NAMES), ("timestamp", TIME_NAMES), ("label", LABEL_NAMES), ("rcode", RCODE_NAMES)):
        found = _find_column(list(raw.columns), choices)
        if found:
            mapping[output] = found
    if "query" not in mapping:
        raise ValueError(f"Could not identify a DNS query column. Available columns: {', '.join(map(str, raw.columns))}")
    clean = pd.DataFrame({output: raw[input_name] for output, input_name in mapping.items()})
    clean = clean.dropna(subset=["query"]).drop_duplicates().reset_index(drop=True)
    return clean, mapping


def load_pcap(path_or_buffer) -> pd.DataFrame:
    """Read DNS questions plus matching response rcode values from a PCAP using Scapy."""
    try:
        from scapy.all import DNS, DNSQR, IP, IPv6, UDP, rdpcap
    except ImportError as exc:
        raise RuntimeError("PCAP support requires Scapy. Install requirements.txt first.") from exc
    packets = rdpcap(str(path_or_buffer) if isinstance(path_or_buffer, Path) else path_or_buffer)
    responses: dict[tuple[int, str, str], int] = {}
    questions: list[dict] = []
    for packet in packets:
        try:
            if not packet.haslayer(DNS) or not packet.haslayer(UDP):
                continue
            dns = packet[DNS]
            ip = packet[IP] if packet.haslayer(IP) else packet[IPv6] if packet.haslayer(IPv6) else None
            if ip is None:
                continue
            if dns.qr == 1:
                responses[(int(dns.id), str(ip.dst), str(ip.src))] = int(dns.rcode)
            elif dns.qr == 0 and dns.qd and packet.haslayer(DNSQR):
                qname = bytes(packet[DNSQR].qname).decode("utf-8", "replace").rstrip(".")
                questions.append({"query": qname, "timestamp": float(packet.time), "_id": int(dns.id), "_src": str(ip.src), "_dst": str(ip.dst)})
        except Exception:
            # Individual malformed packets are deliberately ignored.
            continue
    for question in questions:
        rcode = responses.get((question.pop("_id"), question.pop("_src"), question.pop("_dst")), None)
        if rcode is not None:
            question["rcode"] = rcode
    if not questions:
        raise ValueError("No DNS query packets were found in this PCAP.")
    return pd.DataFrame(questions)


def detect_input(path: str | Path) -> str:
    suffix = Path(path).suffix.lower()
    if suffix == ".csv": return "csv"
    if suffix in {".pcap", ".pcapng", ".cap"}: return "pcap"
    raise ValueError("Unsupported file type. Upload a .csv, .pcap, .pcapng, or .cap file.")
