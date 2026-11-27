"""Create a tiny offline DNS PCAP to demonstrate the PCAP parser."""
from pathlib import Path
from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, wrpcap

ROOT = Path(__file__).resolve().parents[1]
out = ROOT / "data" / "sample" / "dns_demo.pcap"
out.parent.mkdir(parents=True, exist_ok=True)
packets = []
for ident, query, rcode in [(100, "www.example.com.", 0), (101, "a8sd91ks2m9q8v7x6c5b4n3m2k1.collector.invalid.", 3)]:
    question = IP(src="10.0.0.10", dst="8.8.8.8") / UDP(sport=53000 + ident, dport=53) / DNS(id=ident, rd=1, qd=DNSQR(qname=query))
    answer = IP(src="8.8.8.8", dst="10.0.0.10") / UDP(sport=53, dport=53000 + ident) / DNS(id=ident, qr=1, rcode=rcode, qd=DNSQR(qname=query), an=DNSRR(rrname=query, rdata="192.0.2.1"))
    packets.extend([question, answer])
wrpcap(str(out), packets)
print(f"Wrote {len(packets)} packets to {out}")
