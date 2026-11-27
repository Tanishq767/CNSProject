import tempfile
import unittest
from pathlib import Path
from scapy.all import DNS, DNSQR, IP, UDP, wrpcap
from src.traffic_loader import load_pcap

class ParserTests(unittest.TestCase):
    def test_extracts_dns_question_from_pcap(self):
        packet = IP(src="10.0.0.1", dst="1.1.1.1") / UDP(sport=54000, dport=53) / DNS(id=9, qd=DNSQR(qname="www.example.com."))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.pcap"; wrpcap(str(path), [packet])
            result = load_pcap(path)
        self.assertEqual(result.loc[0, "query"], "www.example.com")

if __name__ == "__main__": unittest.main()
