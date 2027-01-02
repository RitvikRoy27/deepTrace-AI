from __future__ import annotations

import json
import math
import os
import shutil
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402
from app.services.flow_feature_extractor import (  # noqa: E402
    FLOW_FEATURE_NAMES,
    FLOW_FEATURE_SCHEMA_VERSION,
    FlowFeatureExtractor,
)
from app.services.monitor_service import LiveMonitorManager, monitor_manager  # noqa: E402


def _run_cpp_ndjson(pcap_bytes: bytes) -> List[Dict[str, Any]]:
    linux_bin = REPO_ROOT / "build-linux" / "dpi_engine"
    if os.name == "nt":
        wsl_exe = shutil.which("wsl.exe") or "wsl.exe"
        cmd = [wsl_exe, "-d", settings.wsl_distro, "--", settings.wsl_dpi_binary, "--stdin", "--json-stream"]
    elif linux_bin.is_file():
        cmd = [str(linux_bin), "--stdin", "--json-stream"]
    else:
        raise unittest.SkipTest("WSL or build-linux/dpi_engine unavailable")

    proc = subprocess.run(cmd, input=pcap_bytes, capture_output=True, timeout=20, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace"))
    return [
        json.loads(line)
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines()
        if line.strip().startswith("{")
    ]


def _pkt(
    *,
    src_ip: str = "10.0.0.10",
    dst_ip: str = "93.184.216.34",
    src_port: int = 51000,
    dst_port: int = 443,
    protocol: str = "TCP",
    ip_version: int = 4,
    ts_sec: int = 1704000000,
    ts_usec: int = 0,
    size: int = 60,
    payload_len: int = 0,
    tcp_flags: str = "",
    app: str = "Unknown",
    sni: str = "",
    inspection_source: str = "NONE",
    action: str = "FORWARD",
    dns_qr: int | None = None,
    dns_rcode: int | None = None,
    dns_qtype: int | None = None,
) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "type": "packet",
        "id": 1,
        "ts_sec": ts_sec,
        "ts_usec": ts_usec,
        "ip_version": ip_version,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "size": size,
        "payload_len": payload_len,
        "tcp_flags": tcp_flags,
        "app": app,
        "sni": sni,
        "inspection_source": inspection_source,
        "action": action,
    }
    if dns_qr is not None:
        rec["dns_qr"] = dns_qr
    if dns_rcode is not None:
        rec["dns_rcode"] = dns_rcode
    if dns_qtype is not None:
        rec["dns_qtype"] = dns_qtype
    return rec


class FlowFeatureExtractorTests(unittest.TestCase):
    def test_01_schema_metadata_and_bidirectional_tcp_features(self) -> None:
        ext = FlowFeatureExtractor()
        schema = ext.get_schema()
        self.assertEqual(schema["schema_version"], FLOW_FEATURE_SCHEMA_VERSION)
        self.assertEqual(schema["feature_count"], len(FLOW_FEATURE_NAMES))

        # Bidirectional IPv4 TCP handshake + data + FIN over 2.0s
        ext.observe_packet(_pkt(ts_sec=1704000000, ts_usec=0, size=66, payload_len=0, tcp_flags="SYN"))
        ext.observe_packet(
            _pkt(
                src_ip="93.184.216.34",
                dst_ip="10.0.0.10",
                src_port=443,
                dst_port=51000,
                ts_sec=1704000000,
                ts_usec=500000,
                size=66,
                payload_len=0,
                tcp_flags="SYN ACK",
            )
        )
        ext.observe_packet(
            _pkt(
                ts_sec=1704000001,
                ts_usec=0,
                size=180,
                payload_len=126,
                tcp_flags="ACK PSH",
                app="HTTPS",
                sni="example.com",
                inspection_source="TLS_SNI",
            )
        )
        ext.observe_packet(
            _pkt(
                src_ip="93.184.216.34",
                dst_ip="10.0.0.10",
                src_port=443,
                dst_port=51000,
                ts_sec=1704000002,
                ts_usec=0,
                size=60,
                payload_len=0,
                tcp_flags="FIN ACK",
                app="HTTPS",
            )
        )

        res = ext.get_flow_features(limit=10, expire_before_read=False)
        self.assertEqual(res["count"], 1)
        item = res["flows"][0]
        f = item["features"]
        vec = item["vector"]

        self.assertEqual(len(vec), len(FLOW_FEATURE_NAMES))
        self.assertTrue(all(math.isfinite(x) for x in vec))
        self.assertEqual(f["ip_version"], 4)
        self.assertEqual(f["protocol_num"], 6)
        self.assertEqual(f["src_port"], 51000)
        self.assertEqual(f["dst_port"], 443)
        self.assertEqual(f["dst_port_is_well_known"], 1)
        self.assertAlmostEqual(f["flow_duration_s"], 2.0, places=5)
        self.assertEqual(f["fwd_packets"], 2)
        self.assertEqual(f["bwd_packets"], 2)
        self.assertEqual(f["total_packets"], 4)
        self.assertEqual(f["fwd_bytes"], 246)
        self.assertEqual(f["bwd_bytes"], 126)
        self.assertEqual(f["total_bytes"], 372)
        self.assertEqual(f["fwd_payload_bytes"], 126)
        self.assertEqual(f["bwd_payload_bytes"], 0)
        self.assertAlmostEqual(f["packet_rate_pps"], 2.0, places=4)
        self.assertAlmostEqual(f["byte_rate_bps"], 186.0, places=4)
        self.assertEqual(f["min_packet_size"], 60)
        self.assertEqual(f["max_packet_size"], 180)
        self.assertAlmostEqual(f["mean_iat_s"], 2.0 / 3.0, places=4)
        self.assertAlmostEqual(f["bwd_fwd_packet_ratio"], 1.0, places=4)
        self.assertEqual(f["syn_count"], 2)
        self.assertEqual(f["syn_without_ack_count"], 1)
        self.assertEqual(f["syn_ack_count"], 1)
        self.assertEqual(f["ack_count"], 3)
        self.assertEqual(f["fin_count"], 1)
        self.assertEqual(f["psh_count"], 1)
        self.assertEqual(f["has_sni"], 1)
        self.assertEqual(f["is_classified"], 1)
        self.assertEqual(f["is_closed"], 1)

    def test_02_ipv6_and_dns_indicators(self) -> None:
        ext = FlowFeatureExtractor()
        ext.observe_packet(
            _pkt(
                src_ip="2001:db8::1",
                dst_ip="2001:4860:4860::8888",
                src_port=53000,
                dst_port=53,
                protocol="IPv6-UDP",
                ip_version=6,
                ts_sec=1704000010,
                ts_usec=0,
                size=85,
                payload_len=29,
                app="DNS",
                sni="bad.example.invalid",
                inspection_source="DNS_QUERY",
                dns_qr=0,
                dns_rcode=0,
                dns_qtype=1,
            )
        )
        ext.observe_packet(
            _pkt(
                src_ip="2001:4860:4860::8888",
                dst_ip="2001:db8::1",
                src_port=53,
                dst_port=53000,
                protocol="IPv6-UDP",
                ip_version=6,
                ts_sec=1704000010,
                ts_usec=25000,
                size=96,
                payload_len=40,
                app="DNS",
                sni="bad.example.invalid",
                inspection_source="DNS_QUERY",
                dns_qr=1,
                dns_rcode=3,
                dns_qtype=1,
            )
        )
        res = ext.get_flow_features(expire_before_read=False)
        self.assertEqual(res["count"], 1)
        f = res["flows"][0]["features"]
        self.assertEqual(f["ip_version"], 6)
        self.assertEqual(f["protocol_num"], 17)
        self.assertEqual(f["has_dns"], 1)
        self.assertEqual(f["dns_query_count"], 1)
        self.assertEqual(f["dns_response_count"], 1)
        self.assertEqual(f["dns_nxdomain_count"], 1)
        self.assertEqual(f["dns_servfail_count"], 0)
        self.assertEqual(f["dns_unique_domains"], 1)
        self.assertAlmostEqual(f["flow_duration_s"], 0.025, places=6)

    def test_03_single_packet_missing_timestamps_and_non_flow_safety(self) -> None:
        ext = FlowFeatureExtractor()
        # Non-flow protocols and malformed events must be safely ignored
        ext.observe_packet({"type": "packet", "protocol": "ICMP", "src_ip": "10.0.0.1", "dst_ip": "8.8.8.8"})
        ext.observe_packet({"type": "packet", "protocol": "ARP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"})
        # Single packet UDP flow with missing timestamp -> finite 0.0 duration & rates
        ext.observe_packet(
            _pkt(
                protocol="UDP",
                src_port=40000,
                dst_port=51820,
                ts_sec=0,
                ts_usec=0,
                size=120,
                payload_len=78,
            )
        )
        res = ext.get_flow_features(expire_before_read=False)
        self.assertEqual(res["count"], 1)
        f = res["flows"][0]["features"]
        vec = res["flows"][0]["vector"]
        self.assertEqual(f["total_packets"], 1)
        self.assertEqual(f["flow_duration_s"], 0.0)
        self.assertEqual(f["packet_rate_pps"], 0.0)
        self.assertEqual(f["byte_rate_bps"], 0.0)
        self.assertEqual(f["mean_iat_s"], 0.0)
        self.assertEqual(f["bwd_fwd_packet_ratio"], 0.0)
        self.assertTrue(all(math.isfinite(x) for x in vec))

    def test_04_bounded_lru_eviction_and_idle_expiry(self) -> None:
        ext = FlowFeatureExtractor(max_flows=3, idle_timeout_seconds=60.0)
        t0 = 1704000100
        for port in (1001, 1002, 1003, 1004):
            ext.observe_packet(_pkt(dst_port=port, ts_sec=t0 + (port - 1000)))
        snap = ext.get_flow_features(limit=10, expire_before_read=False)
        self.assertEqual(snap["retained_flows"], 3)
        self.assertEqual(snap["total_flows_seen"], 4)
        self.assertEqual(snap["evicted_flows"], 1)

        expired = ext.expire_stale_flows(current_ts=t0 + 100.0)
        self.assertEqual(expired, 3)
        self.assertEqual(ext.get_flow_features(limit=10, expire_before_read=False)["retained_flows"], 0)

    def test_05_real_cpp_dpi_pipeline_to_monitor_manager(self) -> None:
        pcap_path = REPO_ROOT / "test_dpi.pcap"
        if not pcap_path.is_file():
            raise unittest.SkipTest("test_dpi.pcap not found")
        events = _run_cpp_ndjson(pcap_path.read_bytes())

        mgr = LiveMonitorManager()
        with mgr._lock:
            for ev in events:
                mgr._ingest_dpi_event_locked(ev)

        res = mgr.get_flow_features(limit=100)
        self.assertEqual(res["feature_count"], len(FLOW_FEATURE_NAMES))
        self.assertEqual(res["retained_flows"], 27)
        yt_tls = next(
            f for f in res["flows"]
            if f["sni"] == "www.youtube.com" and f["protocol"] == "TCP"
        )
        self.assertEqual(yt_tls["features"]["total_packets"], 4)
        self.assertEqual(yt_tls["features"]["fwd_packets"], 3)
        self.assertEqual(yt_tls["features"]["bwd_packets"], 1)
        self.assertEqual(yt_tls["features"]["has_sni"], 1)
        self.assertEqual(yt_tls["features"]["is_classified"], 1)
        self.assertTrue(all(math.isfinite(x) for x in yt_tls["vector"]))

        yt_dns = next(
            f for f in res["flows"]
            if f["sni"] == "www.youtube.com" and f["protocol"] == "UDP"
        )
        self.assertEqual(yt_dns["features"]["has_dns"], 1)
        self.assertEqual(yt_dns["features"]["dns_query_count"], 1)


if __name__ == "__main__":
    unittest.main()
