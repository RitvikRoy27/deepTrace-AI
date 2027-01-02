from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import patch
from urllib.parse import urlencode

import anyio

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.services.monitor_service import _empty_stats, monitor_manager  # noqa: E402
from app.services.threat_detector import ThreatDetector, ThreatThresholds  # noqa: E402


async def _asgi_get(
    app: Any, path: str, query_params: Dict[str, Any] | None = None
) -> Tuple[int, Dict[str, Any]]:
    query_string = urlencode(query_params or {}).encode("utf-8")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": query_string,
        "headers": [(b"host", b"127.0.0.1:8000")],
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }

    sent_messages: List[Dict[str, Any]] = []

    async def receive() -> Dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Dict[str, Any]) -> None:
        sent_messages.append(message)

    await app(scope, receive, send)
    status_code = next(
        m["status"] for m in sent_messages if m["type"] == "http.response.start"
    )
    body = b"".join(
        m.get("body", b"") for m in sent_messages if m["type"] == "http.response.body"
    )
    return status_code, json.loads(body.decode("utf-8"))


def _make_pkt(
    *,
    pkt_id: int = 1,
    ts: float = 1700002000.0,
    src_ip: str = "192.168.1.50",
    dst_ip: str = "93.184.216.34",
    src_port: int = 51000,
    dst_port: int = 443,
    protocol: str = "TCP",
    tcp_flags: str = "SYN",
    size: int = 60,
    payload_len: int = 0,
    ip_version: int = 4,
    app: str = "Unknown",
    sni: str = "",
    inspection_source: str = "NONE",
    **extra: Any,
) -> Dict[str, Any]:
    ts_sec = int(ts)
    ts_usec = int(round((ts - ts_sec) * 1_000_000))
    pkt = {
        "type": "packet",
        "id": pkt_id,
        "ts_sec": ts_sec,
        "ts_usec": ts_usec,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "tcp_flags": tcp_flags,
        "size": size,
        "payload_len": payload_len,
        "ip_version": ip_version,
        "action": "FORWARD",
        "app": app,
        "sni": sni,
        "inspection_source": inspection_source,
    }
    pkt.update(extra)
    return pkt


def _build_cpp_synthetic_threat_pcap() -> bytes:
    """Construct raw Ethernet PCAP triggering SYN scan + NXDOMAIN via C++ engine."""
    def eth(dst: bytes, src: bytes, et: int, payload: bytes) -> bytes:
        return dst + src + struct.pack("!H", et) + payload

    def ipv4(src: bytes, dst: bytes, proto: int, payload: bytes) -> bytes:
        hdr = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, src, dst
        )
        return eth(
            b"\xaa\xbb\xcc\xdd\xee\xff", b"\x00\x11\x22\x33\x44\x55", 0x0800, hdr + payload
        )

    def tcp_syn(sport: int, dport: int) -> bytes:
        return struct.pack("!HHIIBBHHH", sport, dport, 100, 0, 0x50, 0x02, 65535, 0, 0)

    def udp(sport: int, dport: int, payload: bytes) -> bytes:
        return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

    def dns_nxdomain(domain: str) -> bytes:
        qn = (
            b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split("."))
            + b"\x00"
        )
        # QR=1, RCODE=3 (NXDOMAIN) -> 0x81, 0x83
        return struct.pack("!HHHHHH", 0x2222, 0x8183, 1, 0, 0, 0) + qn + struct.pack("!HH", 1, 1)

    scanner = bytes([10, 0, 0, 77])
    victim = bytes([10, 0, 0, 10])
    resolver = bytes([8, 8, 8, 8])
    dns_client = bytes([10, 0, 0, 88])

    frames: List[bytes] = []
    # 28 distinct ports TCP SYN scan (triggers MEDIUM PORT_SCAN)
    for idx in range(28):
        frames.append(ipv4(scanner, victim, 6, tcp_syn(45000 + idx, 1000 + idx)))
    # 18 NXDOMAIN responses from resolver -> dns_client (triggers LOW SUSPICIOUS_DNS)
    for idx in range(18):
        frames.append(
            ipv4(
                resolver,
                dns_client,
                17,
                udp(53, 52000 + idx, dns_nxdomain(f"missing{idx}.bad.example")),
            )
        )

    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, fr in enumerate(frames):
        out.extend(struct.pack("<IIII", 1700003000, 1000 + i * 100, len(fr), len(fr)))
        out.extend(fr)
    return bytes(out)


def _run_cpp_ndjson(pcap_bytes: bytes) -> List[Dict[str, Any]]:
    linux_bin = REPO_ROOT / "build-linux" / "dpi_engine"
    if os.name == "nt":
        cmd = [
            shutil.which("wsl.exe") or "wsl.exe",
            "-d",
            settings.wsl_distro,
            "--",
            settings.wsl_dpi_binary,
            "--stdin",
            "--json-stream",
        ]
    elif linux_bin.is_file():
        cmd = [str(linux_bin), "--stdin", "--json-stream"]
    else:
        raise unittest.SkipTest("WSL or build-linux/dpi_engine unavailable")

    proc = subprocess.run(cmd, input=pcap_bytes, capture_output=True, timeout=15, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace"))
    return [
        json.loads(line)
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines()
        if line.strip().startswith("{")
    ]


class ThreatDetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        with monitor_manager._lock:
            monitor_manager._packets.clear()
            monitor_manager._dpi_aggregator.clear()
            monitor_manager._threat_detector.clear()
            monitor_manager._stats = _empty_stats()
            monitor_manager._capture_status = "idle"
            monitor_manager._processing_status = "idle"
            monitor_manager._last_error = ""
            monitor_manager._seq = 0

    def test_01_normal_browsing_produces_no_alerts(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        # 20 normal completed HTTPS connections + 20 DNS lookups + gateway ARP + ping
        for i in range(20):
            server = f"142.250.185.{10 + (i % 4)}"
            det.observe_packet(_make_pkt(pkt_id=i * 4, ts=t0 + i * 0.2, dst_ip=server, src_port=50000 + i, dst_port=443, tcp_flags="SYN"))
            det.observe_packet(_make_pkt(pkt_id=i * 4 + 1, ts=t0 + i * 0.2 + 0.01, src_ip=server, dst_ip="192.168.1.50", src_port=443, dst_port=50000 + i, tcp_flags="SYN ACK"))
            det.observe_packet(_make_pkt(pkt_id=i * 4 + 2, ts=t0 + i * 0.2 + 0.02, dst_ip=server, src_port=50000 + i, dst_port=443, tcp_flags="ACK PSH", payload_len=120, sni="www.google.com", inspection_source="TLS_SNI"))
            det.observe_packet(_make_pkt(pkt_id=i * 4 + 3, ts=t0 + i * 0.2 + 0.03, dst_ip="8.8.8.8", src_port=52000 + i, dst_port=53, protocol="UDP", tcp_flags="", sni=f"host{i}.example.com", dns_qr=0, dns_rcode=0, dns_qtype=1))
        det.observe_packet(_make_pkt(pkt_id=200, ts=t0 + 5.0, protocol="ARP", tcp_flags="", arp_op="request", sender_ip="192.168.1.50", target_ip="192.168.1.1"))
        det.observe_packet(_make_pkt(pkt_id=201, ts=t0 + 5.5, dst_ip="8.8.8.8", protocol="ICMP", tcp_flags="", icmp_type=8, icmp_code=0))

        self.assertEqual(det.get_summary(status={})["active_alerts"], 0)
        self.assertEqual(det.get_alerts()["count"], 0)

    def test_02_ipv4_tcp_vertical_port_scan(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        for p in range(30):
            det.observe_packet(_make_pkt(pkt_id=p, ts=t0 + p * 0.05, dst_ip="10.0.0.5", src_port=41000 + p, dst_port=100 + p, tcp_flags="SYN"))

        alerts = det.get_alerts()["alerts"]
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["category"], "PORT_SCAN")
        self.assertEqual(alert["severity"], "MEDIUM")
        self.assertEqual(alert["ip_version"], 4)
        self.assertEqual(alert["evidence"]["distinct_ports"], 30)

    def test_03_ipv6_tcp_vertical_port_scan(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        src6 = "2001:db8::99"
        dst6 = "2606:4700::1111"
        for p in range(65):
            det.observe_packet(
                _make_pkt(
                    pkt_id=p,
                    ts=t0 + p * 0.02,
                    src_ip=src6,
                    dst_ip=dst6,
                    src_port=42000 + p,
                    dst_port=200 + p,
                    protocol="IPv6-TCP",
                    ip_version=6,
                    tcp_flags="SYN",
                )
            )

        alerts = [a for a in det.get_alerts()["alerts"] if a["category"] == "PORT_SCAN"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertEqual(alerts[0]["ip_version"], 6)
        self.assertEqual(alerts[0]["src_ip"], src6)
        self.assertEqual(alerts[0]["evidence"]["distinct_ports"], 65)

    def test_04_excessive_connection_attempts(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        # 120 SYN attempts to single port 443 -> triggers EXCESSIVE_CONNECTIONS without PORT_SCAN
        for i in range(120):
            det.observe_packet(_make_pkt(pkt_id=i, ts=t0 + i * 0.1, dst_ip="198.51.100.20", src_port=30000 + i, dst_port=443, tcp_flags="SYN"))

        alerts = det.get_alerts()["alerts"]
        self.assertEqual([a["category"] for a in alerts], ["EXCESSIVE_CONNECTIONS"])
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertEqual(alerts[0]["evidence"]["connection_attempts"], 120)

    def test_05_dns_query_volume_burst_and_mdns_exclusion(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        # mDNS on 5353 must NOT trigger DNS burst
        for i in range(100):
            det.observe_packet(_make_pkt(pkt_id=i, ts=t0 + i * 0.05, dst_ip="224.0.0.251", src_port=5353, dst_port=5353, protocol="UDP", tcp_flags=""))
        self.assertEqual(det.get_alerts()["count"], 0)

        # 90 client DNS queries to same domain spaced > 1s would exceed query threshold; within 1s triggers query volume LOW at >= 80
        for i in range(90):
            det.observe_packet(_make_pkt(pkt_id=500 + i, ts=t0 + i * 0.2, dst_ip="8.8.8.8", src_port=51000 + i, dst_port=53, protocol="UDP", tcp_flags="", sni="repeat.example.com", dns_qr=0, dns_rcode=0))

        alerts = det.get_alerts()["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "SUSPICIOUS_DNS")
        self.assertEqual(alerts[0]["severity"], "LOW")
        self.assertEqual(alerts[0]["evidence"]["dns_queries"], 90)

    def test_06_unique_dns_domain_burst_with_aaaa_dedup(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        # Send 48 unique domains each with an immediate A + AAAA query pair within 0.05s (96 packets -> 48 deduped lookups)
        # Keep total queries under 150 and test unique domain threshold (>= 45 unique -> LOW; 82 unique -> MEDIUM)
        for i in range(42):
            dom = f"sub{i}.example.org"
            det.observe_packet(_make_pkt(pkt_id=i * 2, ts=t0 + i * 0.5, dst_ip="8.8.8.8", src_port=40000 + i, dst_port=53, protocol="UDP", tcp_flags="", sni=dom, dns_qr=0, dns_qtype=1))
            det.observe_packet(_make_pkt(pkt_id=i * 2 + 1, ts=t0 + i * 0.5 + 0.02, dst_ip="8.8.8.8", src_port=41000 + i, dst_port=53, protocol="UDP", tcp_flags="", sni=dom, dns_qr=0, dns_qtype=28))
        # Raise unique domains to 85 spaced cleanly (under 150 queries? 84 + 43 = 127 queries < 150 query medium threshold, 85 unique >= 80 unique MEDIUM!)
        for j in range(43):
            dom = f"extra{j}.example.org"
            det.observe_packet(_make_pkt(pkt_id=200 + j, ts=t0 + 25.0 + j * 0.1, dst_ip="8.8.8.8", src_port=42000 + j, dst_port=53, protocol="UDP", tcp_flags="", sni=dom, dns_qr=0, dns_qtype=1))

        alerts = det.get_alerts()["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "SUSPICIOUS_DNS")
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertEqual(alerts[0]["evidence"]["unique_domains"], 85)
        self.assertEqual(alerts[0]["evidence"]["deduplicated_lookups"], 85)

    def test_07_nxdomain_response_burst(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        for i in range(32):
            det.observe_packet(
                _make_pkt(
                    pkt_id=i,
                    ts=t0 + i * 0.1,
                    src_ip="8.8.8.8",
                    dst_ip="192.168.1.44",
                    src_port=53,
                    dst_port=55000 + i,
                    protocol="UDP",
                    tcp_flags="",
                    sni=f"nonexistent{i}.test",
                    dns_qr=1,
                    dns_rcode=3,
                    dns_qtype=1,
                )
            )
        alerts = det.get_alerts()["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "SUSPICIOUS_DNS")
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        # Must blame requesting client 192.168.1.44, NOT resolver 8.8.8.8
        self.assertEqual(alerts[0]["src_ip"], "192.168.1.44")
        self.assertEqual(alerts[0]["evidence"]["nxdomain_count"], 32)

    def test_08_servfail_response_burst(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        for i in range(18):
            det.observe_packet(
                _make_pkt(
                    pkt_id=i,
                    ts=t0 + i * 0.2,
                    src_ip="1.1.1.1",
                    dst_ip="192.168.1.45",
                    src_port=53,
                    dst_port=56000 + i,
                    protocol="UDP",
                    tcp_flags="",
                    sni=f"broken{i}.org",
                    dns_qr=1,
                    dns_rcode=2,
                    dns_qtype=1,
                )
            )
        alerts = det.get_alerts()["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "SUSPICIOUS_DNS")
        self.assertEqual(alerts[0]["severity"], "LOW")
        self.assertEqual(alerts[0]["src_ip"], "192.168.1.45")
        self.assertEqual(alerts[0]["evidence"]["servfail_count"], 18)

    def test_09_icmp_ipv4_horizontal_sweep(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        for i in range(1, 32):
            det.observe_packet(_make_pkt(pkt_id=i, ts=t0 + i * 0.1, dst_ip=f"10.0.1.{i}", protocol="ICMP", tcp_flags="", icmp_type=8, icmp_code=0))
        alerts = det.get_alerts()["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "NETWORK_RECON")
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertEqual(alerts[0]["evidence"]["unique_targets"], 31)

    def test_10_icmpv6_horizontal_sweep(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        for i in range(1, 18):
            det.observe_packet(_make_pkt(pkt_id=i, ts=t0 + i * 0.1, src_ip="2001:db8::5", dst_ip=f"2001:db8::{100 + i:x}", protocol="ICMPv6", ip_version=6, tcp_flags="", icmp_type=128, icmp_code=0))
        alerts = det.get_alerts()["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "NETWORK_RECON")
        self.assertEqual(alerts[0]["severity"], "LOW")
        self.assertEqual(alerts[0]["ip_version"], 6)

    def test_11_arp_horizontal_sweep(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        for i in range(1, 42):
            det.observe_packet(_make_pkt(pkt_id=i, ts=t0 + i * 0.1, protocol="ARP", tcp_flags="", arp_op="request", sender_ip="192.168.1.99", sender_mac="aa:11:22:33:44:55", target_ip=f"192.168.1.{100 + i}"))
        alerts = det.get_alerts()["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "NETWORK_RECON")
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertEqual(alerts[0]["evidence"]["sweep_type"], "arp_request")

    def test_12_duplicate_alert_suppression_and_escalation(self) -> None:
        det = ThreatDetector()
        t0 = 1700002000.0
        for p in range(65):
            det.observe_packet(_make_pkt(pkt_id=p, ts=t0 + p * 0.05, dst_ip="10.0.0.8", src_port=40000 + p, dst_port=500 + p, tcp_flags="SYN"))

        alerts = [a for a in det.get_alerts()["alerts"] if a["category"] == "PORT_SCAN"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertGreater(alerts[0]["hit_count"], 1)

    def test_13_active_to_resolved_transition(self) -> None:
        det = ThreatDetector(ThreatThresholds(resolve_timeout_seconds=90.0))
        t0 = 1700002000.0
        for p in range(26):
            det.observe_packet(_make_pkt(pkt_id=p, ts=t0 + p * 0.05, dst_ip="10.0.0.9", src_port=41000 + p, dst_port=700 + p, tcp_flags="SYN"))

        self.assertEqual(det.get_summary(status={})["active_alerts"], 1)
        # Quiet traffic arrives 95 seconds later -> transitions to RESOLVED
        det.observe_packet(_make_pkt(pkt_id=999, ts=t0 + 96.0, src_ip="192.168.1.10", dst_ip="93.184.216.34", dst_port=443, tcp_flags="ACK"))
        summary = det.get_summary(status={})
        self.assertEqual(summary["active_alerts"], 0)
        self.assertEqual(summary["resolved_alerts"], 1)
        self.assertEqual(det.get_alerts(status="resolved")["count"], 1)

    def test_14_bounded_source_and_resolved_before_active_eviction(self) -> None:
        det = ThreatDetector(ThreatThresholds(max_sources=4, max_alerts=3, resolve_timeout_seconds=30.0))
        t0 = 1700002000.0
        # 1st alert at t=0 (will resolve at t=40)
        for p in range(26):
            det.observe_packet(_make_pkt(pkt_id=p, ts=t0, src_ip="10.1.0.1", dst_ip="10.2.0.1", dst_port=100 + p, tcp_flags="SYN"))
        # Advance > 30s so first alert resolves, then trigger 3 NEW active alerts
        for idx, src in enumerate(("10.1.0.2", "10.1.0.3", "10.1.0.4", "10.1.0.5"), start=1):
            for p in range(26):
                det.observe_packet(_make_pkt(pkt_id=100 * idx + p, ts=t0 + 40.0 + idx, src_ip=src, dst_ip="10.2.0.2", dst_port=100 + p, tcp_flags="SYN"))

        summary = det.get_summary(status={})
        self.assertEqual(summary["tracked_sources"], 4)
        self.assertEqual(summary["total_retained_alerts"], 3)
        # Resolved alert from 10.1.0.1 must be evicted before active alerts
        retained_srcs = {a["src_ip"] for a in det.get_alerts()["alerts"]}
        self.assertNotIn("10.1.0.1", retained_srcs)

    def test_15_new_capture_resets_detection_state(self) -> None:
        t0 = 1700002000.0
        with monitor_manager._lock:
            for p in range(26):
                monitor_manager._ingest_dpi_event_locked(
                    _make_pkt(pkt_id=p, ts=t0 + p * 0.05, dst_ip="10.0.0.99", dst_port=800 + p, tcp_flags="SYN")
                )
        self.assertEqual(monitor_manager.get_threat_summary()["active_alerts"], 1)

        # Simulate start() failing right after clearing or clearing cleanly via mock subprocess
        with patch.object(monitor_manager, "_resolve_interface", return_value={"index": "6", "device": "dev", "name": "Wi-Fi"}), \
             patch("app.services.monitor_service.subprocess.Popen", side_effect=RuntimeError("mock abort after clear")):
            with self.assertRaises(RuntimeError):
                monitor_manager.start("6")

        self.assertEqual(monitor_manager.get_threat_summary()["active_alerts"], 0)
        self.assertEqual(monitor_manager.get_threat_alerts()["total_retained"], 0)

    def test_16_and_17_api_endpoints_cpp_pipeline_and_existing_routes(self) -> None:
        events = _run_cpp_ndjson(_build_cpp_synthetic_threat_pcap())
        with monitor_manager._lock:
            for ev in events:
                monitor_manager._ingest_dpi_event_locked(ev)

        app = create_app()

        async def run_api() -> None:
            code, summary = await _asgi_get(app, "/api/threats/summary")
            self.assertEqual(code, 200)
            self.assertEqual(summary["mode"], "passive")
            self.assertTrue(summary["dns_response_telemetry_available"])
            self.assertEqual(summary["active_alerts"], 2)
            self.assertEqual(summary["by_category"]["PORT_SCAN"], 1)
            self.assertEqual(summary["by_category"]["SUSPICIOUS_DNS"], 1)

            code, alerts = await _asgi_get(app, "/api/threats/alerts", {"status": "active"})
            self.assertEqual(code, 200)
            self.assertEqual(alerts["count"], 2)
            cats = {a["category"] for a in alerts["alerts"]}
            self.assertEqual(cats, {"PORT_SCAN", "SUSPICIOUS_DNS"})

            code, rules = await _asgi_get(app, "/api/threats/rules")
            self.assertEqual(code, 200)
            self.assertEqual(len(rules["rules"]), 4)
            self.assertTrue(rules["dns_response_telemetry_available"])

            # Validation errors must return HTTP 400 / 422
            code, bad_st = await _asgi_get(app, "/api/threats/alerts", {"status": "open"})
            self.assertEqual(code, 400)
            self.assertIn("Invalid alert status", bad_st["detail"])

            code, bad_sev = await _asgi_get(app, "/api/threats/alerts", {"severity": "EXTREME"})
            self.assertEqual(code, 400)
            self.assertIn("Invalid severity", bad_sev["detail"])

            code, bad_cat = await _asgi_get(app, "/api/threats/alerts", {"category": "DGA"})
            self.assertEqual(code, 400)
            self.assertIn("Invalid threat category", bad_cat["detail"])

            code, _ = await _asgi_get(app, "/api/threats/alerts", {"limit": 500})
            self.assertEqual(code, 422)

            # Existing DPI & Live Monitor endpoints remain completely functional
            code, dpi_sum = await _asgi_get(app, "/api/dpi/summary")
            self.assertEqual(code, 200)
            self.assertEqual(dpi_sum["traffic"]["total_packets"], 46)

            code, mon_stats = await _asgi_get(app, "/api/monitor/stats")
            self.assertEqual(code, 200)
            self.assertEqual(mon_stats["total_packets"], 46)

        anyio.run(run_api)

    def test_18_reader_exception_resilience_continues_processing(self) -> None:
        import io
        from unittest.mock import MagicMock
        from app.services.monitor_service import LiveMonitorManager

        mgr = LiveMonitorManager()
        # Line 1: invalid size triggers ValueError inside _ingest_dpi_event_locked
        # Lines 2-27: valid TCP SYN scan packets that MUST still be ingested & detected
        lines = [
            json.dumps(
                {
                    "type": "packet",
                    "id": 1,
                    "ts_sec": 1700003000,
                    "ts_usec": 0,
                    "protocol": "TCP",
                    "src_ip": "10.0.0.10",
                    "dst_ip": "10.0.0.20",
                    "src_port": 50000,
                    "dst_port": 443,
                    "size": "not-an-int",
                }
            )
        ]
        for idx in range(25):
            lines.append(
                json.dumps(
                    {
                        "type": "packet",
                        "id": idx + 2,
                        "ts_sec": 1700003001,
                        "ts_usec": idx * 1000,
                        "ip_version": 4,
                        "protocol": "TCP",
                        "tcp_flags": "SYN",
                        "src_ip": "10.0.0.91",
                        "dst_ip": "10.0.0.200",
                        "src_port": 41000 + idx,
                        "dst_port": 1000 + idx,
                        "size": 60,
                    }
                )
            )
        fake_proc = MagicMock()
        fake_proc.stdout = io.StringIO("\n".join(lines) + "\n")
        fake_proc.wait.return_value = 0

        mgr._read_dpi_stdout(fake_proc)

        self.assertGreaterEqual(mgr._ingest_errors, 1)
        self.assertTrue(any("[ndjson_ingest]" in line for line in mgr._stderr_lines))
        self.assertEqual(mgr.get_stats()["total_packets"], 25)
        summary = mgr.get_threat_summary()
        self.assertEqual(summary["active_alerts"], 1)
        self.assertEqual(summary["by_category"]["PORT_SCAN"], 1)

    def test_19_tcp_dns_detection_and_syn_safety_with_cpp_pipeline(self) -> None:
        # Build real Ethernet + IPv4 + TCP port 53 frames carrying 2-byte length-prefixed DNS
        def eth(payload: bytes) -> bytes:
            return b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11\x22\x33\x44\x55\x08\x00" + payload

        def ip4(src: bytes, dst: bytes, tcp_seg: bytes) -> bytes:
            hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp_seg), 1, 0, 64, 6, 0, src, dst)
            return eth(hdr + tcp_seg)

        def tcp_seg(sp: int, dp: int, fl: int, payload: bytes = b"") -> bytes:
            return struct.pack("!HHIIBBHHH", sp, dp, 100, 1, 0x50, fl, 65535, 0, 0) + payload

        def dns_tcp_msg(dom: str, qr: int, rcode: int) -> bytes:
            flags = (0x8000 if qr else 0x0000) | 0x0100 | (rcode & 0x0F)
            qn = b"".join(bytes([len(p)]) + p.encode("ascii") for p in dom.split(".")) + b"\x00"
            body = struct.pack("!HHHHHH", 0x4444, flags, 1, 0, 0, 0) + qn + struct.pack("!HH", 1, 1)
            return struct.pack("!H", len(body)) + body

        c4 = bytes([10, 0, 5, 10])
        dns4 = bytes([8, 8, 8, 8])
        t0 = 1700004000
        frames: List[bytes] = []
        # 20 raw TCP SYN packets on port 53 without DNS payload must NOT trigger SUSPICIOUS_DNS
        for i in range(20):
            frames.append(ip4(c4, dns4, tcp_seg(51000 + i, 53, 0x02)))
        # 18 real TCP port-53 NXDOMAIN responses from resolver -> client
        for i in range(18):
            dom = f"tcp-nx-{i}.invalid"
            frames.append(ip4(c4, dns4, tcp_seg(52000 + i, 53, 0x18, dns_tcp_msg(dom, 0, 0))))
            frames.append(ip4(dns4, c4, tcp_seg(53, 52000 + i, 0x18, dns_tcp_msg(dom, 1, 3))))

        out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for idx, fr in enumerate(frames):
            out.extend(struct.pack("<IIII", t0 + idx // 10, (idx % 10) * 1000, len(fr), len(fr)))
            out.extend(fr)

        events = _run_cpp_ndjson(bytes(out))
        det = ThreatDetector()
        for ev in events:
            if ev.get("type") == "packet":
                det.observe_packet(ev)

        summary = det.get_summary(status={})
        self.assertTrue(summary["dns_response_telemetry_available"])
        self.assertEqual(summary["active_alerts"], 1)
        alert = det.get_alerts()["alerts"][0]
        self.assertEqual(alert["category"], "SUSPICIOUS_DNS")
        self.assertEqual(alert["src_ip"], "10.0.5.10")
        # Exactly the 18 real TCP DNS queries should be counted (not the 20 raw SYN handshakes)
        self.assertEqual(alert["evidence"]["dns_queries"], 18)
        self.assertEqual(alert["evidence"]["nxdomain_count"], 18)


if __name__ == "__main__":
    unittest.main()
