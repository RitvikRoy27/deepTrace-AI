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
from urllib.parse import urlencode

import anyio

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.services.dpi_aggregator import DpiAggregator  # noqa: E402
from app.services.monitor_service import LiveMonitorManager, monitor_manager  # noqa: E402


def _load_real_cpp_ndjson_bytes(pcap_bytes: bytes) -> List[Dict[str, Any]]:
    """Run compiled C++ dpi_engine on given PCAP bytes to produce real NDJSON events."""
    linux_bin = REPO_ROOT / "build-linux" / "dpi_engine"

    if os.name == "nt":
        wsl_exe = shutil.which("wsl.exe") or "wsl.exe"
        cmd = [
            wsl_exe,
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
        raise unittest.SkipTest("WSL or build-linux/dpi_engine not available")

    proc = subprocess.run(
        cmd,
        input=pcap_bytes,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"dpi_engine failed (rc={proc.returncode}): {proc.stderr.decode('utf-8', errors='replace')}"
        )

    events: List[Dict[str, Any]] = []
    for raw in proc.stdout.decode("utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line.startswith("{"):
            events.append(json.loads(line))
    return events


def _load_real_cpp_ndjson_from_pcap() -> List[Dict[str, Any]]:
    pcap_path = REPO_ROOT / "test_dpi.pcap"
    if not pcap_path.is_file():
        raise unittest.SkipTest("test_dpi.pcap not found in repository root")
    return _load_real_cpp_ndjson_bytes(pcap_path.read_bytes())


def _build_multiprotocol_test_pcap() -> bytes:
    """Build deterministic Ethernet frames covering IPv4/IPv6 TCP/UDP, ICMP/ICMPv6, ARP, LLDP, GRE."""
    def eth(dst: bytes, src: bytes, et: int, payload: bytes) -> bytes:
        return dst + src + struct.pack("!H", et) + payload

    def ipv4(src: bytes, dst: bytes, proto: int, payload: bytes) -> bytes:
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, src, dst)
        return eth(b"\xaa\xbb\xcc\xdd\xee\xff", b"\x00\x11\x22\x33\x44\x55", 0x0800, hdr + payload)

    def ipv6(src16: bytes, dst16: bytes, nh: int, payload: bytes) -> bytes:
        hdr = struct.pack("!IHBB16s16s", 0x60000000, len(payload), nh, 64, src16, dst16)
        return eth(b"\xaa\xbb\xcc\xdd\xee\xff", b"\x00\x11\x22\x33\x44\x55", 0x86DD, hdr + payload)

    def tcp(sp: int, dp: int, fl: int, payload: bytes = b"") -> bytes:
        return struct.pack("!HHIIBBHHH", sp, dp, 100, 1, 0x50, fl, 65535, 0, 0) + payload

    def udp(sp: int, dp: int, payload: bytes) -> bytes:
        return struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload

    def tls_hello(host: str) -> bytes:
        hn = host.encode("ascii")
        sl = struct.pack("!BH", 0, len(hn)) + hn
        ext = struct.pack("!HH", 0, 2 + len(sl)) + struct.pack("!H", len(sl)) + sl
        body = b"\x03\x03" + (b"\x01" * 32) + b"\x00\x00\x02\x13\x01\x01\x00" + struct.pack("!H", len(ext)) + ext
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs

    def dns_q(domain: str) -> bytes:
        qn = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
        return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qn + struct.pack("!HH", 1, 1)

    c4, s4, dns4 = bytes([192, 168, 1, 10]), bytes([142, 250, 185, 110]), bytes([8, 8, 8, 8])
    c6, s6 = bytes.fromhex("20010db8000000000000000000000001"), bytes.fromhex("26064700470000000000000000001111")
    frames = [
        ipv4(c4, s4, 6, tcp(51000, 443, 0x18, tls_hello("www.youtube.com"))),
        ipv4(s4, c4, 6, tcp(443, 51000, 0x10)),
        ipv4(c4, dns4, 17, udp(51001, 53, dns_q("www.google.com"))),
        ipv4(c4, dns4, 1, struct.pack("!BBHHH", 8, 0, 0, 42, 1) + b"ping"),
        ipv4(dns4, c4, 1, struct.pack("!BBHHH", 0, 0, 0, 42, 1) + b"ping"),
        ipv6(c6, s6, 6, tcp(52000, 443, 0x18, tls_hello("github.com"))),
        ipv6(s6, c6, 6, tcp(443, 52000, 0x10)),
        ipv6(c6, s6, 17, udp(52001, 53, dns_q("www.cloudflare.com"))),
        ipv6(c6, s6, 58, struct.pack("!BBHHH", 128, 0, 0, 77, 2) + b"pong"),
        ipv6(s6, c6, 58, struct.pack("!BBHI", 135, 0, 0, 0) + c6),
        eth(b"\xff" * 6, b"\x00\x11\x22\x33\x44\x55", 0x0806, struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, b"\x00\x11\x22\x33\x44\x55", c4, b"\x00" * 6, bytes([192, 168, 1, 1]))),
        eth(b"\x00\x11\x22\x33\x44\x55", b"\xaa\xbb\xcc\xdd\xee\xff", 0x0806, struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, b"\xaa\xbb\xcc\xdd\xee\xff", bytes([192, 168, 1, 1]), b"\x00\x11\x22\x33\x44\x55", c4)),
        eth(b"\x01\x80\xc2\x00\x00\x0e", b"\x00\x11\x22\x33\x44\x55", 0x88CC, b"\x02\x07\x04\x00\x11\x22\x33\x44\x55"),
        ipv4(c4, s4, 47, b"\x00\x00\x08\x00\xde\xad\xbe\xef"),
    ]
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, fr in enumerate(frames):
        out.extend(struct.pack("<IIII", 1700001000 + i, 1000 + i, len(fr), len(fr)))
        out.extend(fr)
    return bytes(out)


async def _asgi_get(
    app: Any, path: str, query_params: Dict[str, Any] | None = None
) -> Tuple[int, Dict[str, Any]]:
    """Invoke a FastAPI ASGI GET route in-process without external test clients."""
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


class DpiBackendIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.events = _load_real_cpp_ndjson_from_pcap()
        cls.packet_events = [e for e in cls.events if e.get("type") == "packet"]
        cls.stats_events = [e for e in cls.events if e.get("type") == "stats"]
        if not cls.packet_events or not cls.stats_events:
            raise AssertionError("Expected real packet and stats events from dpi_engine")

    def setUp(self) -> None:
        # Reset singleton manager cleanly for route tests without spawning processes
        with monitor_manager._lock:
            monitor_manager._packets.clear()
            monitor_manager._dpi_aggregator.clear()
            monitor_manager._stats = {
                "total_packets": 0,
                "total_bytes": 0,
                "tcp_packets": 0,
                "udp_packets": 0,
                "other_packets": 0,
                "forwarded_packets": 0,
                "dropped_packets": 0,
                "active_connections": 0,
                "packets_per_sec": 0.0,
            }
            monitor_manager._capture_status = "idle"
            monitor_manager._processing_status = "idle"
            monitor_manager._last_error = ""
            monitor_manager._seq = 0

    def _feed_real_events(self, manager: LiveMonitorManager) -> None:
        with manager._lock:
            for event in self.events:
                manager._ingest_dpi_event_locked(event)

    def test_monitor_preserves_new_packet_and_stats_fields(self) -> None:
        manager = LiveMonitorManager()
        self._feed_real_events(manager)

        packets = manager.get_packets(limit=500)
        self.assertEqual(len(packets), 77)
        youtube_pkts = [p for p in packets if p.get("sni") == "www.youtube.com" and p.get("inspection_source") == "TLS_SNI"]
        self.assertTrue(youtube_pkts, "Expected YouTube TLS_SNI packet in test_dpi.pcap")
        pkt = youtube_pkts[0]
        self.assertEqual(pkt["app"], "YouTube")
        self.assertEqual(pkt["tcp_flags"], "ACK PSH")
        self.assertGreater(pkt["payload_len"], 0)
        self.assertEqual(pkt["inspection_source"], "TLS_SNI")

        # Existing /api/monitor/* stats structure stays intact and accurate
        stats = manager.get_stats()
        self.assertEqual(stats["total_packets"], 77)
        self.assertEqual(stats["total_bytes"], 5738)
        self.assertEqual(stats["tcp_packets"], 73)
        self.assertEqual(stats["udp_packets"], 4)
        self.assertEqual(stats["active_connections"], 27)

        # Compatibility with protocol filter and search on monitor packets
        udp_pkts = manager.get_packets(limit=100, protocol="UDP")
        self.assertEqual(len(udp_pkts), 4)
        dns_pkts = manager.get_packets(limit=100, search="DNS_QUERY")
        self.assertEqual(len(dns_pkts), 4)

    def test_aggregator_bounded_memory_and_canonical_flows(self) -> None:
        # Use tiny bounds with real C++ events to prove strict memory caps hold
        bounded = DpiAggregator(
            max_flows=5,
            max_dns_records=2,
            max_host_records=3,
            max_apps=10,
            max_domains=10,
        )
        for ev in self.events:
            if ev.get("type") == "packet":
                bounded.observe_packet(ev)
            elif ev.get("type") == "stats":
                bounded.observe_stats(ev)

        flows_resp = bounded.get_flows(limit=100)
        self.assertEqual(flows_resp["total_retained"], 5)
        self.assertEqual(len(flows_resp["flows"]), 5)

        domains_resp = bounded.get_domains(limit=100)
        self.assertEqual(len(domains_resp["dns_queries"]), 2)
        self.assertEqual(len(domains_resp["host_records"]), 3)

        # With normal bounds, bidirectional test_dpi.pcap packets merge into 27 canonical flows
        full = DpiAggregator()
        for ev in self.events:
            if ev.get("type") == "packet":
                full.observe_packet(ev)
            elif ev.get("type") == "stats":
                full.observe_stats(ev)

        all_flows = full.get_flows(limit=100)
        self.assertEqual(all_flows["total_retained"], 27)
        yt_flow = next(f for f in all_flows["flows"] if f["sni"] == "www.youtube.com" and f["inspection_source"] == "TLS_SNI")
        self.assertEqual(yt_flow["packets"], 4)
        self.assertEqual(yt_flow["packets_out"], 3)
        self.assertEqual(yt_flow["packets_in"], 1)
        self.assertIn("SYN", yt_flow["tcp_flags_seen"])
        self.assertIn("ACK PSH", yt_flow["tcp_flags_seen"])

    def test_dpi_endpoints_and_validation(self) -> None:
        self._feed_real_events(monitor_manager)
        app = create_app()

        async def run_checks() -> None:
            # Verify no second capture started & existing monitor endpoints continue working
            code, health = await _asgi_get(app, "/api/health")
            self.assertEqual(code, 200)
            self.assertEqual(health["status"], "ok")

            code, mon_stats = await _asgi_get(app, "/api/monitor/stats")
            self.assertEqual(code, 200)
            self.assertEqual(mon_stats["total_packets"], 77)

            code, mon_pkts = await _asgi_get(app, "/api/monitor/packets", {"limit": 5})
            self.assertEqual(code, 200)
            self.assertEqual(mon_pkts["count"], 5)
            self.assertIn("tcp_flags", mon_pkts["packets"][0])
            self.assertIn("payload_len", mon_pkts["packets"][0])
            self.assertIn("inspection_source", mon_pkts["packets"][0])

            # /api/dpi/summary
            code, summary = await _asgi_get(app, "/api/dpi/summary")
            self.assertEqual(code, 200)
            self.assertFalse(summary["status"]["is_active"])
            self.assertEqual(summary["stats_source"], "cpp_engine")
            self.assertEqual(summary["traffic"]["total_packets"], 77)
            self.assertEqual(summary["traffic"]["total_flows_seen"], 27)
            self.assertEqual(summary["classification"]["classified_flows"], 22)
            self.assertEqual(summary["classification"]["unidentified_flows"], 5)
            self.assertGreater(summary["classification"]["sni_detections"], 0)
            self.assertEqual(summary["classification"]["http_host_detections"], 2)
            self.assertEqual(summary["classification"]["dns_queries"], 4)
            self.assertTrue(any(a["app"] == "YouTube" for a in summary["app_breakdown"]))
            self.assertTrue(any(a["app"] == "HTTP" for a in summary["app_breakdown"]))
            self.assertTrue(any(d["domain"] == "www.youtube.com" for d in summary["top_domains"]))

            # /api/dpi/flows + filtering
            code, flows = await _asgi_get(
                app,
                "/api/dpi/flows",
                {"app": "HTTP", "inspection_source": "HTTP_HOST"},
            )
            self.assertEqual(code, 200)
            self.assertEqual(flows["count"], 2)
            self.assertEqual({f["sni"] for f in flows["flows"]}, {"example.com", "httpbin.org"})

            # /api/dpi/domains + filtering
            code, domains = await _asgi_get(app, "/api/dpi/domains", {"source": "dns"})
            self.assertEqual(code, 200)
            self.assertEqual(len(domains["dns_queries"]), 4)
            self.assertEqual(len(domains["host_records"]), 0)

            code, tls_domains = await _asgi_get(
                app, "/api/dpi/domains", {"source": "tls", "search": "youtube"}
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(tls_domains["dns_queries"]), 0)
            self.assertEqual(len(tls_domains["host_records"]), 1)
            self.assertEqual(tls_domains["host_records"][0]["host"], "www.youtube.com")

            # Validation errors
            code, bad_src = await _asgi_get(app, "/api/dpi/flows", {"inspection_source": "INVALID"})
            self.assertEqual(code, 400)
            self.assertIn("Invalid inspection_source", bad_src["detail"])

            code, bad_state = await _asgi_get(app, "/api/dpi/flows", {"state": "paused"})
            self.assertEqual(code, 400)
            self.assertIn("Invalid flow state", bad_state["detail"])

            code, bad_dom = await _asgi_get(app, "/api/dpi/domains", {"source": "ftp"})
            self.assertEqual(code, 400)
            self.assertIn("Invalid domain source", bad_dom["detail"])

            code, _ = await _asgi_get(app, "/api/dpi/flows", {"limit": 9999})
            self.assertEqual(code, 422)

        anyio.run(run_checks)

    def test_unified_multiprotocol_tracking_and_protocols_endpoint(self) -> None:
        multi_events = _load_real_cpp_ndjson_bytes(_build_multiprotocol_test_pcap())
        with monitor_manager._lock:
            for ev in multi_events:
                monitor_manager._ingest_dpi_event_locked(ev)

        app = create_app()

        async def run_proto_checks() -> None:
            code, summary = await _asgi_get(app, "/api/dpi/summary")
            self.assertEqual(code, 200)
            self.assertEqual(summary["traffic"]["total_packets"], 14)
            self.assertEqual(summary["classification"]["total_tracked_flows"], 4)
            self.assertEqual(summary["classification"]["unidentified_flows"], 0)

            ps = summary["protocol_stats"]
            self.assertEqual(ps["ip_versions"]["ipv4"]["packets"], 6)
            self.assertEqual(ps["ip_versions"]["ipv6"]["packets"], 5)
            self.assertEqual(ps["ip_versions"]["non_ip"]["packets"], 3)
            self.assertEqual(ps["protocols"]["tcp"]["packets"], 4)
            self.assertEqual(ps["protocols"]["udp"]["packets"], 2)
            self.assertEqual(ps["protocols"]["icmp"]["packets"], 2)
            self.assertEqual(ps["protocols"]["icmpv6"]["packets"], 2)
            self.assertEqual(ps["protocols"]["arp"]["packets"], 2)
            self.assertEqual(ps["protocols"]["arp"]["requests"], 1)
            self.assertEqual(ps["protocols"]["arp"]["replies"], 1)
            self.assertEqual(ps["protocols"]["unsupported"]["packets"], 2)
            self.assertEqual(ps["flows"]["ipv4_flows"], 2)
            self.assertEqual(ps["flows"]["ipv6_flows"], 2)

            # Verify ARP and ICMP are NOT forced into TCP/UDP flows
            code, flows_all = await _asgi_get(app, "/api/dpi/flows", {"limit": 50})
            self.assertEqual(code, 200)
            self.assertEqual(flows_all["total_retained"], 4)
            self.assertEqual({f["protocol"] for f in flows_all["flows"]}, {"TCP", "UDP", "IPv6-TCP", "IPv6-UDP"})

            # IPv6 filtering & L7 classification check
            code, v6_flows = await _asgi_get(app, "/api/dpi/flows", {"ip_version": 6})
            self.assertEqual(code, 200)
            self.assertEqual(v6_flows["count"], 2)
            gh = next(f for f in v6_flows["flows"] if f["protocol"] == "IPv6-TCP")
            self.assertEqual(gh["app"], "GitHub")
            self.assertEqual(gh["sni"], "github.com")
            self.assertEqual(gh["packets_out"], 1)
            self.assertEqual(gh["packets_in"], 1)

            # /api/dpi/protocols endpoint checks
            code, protos = await _asgi_get(app, "/api/dpi/protocols", {"limit": 50})
            self.assertEqual(code, 200)
            self.assertEqual(len(protos["icmp_records"]), 4)
            self.assertEqual(len(protos["arp_records"]), 2)
            self.assertEqual(len(protos["unsupported_records"]), 2)
            self.assertEqual({a["arp_op"] for a in protos["arp_records"]}, {"request", "reply"})

            code, bad_ver = await _asgi_get(app, "/api/dpi/flows", {"ip_version": 5})
            self.assertEqual(code, 400)
            self.assertIn("Invalid ip_version", bad_ver["detail"])

            code, bad_kind = await _asgi_get(app, "/api/dpi/protocols", {"kind": "bgp"})
            self.assertEqual(code, 400)
            self.assertIn("Invalid protocol kind", bad_kind["detail"])

        anyio.run(run_proto_checks)

    def test_live_monitor_packet_filtering_ipv4_ipv6_protocols_and_other(self) -> None:
        multi_events = _load_real_cpp_ndjson_bytes(_build_multiprotocol_test_pcap())
        with monitor_manager._lock:
            for ev in multi_events:
                monitor_manager._ingest_dpi_event_locked(ev)

        app = create_app()

        async def run_filter_checks() -> None:
            # ALL returns every captured packet (14 total)
            code, all_resp = await _asgi_get(app, "/api/monitor/packets", {"limit": 100, "protocol": "ALL"})
            self.assertEqual(code, 200)
            self.assertEqual(all_resp["count"], 14)

            # IPV4 filters strictly by ip_version == 4 (2 TCP + 1 UDP + 2 ICMP + 1 GRE = 6)
            code, v4_resp = await _asgi_get(app, "/api/monitor/packets", {"limit": 100, "protocol": "IPV4"})
            self.assertEqual(code, 200)
            self.assertEqual(v4_resp["count"], 6)
            self.assertTrue(all(p["ip_version"] == 4 for p in v4_resp["packets"]))
            self.assertEqual({p["protocol"] for p in v4_resp["packets"]}, {"TCP", "UDP", "ICMP", "IPv4-Proto(47)"})

            # IPV6 filters strictly by ip_version == 6 (2 IPv6-TCP + 1 IPv6-UDP + 2 ICMPv6 = 5)
            code, v6_resp = await _asgi_get(app, "/api/monitor/packets", {"limit": 100, "protocol": "IPV6"})
            self.assertEqual(code, 200)
            self.assertEqual(v6_resp["count"], 5)
            self.assertTrue(all(p["ip_version"] == 6 for p in v6_resp["packets"]))
            self.assertEqual({p["protocol"] for p in v6_resp["packets"]}, {"IPv6-TCP", "IPv6-UDP", "ICMPv6"})

            # TCP / UDP / ICMP span IPv4 + IPv6 variants consistently
            code, tcp_resp = await _asgi_get(app, "/api/monitor/packets", {"limit": 100, "protocol": "TCP"})
            self.assertEqual(code, 200)
            self.assertEqual(tcp_resp["count"], 4)
            self.assertEqual({p["protocol"] for p in tcp_resp["packets"]}, {"TCP", "IPv6-TCP"})

            code, udp_resp = await _asgi_get(app, "/api/monitor/packets", {"limit": 100, "protocol": "UDP"})
            self.assertEqual(code, 200)
            self.assertEqual(udp_resp["count"], 2)
            self.assertEqual({p["protocol"] for p in udp_resp["packets"]}, {"UDP", "IPv6-UDP"})

            code, icmp_resp = await _asgi_get(app, "/api/monitor/packets", {"limit": 100, "protocol": "ICMP"})
            self.assertEqual(code, 200)
            self.assertEqual(icmp_resp["count"], 4)
            self.assertEqual({p["protocol"] for p in icmp_resp["packets"]}, {"ICMP", "ICMPv6"})

            # ARP filters strictly ARP packets (2)
            code, arp_resp = await _asgi_get(app, "/api/monitor/packets", {"limit": 100, "protocol": "ARP"})
            self.assertEqual(code, 200)
            self.assertEqual(arp_resp["count"], 2)
            self.assertTrue(all(p["protocol"] == "ARP" for p in arp_resp["packets"]))

            # OTHER excludes all explicitly supported protocols (TCP, UDP, IPv6-TCP, IPv6-UDP, ICMP, ICMPv6, ARP)
            code, other_resp = await _asgi_get(app, "/api/monitor/packets", {"limit": 100, "protocol": "OTHER"})
            self.assertEqual(code, 200)
            self.assertEqual(other_resp["count"], 2)
            self.assertEqual({p["protocol"] for p in other_resp["packets"]}, {"LLDP", "IPv4-Proto(47)"})

            # Combined protocol + search + explicit ip_version filtering
            code, combo_v4 = await _asgi_get(
                app, "/api/monitor/packets", {"limit": 100, "protocol": "IPV4", "search": "youtube"}
            )
            self.assertEqual(code, 200)
            self.assertEqual(combo_v4["count"], 2)
            self.assertTrue(all(p["ip_version"] == 4 and p["app"] == "YouTube" for p in combo_v4["packets"]))
            self.assertTrue(any(p["sni"] == "www.youtube.com" for p in combo_v4["packets"]))

            code, tcp_v4_only = await _asgi_get(
                app, "/api/monitor/packets", {"limit": 100, "protocol": "TCP", "ip_version": 4}
            )
            self.assertEqual(code, 200)
            self.assertEqual(tcp_v4_only["count"], 2)
            self.assertTrue(all(p["protocol"] == "TCP" and p["ip_version"] == 4 for p in tcp_v4_only["packets"]))

            # Exact protocol backward compatibility
            code, v6_tcp = await _asgi_get(app, "/api/monitor/packets", {"limit": 100, "protocol": "IPv6-TCP"})
            self.assertEqual(code, 200)
            self.assertEqual(v6_tcp["count"], 2)

            # Invalid ip_version rejected with HTTP 400
            code, bad_ip_ver = await _asgi_get(app, "/api/monitor/packets", {"ip_version": 5})
            self.assertEqual(code, 400)
            self.assertIn("Invalid ip_version", bad_ip_ver["detail"])

        anyio.run(run_filter_checks)

        # SSE snapshot filtering uses the same filter rules
        snap_v4 = monitor_manager.get_snapshot(limit=100, protocol="IPV4")
        self.assertEqual(len(snap_v4["packets"]), 6)
        self.assertTrue(all(p["ip_version"] == 4 for p in snap_v4["packets"]))


if __name__ == "__main__":
    unittest.main()
