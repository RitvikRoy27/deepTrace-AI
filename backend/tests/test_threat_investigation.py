from __future__ import annotations

import csv
import io
import json
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

import anyio

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import create_app  # noqa: E402
from app.services.monitor_service import _empty_stats, monitor_manager  # noqa: E402
from app.services.threat_investigator import VALID_DISPOSITIONS  # noqa: E402


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query_params: Optional[Dict[str, Any]] = None,
    json_body: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    query_string = urlencode(query_params or {}).encode("utf-8")
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    headers = [(b"accept", b"*/*")]
    if json_body is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(raw_body)).encode("ascii")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string,
        "headers": headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8000),
    }

    sent_body = False

    async def receive() -> Dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 500
    resp_headers: Dict[str, str] = {}
    chunks: List[bytes] = []

    async def send(message: Dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    return status_code, resp_headers, b"".join(chunks)


def _make_pkt(
    *,
    pkt_id: int,
    ts: float,
    src_ip: str,
    dst_ip: str,
    protocol: str = "TCP",
    src_port: int = 50000,
    dst_port: int = 443,
    tcp_flags: str = "SYN",
    size: int = 64,
    payload_len: int = 0,
    app: str = "Unknown",
    sni: str = "",
    inspection_source: str = "NONE",
    **extra: Any,
) -> Dict[str, Any]:
    ts_sec = int(ts)
    ts_usec = int(round((ts - ts_sec) * 1_000_000))
    ip_version = (
        6
        if protocol.startswith("IPv6") or protocol == "ICMPv6" or ":" in src_ip
        else (0 if protocol == "ARP" else 4)
    )
    pkt = {
        "type": "packet",
        "id": pkt_id,
        "ts_sec": ts_sec,
        "ts_usec": ts_usec,
        "ip_version": ip_version,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "tcp_flags": tcp_flags,
        "size": size,
        "payload_len": payload_len,
        "action": "FORWARD",
        "app": app,
        "sni": sni,
        "inspection_source": inspection_source,
    }
    pkt.update(extra)
    return pkt


class ThreatInvestigationTests(unittest.TestCase):
    def setUp(self) -> None:
        with monitor_manager._lock:
            monitor_manager._packets.clear()
            monitor_manager._dpi_aggregator.clear()
            monitor_manager._threat_detector.clear()
            monitor_manager._threat_investigator.clear()
            monitor_manager._stats = _empty_stats()
            monitor_manager._capture_status = "idle"
            monitor_manager._processing_status = "idle"
            monitor_manager._last_error = ""
            monitor_manager._seq = 0
        self.app = create_app()

    def _ingest(self, events: List[Dict[str, Any]]) -> None:
        with monitor_manager._lock:
            for ev in events:
                monitor_manager._ingest_dpi_event_locked(ev)

    def test_01_and_02_four_categories_and_flow_correlation(self) -> None:
        t0 = 1700010000.0
        events: List[Dict[str, Any]] = []
        pid = 1

        # 1) PORT_SCAN (IPv4 TCP 26 ports on 10.0.0.20 + an established HTTPS flow with SNI)
        events.append(
            _make_pkt(
                pkt_id=pid,
                ts=t0,
                src_ip="192.168.10.50",
                dst_ip="93.184.216.34",
                src_port=41000,
                dst_port=443,
                tcp_flags="ACK PSH",
                size=512,
                payload_len=458,
                app="HTTPS",
                sni="cdn.example.com",
                inspection_source="TLS_SNI",
            )
        )
        pid += 1
        for p in range(26):
            events.append(
                _make_pkt(
                    pkt_id=pid,
                    ts=t0 + 1.0 + p * 0.05,
                    src_ip="192.168.10.50",
                    dst_ip="10.0.0.20",
                    src_port=42000 + p,
                    dst_port=1000 + p,
                    tcp_flags="SYN",
                )
            )
            pid += 1

        # 2) EXCESSIVE_CONNECTIONS (55 SYN attempts across a couple hosts from 192.168.10.60)
        for i in range(55):
            events.append(
                _make_pkt(
                    pkt_id=pid,
                    ts=t0 + 5.0 + i * 0.02,
                    src_ip="192.168.10.60",
                    dst_ip=f"172.16.0.{(i % 4) + 1}",
                    src_port=45000 + i,
                    dst_port=8080,
                    tcp_flags="SYN",
                )
            )
            pid += 1

        # 3) SUSPICIOUS_DNS (18 NXDOMAIN failures for 192.168.10.70)
        for i in range(18):
            dom = f"nx-{i}.probe.test"
            events.append(
                _make_pkt(
                    pkt_id=pid,
                    ts=t0 + 10.0 + i * 0.05,
                    src_ip="192.168.10.70",
                    dst_ip="8.8.8.8",
                    protocol="UDP",
                    src_port=52000 + i,
                    dst_port=53,
                    tcp_flags="",
                    app="DNS",
                    sni=dom,
                    inspection_source="DNS_QUERY",
                    dns_qr=0,
                    dns_rcode=0,
                    dns_qtype=1,
                )
            )
            pid += 1
            events.append(
                _make_pkt(
                    pkt_id=pid,
                    ts=t0 + 10.02 + i * 0.05,
                    src_ip="8.8.8.8",
                    dst_ip="192.168.10.70",
                    protocol="UDP",
                    src_port=53,
                    dst_port=52000 + i,
                    tcp_flags="",
                    app="DNS",
                    sni=dom,
                    inspection_source="DNS_QUERY",
                    dns_qr=1,
                    dns_rcode=3,
                    dns_qtype=1,
                )
            )
            pid += 1

        # 4) NETWORK_RECON (16 ICMPv4 targets from 192.168.10.80)
        for i in range(16):
            events.append(
                _make_pkt(
                    pkt_id=pid,
                    ts=t0 + 15.0 + i * 0.05,
                    src_ip="192.168.10.80",
                    dst_ip=f"10.20.0.{i + 1}",
                    protocol="ICMP",
                    src_port=0,
                    dst_port=0,
                    tcp_flags="",
                    icmp_type=8,
                    icmp_code=0,
                )
            )
            pid += 1

        self._ingest(events)

        async def check() -> None:
            code, _, body = await _asgi_request(self.app, "GET", "/api/threats/alerts")
            self.assertEqual(code, 200)
            alerts = json.loads(body)["alerts"]
            by_cat = {a["category"]: a for a in alerts}
            self.assertEqual(
                set(by_cat.keys()),
                {"PORT_SCAN", "EXCESSIVE_CONNECTIONS", "SUSPICIOUS_DNS", "NETWORK_RECON"},
            )

            # Verify investigation endpoint works for all 4 categories
            for cat, alert in by_cat.items():
                icode, _, ibody = await _asgi_request(
                    self.app, "GET", f"/api/threats/alerts/{alert['id']}/investigation"
                )
                self.assertEqual(icode, 200, f"Investigation failed for {cat}")
                inv = json.loads(ibody)
                self.assertEqual(inv["alert"]["category"], cat)
                self.assertTrue(inv["explanation"]["why_triggered"])
                self.assertTrue(inv["explanation"]["triggered_threshold"])
                self.assertIn("do not establish causal proof", inv["correlation"]["correlation_disclaimer"].lower())

            # Verify PORT_SCAN flow correlation includes both scan probes & HTTPS TLS_SNI flow
            ps_id = by_cat["PORT_SCAN"]["id"]
            fcode, _, fbody = await _asgi_request(
                self.app, "GET", f"/api/threats/alerts/{ps_id}/flows"
            )
            self.assertEqual(fcode, 200)
            flows_payload = json.loads(fbody)
            self.assertGreaterEqual(flows_payload["total_matching_flows"], 27)
            sni_flows = [f for f in flows_payload["flows"] if f.get("sni") == "cdn.example.com"]
            self.assertEqual(len(sni_flows), 1)
            self.assertEqual(sni_flows[0]["app"], "HTTPS")
            self.assertEqual(sni_flows[0]["inspection_source"], "TLS_SNI")

            # Verify DNS investigation includes both DNS queries and NXDOMAIN responses
            dns_id = by_cat["SUSPICIOUS_DNS"]["id"]
            dcode, _, dbody = await _asgi_request(
                self.app, "GET", f"/api/threats/alerts/{dns_id}/investigation"
            )
            self.assertEqual(dcode, 200)
            dns_inv = json.loads(dbody)
            dns_recs = dns_inv["correlation"]["dns_records"]
            self.assertTrue(any(r["dns_role"] == "response" and r["dns_rcode_name"] == "NXDOMAIN" for r in dns_recs))
            self.assertTrue(any(r["dns_role"] == "query" for r in dns_recs))

            # Verify NETWORK_RECON includes correlated ICMP records
            rec_id = by_cat["NETWORK_RECON"]["id"]
            rcode, _, rbody = await _asgi_request(
                self.app, "GET", f"/api/threats/alerts/{rec_id}/investigation"
            )
            self.assertEqual(rcode, 200)
            rec_inv = json.loads(rbody)
            self.assertEqual(rec_inv["correlation"]["total_matching_icmp"], 16)

        anyio.run(check)

    def test_03_ipv6_canonical_correlation(self) -> None:
        t0 = 1700010500.0
        events = []
        # Trigger IPv6 PORT_SCAN using non-canonical form in flow vs compressed form
        for p in range(26):
            events.append(
                _make_pkt(
                    pkt_id=p + 1,
                    ts=t0 + p * 0.05,
                    src_ip="2001:db8::10",
                    dst_ip="2001:db8::99",
                    protocol="IPv6-TCP",
                    src_port=48000 + p,
                    dst_port=2000 + p,
                    tcp_flags="SYN",
                )
            )
        # Also a flow recorded with leading zeros in same IPv6 address
        events.append(
            _make_pkt(
                pkt_id=99,
                ts=t0 + 2.0,
                src_ip="2001:0db8:0000:0000:0000:0000:0000:0010",
                dst_ip="2001:db8::55",
                protocol="IPv6-UDP",
                src_port=53000,
                dst_port=443,
                tcp_flags="",
                app="QUIC",
            )
        )
        self._ingest(events)

        async def check() -> None:
            _, _, abody = await _asgi_request(self.app, "GET", "/api/threats/alerts")
            alert = json.loads(abody)["alerts"][0]
            self.assertEqual(alert["ip_version"], 6)
            code, _, ibody = await _asgi_request(
                self.app, "GET", f"/api/threats/alerts/{alert['id']}/investigation"
            )
            self.assertEqual(code, 200)
            inv = json.loads(ibody)
            self.assertGreaterEqual(inv["correlation"]["total_matching_flows"], 27)
            self.assertTrue(any(f["protocol"] == "IPv6-UDP" for f in inv["correlation"]["flows"]))

        anyio.run(check)

    def test_04_timeline_ordering_and_missing_timestamps(self) -> None:
        t0 = 1700011000.0
        events = []
        # 16 ports -> LOW, then up to 26 -> escalation to MEDIUM, then quiet >90s -> RESOLVED
        for p in range(26):
            events.append(
                _make_pkt(
                    pkt_id=p + 1,
                    ts=t0 + p * 0.1,
                    src_ip="192.168.50.10",
                    dst_ip="10.9.0.1",
                    src_port=30000 + p,
                    dst_port=100 + p,
                    tcp_flags="SYN",
                )
            )
        # Flow with missing timestamp (ts_sec=0) to verify honest 'unavailable' labeling
        events.append(
            _make_pkt(
                pkt_id=50,
                ts=0.0,
                src_ip="192.168.50.10",
                dst_ip="10.9.0.2",
                src_port=35000,
                dst_port=443,
                tcp_flags="ACK",
            )
        )
        # Quiet packet 95s later to resolve alert with recorded resolved_at
        events.append(
            _make_pkt(
                pkt_id=51,
                ts=t0 + 100.0,
                src_ip="192.168.1.250",
                dst_ip="93.184.216.34",
                src_port=51111,
                dst_port=443,
                tcp_flags="ACK",
            )
        )
        self._ingest(events)

        async def check() -> None:
            _, _, abody = await _asgi_request(self.app, "GET", "/api/threats/alerts")
            alert_id = json.loads(abody)["alerts"][0]["id"]

            await _asgi_request(
                self.app,
                "PUT",
                f"/api/threats/alerts/{alert_id}/disposition",
                json_body={"disposition": "Under Investigation"},
            )
            await _asgi_request(
                self.app,
                "POST",
                f"/api/threats/alerts/{alert_id}/notes",
                json_body={"text": "Checking internal host 192.168.50.10"},
            )

            tcode, _, tbody = await _asgi_request(
                self.app, "GET", f"/api/threats/alerts/{alert_id}/timeline"
            )
            self.assertEqual(tcode, 200)
            tl = json.loads(tbody)
            recorded = [e for e in tl["events"] if e["timestamp_status"] == "recorded"]
            missing = [e for e in tl["events"] if e["timestamp_status"] == "unavailable"]
            self.assertGreaterEqual(len(missing), 1)
            self.assertEqual(missing[0]["ordering_basis"], "inferred_from_buffer_order")
            timestamps = [e["timestamp"] for e in recorded]
            self.assertEqual(timestamps, sorted(timestamps))
            etypes = {e["event_type"] for e in tl["events"]}
            self.assertTrue({"alert_detected", "severity_escalated", "alert_resolved", "disposition_updated", "analyst_note"}.issubset(etypes))

        anyio.run(check)

    def test_05_missing_and_expired_telemetry_gaps(self) -> None:
        t0 = 1700012000.0
        events = [
            _make_pkt(
                pkt_id=p + 1,
                ts=t0 + p * 0.05,
                src_ip="192.168.60.5",
                dst_ip="10.8.8.8",
                src_port=40000 + p,
                dst_port=200 + p,
                tcp_flags="SYN",
            )
            for p in range(26)
        ]
        self._ingest(events)

        # Simulate bounded DPI flow buffer rotating out matching flows while alert stays in ThreatDetector
        with monitor_manager._lock:
            monitor_manager._dpi_aggregator._flows.clear()

        async def check() -> None:
            _, _, abody = await _asgi_request(self.app, "GET", "/api/threats/alerts")
            alert_id = json.loads(abody)["alerts"][0]["id"]
            code, _, ibody = await _asgi_request(
                self.app, "GET", f"/api/threats/alerts/{alert_id}/investigation"
            )
            self.assertEqual(code, 200)
            inv = json.loads(ibody)
            self.assertEqual(inv["correlation"]["flows"], [])
            gaps_text = " ".join(inv["correlation"]["telemetry_gaps"]).lower()
            self.assertIn("no retained tcp/udp flows", gaps_text)

        anyio.run(check)

    def test_06_notes_dispositions_validation_and_session_reset(self) -> None:
        t0 = 1700013000.0
        self._ingest(
            [
                _make_pkt(
                    pkt_id=p + 1,
                    ts=t0 + p * 0.05,
                    src_ip="192.168.70.1",
                    dst_ip="10.7.0.1",
                    src_port=41000 + p,
                    dst_port=300 + p,
                    tcp_flags="SYN",
                )
                for p in range(26)
            ]
        )

        async def check() -> None:
            _, _, abody = await _asgi_request(self.app, "GET", "/api/threats/alerts")
            alert = json.loads(abody)["alerts"][0]
            alert_id = alert["id"]
            orig_sev = alert["severity"]

            # Test all valid dispositions without altering detector severity
            for disp in VALID_DISPOSITIONS:
                dcode, _, dbody = await _asgi_request(
                    self.app,
                    "PUT",
                    f"/api/threats/alerts/{alert_id}/disposition",
                    json_body={"disposition": disp},
                )
                self.assertEqual(dcode, 200)
                self.assertEqual(json.loads(dbody)["disposition"], disp)

            _, _, abody2 = await _asgi_request(self.app, "GET", "/api/threats/alerts")
            refetched = json.loads(abody2)["alerts"][0]
            self.assertEqual(refetched["severity"], orig_sev)
            self.assertEqual(refetched["disposition"], "Escalated")

            # Invalid disposition returns 400
            bad_code, _, _ = await _asgi_request(
                self.app,
                "PUT",
                f"/api/threats/alerts/{alert_id}/disposition",
                json_body={"disposition": "Confirmed Hack"},
            )
            self.assertEqual(bad_code, 400)

            # Empty whitespace note returns 400
            empty_code, _, _ = await _asgi_request(
                self.app,
                "POST",
                f"/api/threats/alerts/{alert_id}/notes",
                json_body={"text": "    "},
            )
            self.assertEqual(empty_code, 400)

            # Valid note saved
            ncode, _, nbody = await _asgi_request(
                self.app,
                "POST",
                f"/api/threats/alerts/{alert_id}/notes",
                json_body={"text": "Confirmed scheduled nmap verification by owner."},
            )
            self.assertEqual(ncode, 200)
            self.assertEqual(json.loads(nbody)["workspace"]["note_count"], 1)

        anyio.run(check)

        # New session reset clears workspace notes and dispositions cleanly
        with monitor_manager._lock:
            monitor_manager._threat_detector.clear()
            monitor_manager._threat_investigator.clear()
        self.assertEqual(monitor_manager._threat_investigator._workspaces, {})

    def test_07_exports_bounds_payload_exclusion_and_unknown_alert_404(self) -> None:
        t0 = 1700014000.0
        events = [
            _make_pkt(
                pkt_id=p + 1,
                ts=t0 + p * 0.02,
                src_ip="192.168.80.9",
                dst_ip="10.10.0.9",
                src_port=43000 + p,
                dst_port=500 + p,
                tcp_flags="SYN",
                raw_payload="SECRET_PAYLOAD_SHOULD_NEVER_EXPORT",
            )
            for p in range(180)  # Exceeds max_investigation_flows=150 to verify cap
        ]
        self._ingest(events)

        async def check() -> None:
            _, _, abody = await _asgi_request(self.app, "GET", "/api/threats/alerts")
            alert_id = json.loads(abody)["alerts"][0]["id"]

            await _asgi_request(
                self.app,
                "POST",
                f"/api/threats/alerts/{alert_id}/notes",
                json_body={"text": "=cmd|' /C calc'!A0"},
            )

            # JSON export
            jcode, jhdr, jbody = await _asgi_request(
                self.app,
                "GET",
                f"/api/threats/alerts/{alert_id}/export",
                query_params={"format": "json"},
            )
            self.assertEqual(jcode, 200)
            self.assertIn("attachment;", jhdr.get("content-disposition", ""))
            jdata = json.loads(jbody)
            self.assertFalse(jdata["export_metadata"]["raw_payloads_included"])
            self.assertIn("not constitute proof", jdata["export_metadata"]["disclaimer"].lower())
            self.assertLessEqual(len(jdata["correlated_telemetry"]["flows"]), 150)
            self.assertNotIn("SECRET_PAYLOAD_SHOULD_NEVER_EXPORT", jbody.decode("utf-8"))

            # CSV export
            ccode, chdr, cbody = await _asgi_request(
                self.app,
                "GET",
                f"/api/threats/alerts/{alert_id}/export",
                query_params={"format": "csv"},
            )
            self.assertEqual(ccode, 200)
            self.assertIn("text/csv", chdr.get("content-type", ""))
            csv_text = cbody.decode("utf-8")
            self.assertNotIn("SECRET_PAYLOAD_SHOULD_NEVER_EXPORT", csv_text)
            rows = list(csv.reader(io.StringIO(csv_text)))
            self.assertGreater(len(rows), 3)
            self.assertEqual(rows[0][0], "record_type")
            row_types = {r[0] for r in rows[1:]}
            self.assertTrue({"ALERT", "ANALYST_NOTE", "CORRELATED_FLOW", "TIMELINE_EVENT"}.issubset(row_types))

            # Invalid export format -> 400
            bad_fmt, _, _ = await _asgi_request(
                self.app,
                "GET",
                f"/api/threats/alerts/{alert_id}/export",
                query_params={"format": "xml"},
            )
            self.assertEqual(bad_fmt, 400)

            # Unknown alert ID -> 404 across all 7 investigation routes
            for method, suffix, body in [
                ("GET", "investigation", None),
                ("GET", "flows", None),
                ("GET", "timeline", None),
                ("PUT", "disposition", {"disposition": "Benign Activity"}),
                ("POST", "notes", {"text": "test"}),
                ("GET", "export?format=json", None),
            ]:
                if "?" in suffix:
                    p_part, q_part = suffix.split("?", 1)
                    code, _, _ = await _asgi_request(
                        self.app, method, f"/api/threats/alerts/THR-9999/{p_part}", query_params={"format": "json"}
                    )
                else:
                    code, _, _ = await _asgi_request(
                        self.app, method, f"/api/threats/alerts/THR-9999/{suffix}", json_body=body
                    )
                self.assertEqual(code, 404, f"Expected 404 for {method} {suffix}")

            # Existing endpoints remain intact
            for ep in ("/api/threats/summary", "/api/dpi/summary", "/api/monitor/stats"):
                code, _, _ = await _asgi_request(self.app, "GET", ep)
                self.assertEqual(code, 200)

        anyio.run(check)


if __name__ == "__main__":
    unittest.main()
