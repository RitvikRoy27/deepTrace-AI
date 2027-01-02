from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from app.core.config import settings
from app.services.dpi_aggregator import DpiAggregator
from app.services.flow_feature_extractor import FlowFeatureExtractor
from app.services.threat_detector import ThreatDetector, ThreatThresholds
from app.services.threat_investigator import ThreatInvestigator

logger = logging.getLogger("deeptrace.monitor")

INTERFACE_LINE_RE = re.compile(r"^(\d+)\.\s+(\S+)\s+\((.+)\)\s*$")


SUPPORTED_EXPLICIT_PROTOCOLS = frozenset(
    {
        "TCP",
        "UDP",
        "IPv6-TCP",
        "IPv6-UDP",
        "ICMP",
        "ICMPv6",
        "ARP",
    }
)


def packet_matches_filter(
    pkt: Dict[str, Any],
    protocol: Optional[str] = None,
    ip_version: Optional[int] = None,
    search: Optional[str] = None,
) -> bool:
    """Match a packet metadata dict against protocol/IP-version and search filters."""
    if ip_version is not None and int(pkt.get("ip_version", 0)) != ip_version:
        return False

    if protocol and protocol.strip():
        target = protocol.strip().upper()
        proto = str(pkt.get("protocol", ""))
        proto_upper = proto.upper()
        pkt_ip_ver = int(pkt.get("ip_version", 0))

        if target == "ALL":
            pass
        elif target == "IPV4":
            if pkt_ip_ver != 4:
                return False
        elif target == "IPV6":
            if pkt_ip_ver != 6:
                return False
        elif target == "TCP":
            if proto_upper not in ("TCP", "IPV6-TCP"):
                return False
        elif target == "UDP":
            if proto_upper not in ("UDP", "IPV6-UDP"):
                return False
        elif target == "ICMP":
            if proto_upper not in ("ICMP", "ICMPV6"):
                return False
        elif target == "ARP":
            if proto_upper != "ARP":
                return False
        elif target == "OTHER":
            if proto in SUPPORTED_EXPLICIT_PROTOCOLS:
                return False
        else:
            if proto_upper != target:
                return False

    if search and search.strip():
        q = search.strip().lower()
        haystacks = (
            str(pkt.get("src_ip", "")),
            str(pkt.get("dst_ip", "")),
            str(pkt.get("src_port", "")),
            str(pkt.get("dst_port", "")),
            str(pkt.get("protocol", "")),
            str(pkt.get("app", "")),
            str(pkt.get("sni", "")),
            str(pkt.get("tcp_flags", "")),
            str(pkt.get("inspection_source", "")),
            str(pkt.get("ether_type", "")),
            str(pkt.get("ether_type_name", "")),
            str(pkt.get("arp_op", "")),
            str(pkt.get("sender_ip", "")),
            str(pkt.get("target_ip", "")),
        )
        if not any(q in field.lower() for field in haystacks if field):
            return False

    return True


class CaptureAlreadyRunningError(RuntimeError):
    """Raised when attempting to start capture while one is already active."""


class InvalidInterfaceError(ValueError):
    """Raised when the requested capture interface cannot be found."""


def _empty_stats() -> Dict[str, Any]:
    return {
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


class LiveMonitorManager:
    """Manages Windows dumpcap.exe -> WSL2 C++ dpi_engine live streaming."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._dumpcap_proc: Optional[subprocess.Popen[bytes]] = None
        self._dpi_proc: Optional[subprocess.Popen[str]] = None
        self._threads: List[threading.Thread] = []

        self._capture_status: str = "idle"
        self._processing_status: str = "idle"
        self._active_interface: Optional[Dict[str, str]] = None
        self._started_at: Optional[str] = None
        self._started_monotonic: Optional[float] = None
        self._stopped_at: Optional[str] = None
        self._last_error: str = ""

        self._packets: Deque[Dict[str, Any]] = deque(maxlen=settings.max_packet_buffer)
        self._stderr_lines: Deque[str] = deque(maxlen=40)
        self._ingest_errors: int = 0
        self._stats: Dict[str, Any] = _empty_stats()
        self._dpi_aggregator = DpiAggregator(
            max_flows=settings.max_dpi_flows,
            max_dns_records=settings.max_dpi_dns_records,
            max_host_records=settings.max_dpi_host_records,
            max_apps=settings.max_dpi_apps,
            max_domains=settings.max_dpi_domains,
            max_icmp_records=settings.max_dpi_icmp_records,
            max_arp_records=settings.max_dpi_arp_records,
            max_unsupported_records=settings.max_dpi_unsupported_records,
        )
        self._threat_detector = ThreatDetector(
            thresholds=ThreatThresholds(
                max_sources=settings.max_threat_sources,
                max_alerts=settings.max_threat_alerts,
                resolve_timeout_seconds=settings.threat_resolve_timeout_seconds,
                port_scan_window=settings.threat_port_scan_window_seconds,
                port_scan_low_ports=settings.threat_port_scan_low_ports,
                port_scan_low_unanswered_ratio=settings.threat_port_scan_low_unanswered_ratio,
                port_scan_medium_ports=settings.threat_port_scan_medium_ports,
                port_scan_high_ports=settings.threat_port_scan_high_ports,
                port_scan_critical_ports=settings.threat_port_scan_critical_ports,
                port_scan_udp_medium_ports=settings.threat_port_scan_udp_medium_ports,
                conn_window=settings.threat_conn_window_seconds,
                conn_low_attempts=settings.threat_conn_low_attempts,
                conn_low_unanswered_ratio=settings.threat_conn_low_unanswered_ratio,
                conn_medium_attempts=settings.threat_conn_medium_attempts,
                conn_medium_unanswered_attempts=settings.threat_conn_medium_unanswered_attempts,
                conn_medium_unanswered_ratio=settings.threat_conn_medium_unanswered_ratio,
                conn_high_attempts=settings.threat_conn_high_attempts,
                conn_critical_attempts=settings.threat_conn_critical_attempts,
                dns_window=settings.threat_dns_window_seconds,
                dns_low_queries=settings.threat_dns_low_queries,
                dns_medium_queries=settings.threat_dns_medium_queries,
                dns_high_queries=settings.threat_dns_high_queries,
                dns_low_domains=settings.threat_dns_low_domains,
                dns_medium_domains=settings.threat_dns_medium_domains,
                dns_high_domains=settings.threat_dns_high_domains,
                dns_low_failures=settings.threat_dns_low_failures,
                dns_medium_failures=settings.threat_dns_medium_failures,
                dns_high_failures=settings.threat_dns_high_failures,
                recon_window=settings.threat_recon_window_seconds,
                recon_arp_window=settings.threat_recon_arp_window_seconds,
                recon_tcp_medium_targets=settings.threat_recon_tcp_medium_targets,
                recon_tcp_high_targets=settings.threat_recon_tcp_high_targets,
                recon_tcp_critical_targets=settings.threat_recon_tcp_critical_targets,
                recon_icmp_low_targets=settings.threat_recon_icmp_low_targets,
                recon_icmp_medium_targets=settings.threat_recon_icmp_medium_targets,
                recon_icmp_high_targets=settings.threat_recon_icmp_high_targets,
                recon_arp_low_targets=settings.threat_recon_arp_low_targets,
                recon_arp_medium_targets=settings.threat_recon_arp_medium_targets,
                recon_arp_high_targets=settings.threat_recon_arp_high_targets,
            )
        )
        self._threat_investigator = ThreatInvestigator(
            max_workspaces=settings.max_threat_alerts,
            max_notes_per_alert=settings.max_investigation_notes_per_alert,
            max_note_length=settings.max_investigation_note_length,
            max_flows=settings.max_investigation_flows,
            max_records_per_type=settings.max_investigation_records_per_type,
            max_timeline_events=settings.max_investigation_timeline_events,
        )
        self._flow_feature_extractor = FlowFeatureExtractor(
            max_flows=settings.max_feature_flows,
            idle_timeout_seconds=settings.feature_flow_idle_timeout_seconds,
        )
        self._seq: int = 0

    def list_interfaces(self) -> List[Dict[str, str]]:
        """Enumerate capture interfaces using signed dumpcap.exe -D."""
        if not os.path.isfile(settings.dumpcap_path):
            raise FileNotFoundError(
                f"dumpcap.exe not found at '{settings.dumpcap_path}'"
            )

        proc = subprocess.run(
            [settings.dumpcap_path, "-D"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "dumpcap -D failed").strip()
            raise RuntimeError(detail)

        interfaces: List[Dict[str, str]] = []
        for raw_line in proc.stdout.splitlines():
            line = raw_line.strip()
            match = INTERFACE_LINE_RE.match(line)
            if match:
                interfaces.append(
                    {
                        "index": match.group(1),
                        "device": match.group(2),
                        "name": match.group(3),
                    }
                )
        return interfaces

    def _resolve_interface(self, selector: str) -> Dict[str, str]:
        cleaned = selector.strip()
        if not cleaned:
            raise InvalidInterfaceError("Interface selector cannot be empty.")

        interfaces = self.list_interfaces()
        if not interfaces:
            raise InvalidInterfaceError("No Npcap capture interfaces found.")

        for iface in interfaces:
            if iface["index"] == cleaned or iface["device"] == cleaned:
                return iface

        needle = cleaned.lower()
        matches = [
            iface
            for iface in interfaces
            if needle in iface["name"].lower() or needle in iface["device"].lower()
        ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise InvalidInterfaceError(
                f"Ambiguous interface '{cleaned}'. Select an exact interface index."
            )
        raise InvalidInterfaceError(f"Interface '{cleaned}' not found.")

    def start(self, interface_selector: str) -> Dict[str, Any]:
        """Start continuous dumpcap -> WSL2 dpi_engine packet capture."""
        with self._lock:
            if self._is_running_locked():
                raise CaptureAlreadyRunningError(
                    "Live capture is already running. Stop it before starting a new session."
                )

            iface = self._resolve_interface(interface_selector)

            self._cleanup_dead_refs_locked()
            self._packets.clear()
            self._dpi_aggregator.clear()
            self._threat_detector.clear()
            self._threat_investigator.clear()
            self._flow_feature_extractor.clear()
            self._stderr_lines.clear()
            self._ingest_errors = 0
            self._stats = _empty_stats()
            self._last_error = ""
            self._stopped_at = None
            self._active_interface = iface
            self._capture_status = "starting"
            self._processing_status = "initializing"
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._started_monotonic = time.monotonic()
            self._seq += 1

            dumpcap_cmd = [
                settings.dumpcap_path,
                "-i",
                iface["index"],
                "-F",
                "pcap",
                "-q",
                "-w",
                "-",
            ]
            wsl_cmd = [
                "wsl.exe",
                "-d",
                settings.wsl_distro,
                "--",
                settings.wsl_dpi_binary,
                "--stdin",
                "--json-stream",
                "--stats-interval",
                "1",
            ]

            dumpcap_proc: Optional[subprocess.Popen[bytes]] = None
            dpi_proc: Optional[subprocess.Popen[str]] = None
            try:
                dumpcap_proc = subprocess.Popen(
                    dumpcap_cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                dpi_proc = subprocess.Popen(
                    wsl_cmd,
                    stdin=dumpcap_proc.stdout,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
                # Close parent's copy of dumpcap stdout so dpi_proc receives EOF immediately on stop
                if dumpcap_proc.stdout is not None:
                    dumpcap_proc.stdout.close()
            except Exception as exc:
                self._terminate_pair(dumpcap_proc, dpi_proc)
                self._capture_status = "error"
                self._processing_status = "error"
                self._last_error = f"Failed to start capture pipeline: {exc}"
                raise RuntimeError(self._last_error) from exc

            self._dumpcap_proc = dumpcap_proc
            self._dpi_proc = dpi_proc

            t_out = threading.Thread(
                target=self._read_dpi_stdout,
                args=(dpi_proc,),
                name="deeptrace-dpi-stdout",
                daemon=True,
            )
            t_dpi_err = threading.Thread(
                target=self._read_text_stderr,
                args=(dpi_proc.stderr, "dpi_engine"),
                name="deeptrace-dpi-stderr",
                daemon=True,
            )
            t_cap_err = threading.Thread(
                target=self._read_bytes_stderr,
                args=(dumpcap_proc.stderr, "dumpcap"),
                name="deeptrace-dumpcap-stderr",
                daemon=True,
            )
            self._threads = [t_out, t_dpi_err, t_cap_err]
            for thread in self._threads:
                thread.start()

            self._capture_status = "capturing"
            self._processing_status = "running"

        # Brief startup health check to catch immediate dumpcap/WSL2 failures
        time.sleep(0.4)
        with self._lock:
            if dumpcap_proc.poll() is not None or dpi_proc.poll() is not None:
                err_msg = (
                    self._last_error
                    or " | ".join(list(self._stderr_lines)[-4:])
                    or "Capture process exited unexpectedly during startup."
                )
                self._terminate_pair(dumpcap_proc, dpi_proc)
                self._dumpcap_proc = None
                self._dpi_proc = None
                self._capture_status = "error"
                self._processing_status = "error"
                self._last_error = err_msg
                self._stopped_at = datetime.now(timezone.utc).isoformat()
                self._seq += 1
                raise RuntimeError(err_msg)

            return self.get_status()

    def stop(self) -> Dict[str, Any]:
        """Gracefully stop capture and wait for WSL2 DPI engine to drain."""
        with self._lock:
            dumpcap_proc = self._dumpcap_proc
            dpi_proc = self._dpi_proc
            threads = list(self._threads)

            if dumpcap_proc is None and dpi_proc is None:
                if self._capture_status in ("starting", "capturing"):
                    self._capture_status = "stopped"
                if self._processing_status in ("initializing", "running"):
                    self._processing_status = "stopped"
                return self.get_status()

            self._capture_status = "stopping"
            self._processing_status = "draining"
            self._seq += 1

        # Stop dumpcap outside lock so stdout reader thread can drain final JSON lines
        if dumpcap_proc is not None and dumpcap_proc.poll() is None:
            dumpcap_proc.terminate()
            try:
                dumpcap_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                dumpcap_proc.kill()
                dumpcap_proc.wait(timeout=2.0)

        if dpi_proc is not None and dpi_proc.poll() is None:
            try:
                dpi_proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                dpi_proc.terminate()
                try:
                    dpi_proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    dpi_proc.kill()
                    dpi_proc.wait(timeout=2.0)

        for thread in threads:
            thread.join(timeout=1.5)

        with self._lock:
            self._dumpcap_proc = None
            self._dpi_proc = None
            self._threads = []
            if self._capture_status != "error":
                self._capture_status = "stopped"
            if self._processing_status != "error":
                self._processing_status = "stopped"
            self._stopped_at = datetime.now(timezone.utc).isoformat()
            self._seq += 1
            return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            self._sync_process_state_locked()
            cap_alive = self._dumpcap_proc is not None and self._dumpcap_proc.poll() is None
            dpi_alive = self._dpi_proc is not None and self._dpi_proc.poll() is None
            return {
                "capture_status": self._capture_status,
                "processing_status": self._processing_status,
                "is_active": cap_alive or dpi_alive,
                "capture_process_alive": cap_alive,
                "engine_process_alive": dpi_alive,
                "interface": self._active_interface,
                "started_at": self._started_at,
                "stopped_at": self._stopped_at,
                "last_error": self._last_error or None,
                "recent_logs": list(self._stderr_lines)[-8:],
                "seq": self._seq,
            }

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            self._sync_process_state_locked()
            stats_copy = dict(self._stats)
            if self._started_monotonic is not None and self._capture_status == "capturing":
                elapsed = max(0.001, time.monotonic() - self._started_monotonic)
                stats_copy["packets_per_sec"] = round(
                    stats_copy["total_packets"] / elapsed, 2
                )
            return stats_copy

    def get_packets(
        self,
        limit: int = 100,
        protocol: Optional[str] = None,
        ip_version: Optional[int] = None,
        search: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._packets)

        if (protocol and protocol.strip().upper() != "ALL") or ip_version is not None or (search and search.strip()):
            items = [
                p
                for p in items
                if packet_matches_filter(
                    p,
                    protocol=protocol,
                    ip_version=ip_version,
                    search=search,
                )
            ]

        if limit > 0:
            items = items[-limit:]
        return list(reversed(items))  # Newest first for SOC table display

    def get_snapshot(
        self,
        limit: int = 100,
        protocol: Optional[str] = None,
        ip_version: Optional[int] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        return {
            "status": self.get_status(),
            "stats": self.get_stats(),
            "packets": self.get_packets(
                limit=limit,
                protocol=protocol,
                ip_version=ip_version,
                search=search,
            ),
        }

    def get_dpi_summary(self, top_n: int = 20) -> Dict[str, Any]:
        """Return aggregated DPI telemetry reusing the single live capture stream."""
        status = self.get_status()
        stats = self.get_stats()
        with self._lock:
            return self._dpi_aggregator.get_summary(
                status=status,
                stats=stats,
                top_n=top_n,
            )

    def get_dpi_flows(
        self,
        limit: int = 100,
        app: Optional[str] = None,
        protocol: Optional[str] = None,
        ip_version: Optional[int] = None,
        inspection_source: Optional[str] = None,
        state: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return bounded tracked flows without launching any capture process."""
        with self._lock:
            return self._dpi_aggregator.get_flows(
                limit=limit,
                app=app,
                protocol=protocol,
                ip_version=ip_version,
                inspection_source=inspection_source,
                state=state,
                search=search,
            )

    def get_dpi_protocols(
        self,
        limit: int = 50,
        kind: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return unified protocol counts plus bounded ICMP, ARP, and unsupported records."""
        with self._lock:
            return self._dpi_aggregator.get_protocols(
                limit=limit,
                kind=kind,
                search=search,
            )

    def get_threat_summary(self) -> Dict[str, Any]:
        """Return passive threat detection summary from the active monitor stream."""
        status = self.get_status()
        with self._lock:
            return self._threat_detector.get_summary(status=status)

    def get_threat_alerts(
        self,
        limit: int = 100,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return bounded, deduplicated threat alerts without launching any capture."""
        with self._lock:
            result = self._threat_detector.get_alerts(
                limit=limit,
                status=status,
                severity=severity,
                category=category,
                search=search,
            )
            for item in result.get("alerts", []):
                ws_summary = self._threat_investigator.get_workspace_summary(item["id"])
                item["disposition"] = ws_summary["disposition"]
                item["note_count"] = ws_summary["note_count"]
            return result

    def get_threat_rules(self) -> Dict[str, Any]:
        """Return configured heuristic threat detection rules and thresholds."""
        with self._lock:
            return self._threat_detector.get_rules()

    def get_threat_alert_investigation(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Return full investigation bundle for a retained alert ID, or None if missing."""
        status = self.get_status()
        with self._lock:
            alert = self._threat_detector.get_alert_by_id(alert_id)
            if alert is None:
                return None
            telemetry = self._dpi_aggregator.snapshot_telemetry_for_correlation()
            thresholds = self._threat_detector.thresholds
            return self._threat_investigator.get_investigation(
                alert,
                telemetry,
                thresholds,
                status=status,
            )

    def get_threat_alert_flows(
        self, alert_id: str, limit: int = 100
    ) -> Optional[Dict[str, Any]]:
        """Return correlated flows and supporting telemetry for a retained alert ID."""
        with self._lock:
            alert = self._threat_detector.get_alert_by_id(alert_id)
            if alert is None:
                return None
            telemetry = self._dpi_aggregator.snapshot_telemetry_for_correlation()
            correlation = self._threat_investigator.correlate_alert(
                alert,
                telemetry,
                flow_limit=limit,
                record_limit=min(limit, settings.max_investigation_records_per_type),
            )
            return {
                "alert_id": alert["id"],
                "src_ip": alert["src_ip"],
                **correlation,
            }

    def get_threat_alert_timeline(
        self, alert_id: str, limit: int = 250
    ) -> Optional[Dict[str, Any]]:
        """Return chronological timeline of recorded & correlated events for an alert."""
        with self._lock:
            alert = self._threat_detector.get_alert_by_id(alert_id)
            if alert is None:
                return None
            telemetry = self._dpi_aggregator.snapshot_telemetry_for_correlation()
            correlation = self._threat_investigator.correlate_alert(alert, telemetry)
            timeline = self._threat_investigator.build_timeline(
                alert, correlation, limit=limit
            )
            return {
                "alert_id": alert["id"],
                **timeline,
            }

    def set_threat_alert_disposition(
        self, alert_id: str, disposition: str
    ) -> Optional[Dict[str, Any]]:
        """Update manual analyst disposition in volatile workspace memory."""
        with self._lock:
            alert = self._threat_detector.get_alert_by_id(alert_id)
            if alert is None:
                return None
            return self._threat_investigator.set_disposition(alert["id"], disposition)

    def add_threat_alert_note(
        self, alert_id: str, text: str
    ) -> Optional[Dict[str, Any]]:
        """Append bounded analyst note in volatile workspace memory."""
        with self._lock:
            alert = self._threat_detector.get_alert_by_id(alert_id)
            if alert is None:
                return None
            return self._threat_investigator.add_note(alert["id"], text)

    def export_threat_alert(
        self, alert_id: str, fmt: str
    ) -> Optional[tuple[str, str, Any]]:
        """Generate structured JSON or tabular CSV evidence export for a retained alert."""
        status = self.get_status()
        with self._lock:
            alert = self._threat_detector.get_alert_by_id(alert_id)
            if alert is None:
                return None
            telemetry = self._dpi_aggregator.snapshot_telemetry_for_correlation()
            thresholds = self._threat_detector.thresholds
            return self._threat_investigator.export_investigation(
                alert,
                telemetry,
                thresholds,
                status=status,
                fmt=fmt,
            )

    def get_dpi_domains(
        self,
        limit: int = 50,
        source: Optional[str] = None,
        app: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return bounded DNS queries, TLS SNI / HTTP Host records, and domain stats."""
        with self._lock:
            return self._dpi_aggregator.get_domains(
                limit=limit,
                source=source,
                app=app,
                search=search,
            )

    def get_flow_feature_schema(self) -> Dict[str, Any]:
        """Return the canonical ML network-flow feature schema."""
        return self._flow_feature_extractor.get_schema()

    def get_flow_features(
        self,
        *,
        limit: int = 200,
        min_packets: int = 1,
        only_closed: bool = False,
    ) -> Dict[str, Any]:
        """Return bounded numerical flow feature vectors extracted from live telemetry."""
        with self._lock:
            return self._flow_feature_extractor.get_flow_features(
                limit=limit,
                min_packets=min_packets,
                only_closed=only_closed,
            )

    def get_seq(self) -> int:
        with self._lock:
            return self._seq

    def _is_running_locked(self) -> bool:
        cap_alive = self._dumpcap_proc is not None and self._dumpcap_proc.poll() is None
        dpi_alive = self._dpi_proc is not None and self._dpi_proc.poll() is None
        return cap_alive or dpi_alive

    def _sync_process_state_locked(self) -> None:
        if self._capture_status == "capturing" and self._dumpcap_proc is not None:
            rc = self._dumpcap_proc.poll()
            if rc is not None:
                if rc != 0 and not self._last_error:
                    self._capture_status = "error"
                    self._last_error = f"dumpcap exited with code {rc}"
                else:
                    self._capture_status = "stopped"
        if self._processing_status == "running" and self._dpi_proc is not None:
            rc = self._dpi_proc.poll()
            if rc is not None:
                if rc != 0 and not self._last_error:
                    self._processing_status = "error"
                    self._last_error = f"dpi_engine exited with code {rc}"
                else:
                    self._processing_status = "stopped"
                if self._stopped_at is None:
                    self._stopped_at = datetime.now(timezone.utc).isoformat()

    def _cleanup_dead_refs_locked(self) -> None:
        if self._dumpcap_proc is not None and self._dumpcap_proc.poll() is not None:
            self._dumpcap_proc = None
        if self._dpi_proc is not None and self._dpi_proc.poll() is not None:
            self._dpi_proc = None

    @staticmethod
    def _terminate_pair(
        dumpcap_proc: Optional[subprocess.Popen[bytes]],
        dpi_proc: Optional[subprocess.Popen[str]],
    ) -> None:
        for proc in (dumpcap_proc, dpi_proc):
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

    def _ingest_dpi_event_locked(self, event: Dict[str, Any]) -> None:
        """Consume a parsed C++ NDJSON event while holding self._lock."""
        evt_type = event.get("type")
        if evt_type == "packet":
            proto = str(event.get("protocol", "OTHER"))
            size = max(0, int(event.get("size", 0)))
            payload_len = max(0, int(event.get("payload_len", 0)))
            action = str(event.get("action", "FORWARD"))
            ts_sec = int(event.get("ts_sec", 0))
            ts_usec = int(event.get("ts_usec", 0))

            iso_ts = ""
            if ts_sec > 0:
                iso_ts = datetime.fromtimestamp(
                    ts_sec + ts_usec / 1_000_000.0, tz=timezone.utc
                ).isoformat()

            pkt_record = {
                "id": int(event.get("id", 0)),
                "ts_sec": ts_sec,
                "ts_usec": ts_usec,
                "timestamp": iso_ts,
                "ip_version": int(event.get("ip_version", 4 if proto in ("TCP", "UDP", "ICMP") else (6 if proto.startswith("IPv6") or proto == "ICMPv6" else 0))),
                "src_ip": str(event.get("src_ip", "")),
                "dst_ip": str(event.get("dst_ip", "")),
                "src_port": int(event.get("src_port", 0)),
                "dst_port": int(event.get("dst_port", 0)),
                "protocol": proto,
                "tcp_flags": str(event.get("tcp_flags", "")),
                "size": size,
                "payload_len": payload_len,
                "action": action,
                "app": str(event.get("app", "Unknown")),
                "sni": str(event.get("sni", "")),
                "inspection_source": str(event.get("inspection_source", "NONE")),
            }
            for opt_key in (
                "icmp_type",
                "icmp_code",
                "icmp_id",
                "icmp_seq",
                "arp_opcode",
                "arp_op",
                "sender_mac",
                "sender_ip",
                "target_mac",
                "target_ip",
                "ether_type",
                "ether_type_name",
                "unsupported",
                "dns_qr",
                "dns_rcode",
                "dns_qtype",
            ):
                if opt_key in event:
                    pkt_record[opt_key] = event[opt_key]

            self._packets.append(pkt_record)
            self._dispatch_packet_consumers_locked(pkt_record)

            # Keep live counters responsive immediately as packets arrive (matching C++ TCP/UDP scope)
            self._stats["total_packets"] += 1
            self._stats["total_bytes"] += size
            if proto in ("TCP", "IPv6-TCP"):
                self._stats["tcp_packets"] += 1
            elif proto in ("UDP", "IPv6-UDP"):
                self._stats["udp_packets"] += 1
            else:
                self._stats["other_packets"] += 1
            if action == "DROP":
                self._stats["dropped_packets"] += 1
            else:
                self._stats["forwarded_packets"] += 1
            self._seq += 1

        elif evt_type == "stats":
            # Authoritative totals & active_connections from C++ DPIEngine
            for key in (
                "total_packets",
                "total_bytes",
                "tcp_packets",
                "udp_packets",
                "other_packets",
                "forwarded_packets",
                "dropped_packets",
            ):
                val = int(event.get(key, 0))
                if val >= self._stats[key]:
                    self._stats[key] = val
            self._stats["active_connections"] = int(
                event.get("active_connections", 0)
            )
            self._dpi_aggregator.observe_stats(event)
            self._seq += 1

    def _record_ingest_diagnostic_locked(self, source: str, exc: Exception) -> None:
        self._ingest_errors += 1
        msg = f"[{source}] {type(exc).__name__}: {exc}"
        self._stderr_lines.append(msg)
        logger.exception("NDJSON packet ingestion failure (%s)", source)

    def _dispatch_packet_consumers_locked(self, pkt_record: Dict[str, Any]) -> None:
        try:
            self._dpi_aggregator.observe_packet(pkt_record)
        except Exception as exc:
            self._record_ingest_diagnostic_locked("dpi_aggregator", exc)
        try:
            self._threat_detector.observe_packet(pkt_record)
        except Exception as exc:
            self._record_ingest_diagnostic_locked("threat_detector", exc)
        try:
            self._flow_feature_extractor.observe_packet(pkt_record)
        except Exception as exc:
            self._record_ingest_diagnostic_locked("flow_feature_extractor", exc)

    def _read_dpi_stdout(self, proc: subprocess.Popen[str]) -> None:
        if proc.stdout is None:
            return
        try:
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue

                with self._lock:
                    try:
                        self._ingest_dpi_event_locked(event)
                    except Exception as exc:
                        self._record_ingest_diagnostic_locked("ndjson_ingest", exc)
        except Exception as exc:
            with self._lock:
                self._record_ingest_diagnostic_locked("dpi_stdout_reader", exc)
                if not self._last_error:
                    self._last_error = f"DPI stdout reader failed: {exc}"
        finally:
            rc = proc.wait()
            with self._lock:
                if self._processing_status not in ("draining", "stopped"):
                    if rc != 0:
                        self._processing_status = "error"
                        if not self._last_error:
                            self._last_error = f"dpi_engine exited with code {rc}"
                    else:
                        self._processing_status = "stopped"
                self._seq += 1

    def _read_text_stderr(self, stream: Any, source: str) -> None:
        if stream is None:
            return
        for raw_line in stream:
            line = raw_line.strip()
            if line:
                with self._lock:
                    self._stderr_lines.append(f"[{source}] {line}")

    def _read_bytes_stderr(self, stream: Any, source: str) -> None:
        if stream is None:
            return
        for raw_line in stream:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if line:
                with self._lock:
                    self._stderr_lines.append(f"[{source}] {line}")


monitor_manager = LiveMonitorManager()
