from __future__ import annotations

import ipaddress
import math
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

VALID_THREAT_CATEGORIES = frozenset(
    {
        "PORT_SCAN",
        "EXCESSIVE_CONNECTIONS",
        "SUSPICIOUS_DNS",
        "NETWORK_RECON",
    }
)
VALID_THREAT_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
VALID_THREAT_STATUSES = frozenset({"active", "resolved", "all"})

_SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_STANDARD_UDP_PORTS = frozenset(
    {53, 67, 68, 123, 137, 138, 161, 443, 500, 1900, 4500, 5353}
)
_DNS_FAILURE_RCODES = frozenset({2, 3})  # 2=SERVFAIL, 3=NXDOMAIN
_PER_SOURCE_EVENT_CAP = 512
_MAX_ALERT_HISTORY_EVENTS = 24
_UPDATE_MILESTONE_HITS = frozenset({2, 5, 10, 25, 50, 100, 250, 500, 1000})


@dataclass(frozen=True)
class ThreatThresholds:
    max_sources: int = 512
    max_alerts: int = 200
    resolve_timeout_seconds: float = 90.0

    port_scan_window: float = 30.0
    port_scan_low_ports: int = 15
    port_scan_low_unanswered_ratio: float = 0.6
    port_scan_medium_ports: int = 25
    port_scan_high_ports: int = 60
    port_scan_critical_ports: int = 150
    port_scan_udp_medium_ports: int = 25

    conn_window: float = 60.0
    conn_low_attempts: int = 50
    conn_low_unanswered_ratio: float = 0.4
    conn_medium_attempts: int = 100
    conn_medium_unanswered_attempts: int = 75
    conn_medium_unanswered_ratio: float = 0.6
    conn_high_attempts: int = 200
    conn_critical_attempts: int = 450

    dns_window: float = 60.0
    dns_low_queries: int = 80
    dns_medium_queries: int = 150
    dns_high_queries: int = 300
    dns_low_domains: int = 45
    dns_medium_domains: int = 80
    dns_high_domains: int = 150
    dns_low_failures: int = 15
    dns_medium_failures: int = 30
    dns_high_failures: int = 60

    recon_window: float = 60.0
    recon_arp_window: float = 30.0
    recon_tcp_medium_targets: int = 15
    recon_tcp_high_targets: int = 35
    recon_tcp_critical_targets: int = 80
    recon_icmp_low_targets: int = 15
    recon_icmp_medium_targets: int = 30
    recon_icmp_high_targets: int = 60
    recon_arp_low_targets: int = 20
    recon_arp_medium_targets: int = 40
    recon_arp_high_targets: int = 80


@dataclass
class _SourceActivity:
    """Bounded sliding-window state tracked per initiating host/IP."""

    ip_version: int = 4
    # TCP SYN (without ACK) probes: (ts, dst_ip, dst_port, outcome: 0=unanswered, 1=syn_ack, 2=rst)
    tcp_syns: Deque[List[Any]] = field(
        default_factory=lambda: deque(maxlen=_PER_SOURCE_EVENT_CAP)
    )
    # UDP non-standard port probes: (ts, dst_ip, dst_port)
    udp_probes: Deque[Tuple[float, str, int]] = field(
        default_factory=lambda: deque(maxlen=_PER_SOURCE_EVENT_CAP)
    )
    # Client DNS queries: (ts, domain, resolver_ip)
    dns_queries: Deque[Tuple[float, str, str]] = field(
        default_factory=lambda: deque(maxlen=_PER_SOURCE_EVENT_CAP)
    )
    # Recent domain timestamp map for 1s A/AAAA pair deduplication (bounded)
    recent_domain_ts: OrderedDict[str, float] = field(default_factory=OrderedDict)
    # Failed DNS responses observed for this client: (ts, domain, rcode, resolver_ip)
    dns_failures: Deque[Tuple[float, str, int, str]] = field(
        default_factory=lambda: deque(maxlen=_PER_SOURCE_EVENT_CAP)
    )
    # ICMP / ICMPv6 echo sweep probes: (ts, dst_ip, protocol)
    icmp_echoes: Deque[Tuple[float, str, str]] = field(
        default_factory=lambda: deque(maxlen=_PER_SOURCE_EVENT_CAP)
    )
    # ARP request probes: (ts, target_ip)
    arp_requests: Deque[Tuple[float, str]] = field(
        default_factory=lambda: deque(maxlen=_PER_SOURCE_EVENT_CAP)
    )


def _is_multicast_or_broadcast(ip_str: str) -> bool:
    if not ip_str:
        return True
    if ip_str in ("255.255.255.255", "0.0.0.0", "::"):
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if addr.is_multicast or addr.is_unspecified:
        return True
    if addr.version == 4 and int(addr) & 0xFF == 0xFF:
        # Exclude common directed subnet broadcasts like x.x.x.255 in recon sweeps
        return True
    return False


def _infer_ip_version(ip_str: str, hint: Any = None) -> int:
    try:
        parsed = int(hint)
        if parsed in (4, 6):
            return parsed
    except (TypeError, ValueError):
        pass
    if ":" in ip_str:
        return 6
    if "." in ip_str:
        return 4
    return 0


def _iso_from_ts(ts: float) -> str:
    if ts <= 0 or not math.isfinite(ts):
        return datetime.now(timezone.utc).isoformat()
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return datetime.now(timezone.utc).isoformat()


def _safe_nonneg_int(val: Any, default: int = 0) -> int:
    try:
        parsed = int(val)
    except (TypeError, ValueError):
        return default
    return parsed if parsed >= 0 else default


class ThreatDetector:
    """Passive, bounded sliding-window threat detector consuming C++ DPI telemetry."""

    def __init__(self, thresholds: Optional[ThreatThresholds] = None) -> None:
        self._cfg = thresholds or ThreatThresholds()
        self._sources: OrderedDict[str, _SourceActivity] = OrderedDict()
        # Lookup from (client_ip, server_ip, server_port) -> latest probe entry on client's tcp_syns
        self._pending_syn_probes: OrderedDict[Tuple[str, str, int], List[Any]] = (
            OrderedDict()
        )
        self._alerts: OrderedDict[Tuple[str, str, str], Dict[str, Any]] = OrderedDict()
        self._alert_seq: int = 0
        self._last_packet_ts: float = 0.0
        self._last_packet_wall: float = 0.0
        self._dns_response_telemetry_seen: bool = False

    @property
    def thresholds(self) -> ThreatThresholds:
        return self._cfg

    def clear(self) -> None:
        """Reset all tracked host windows and alerts for a new capture session."""
        self._sources.clear()
        self._pending_syn_probes.clear()
        self._alerts.clear()
        self._alert_seq = 0
        self._last_packet_ts = 0.0
        self._last_packet_wall = 0.0
        self._dns_response_telemetry_seen = False

    def _effective_now(self) -> float:
        if self._last_packet_ts <= 0.0:
            return time.time()
        return self._last_packet_ts + max(
            0.0, time.monotonic() - self._last_packet_wall
        )

    def _packet_timestamp(self, pkt: Dict[str, Any]) -> float:
        try:
            ts_sec = float(pkt.get("ts_sec", 0) or 0)
            ts_usec = float(pkt.get("ts_usec", 0) or 0)
            if ts_sec > 0 and math.isfinite(ts_sec) and math.isfinite(ts_usec):
                return ts_sec + max(0.0, ts_usec) / 1_000_000.0
        except (TypeError, ValueError):
            pass
        return self._effective_now()

    def _get_or_create_source(self, src_ip: str, ip_version: int) -> _SourceActivity:
        entry = self._sources.get(src_ip)
        if entry is None:
            if len(self._sources) >= max(1, self._cfg.max_sources):
                self._sources.popitem(last=False)
            entry = _SourceActivity(ip_version=ip_version)
            self._sources[src_ip] = entry
        else:
            if entry.ip_version == 0 and ip_version in (4, 6):
                entry.ip_version = ip_version
            self._sources.move_to_end(src_ip)
        return entry

    @staticmethod
    def _prune_deque_left(dq: Deque[Any], cutoff_ts: float) -> None:
        while dq and dq[0][0] < cutoff_ts:
            dq.popleft()

    def resolve_stale_alerts(self, current_ts: Optional[float] = None) -> None:
        """Transition quiet active alerts to RESOLVED after resolve_timeout_seconds."""
        now_ts = current_ts if current_ts is not None else self._effective_now()
        timeout = max(1.0, self._cfg.resolve_timeout_seconds)
        for alert in self._alerts.values():
            if alert["status"] == "active" and (now_ts - alert["last_seen_ts"]) > timeout:
                resolved_ts = alert["last_seen_ts"] + timeout
                resolved_iso = _iso_from_ts(resolved_ts)
                alert["status"] = "resolved"
                alert["resolved_at"] = resolved_iso
                alert["resolved_at_ts"] = resolved_ts
                self._append_alert_history(
                    alert,
                    event_type="alert_resolved",
                    ts=resolved_ts,
                    ts_iso=resolved_iso,
                    summary=(
                        f"Alert transitioned to RESOLVED after {int(timeout)}s "
                        f"without matching activity."
                    ),
                    severity=alert["severity"],
                    hit_count=alert["hit_count"],
                )

    def observe_packet(self, pkt: Dict[str, Any]) -> None:
        """Analyze one parsed packet event passively and update sliding windows/alerts."""
        if not isinstance(pkt, dict):
            return

        pkt_ts = self._packet_timestamp(pkt)
        self._last_packet_ts = max(self._last_packet_ts, pkt_ts)
        self._last_packet_wall = time.monotonic()

        self.resolve_stale_alerts(pkt_ts)

        protocol = str(pkt.get("protocol", "OTHER"))
        src_ip = str(pkt.get("src_ip", "")).strip()
        dst_ip = str(pkt.get("dst_ip", "")).strip()
        src_port = _safe_nonneg_int(pkt.get("src_port", 0))
        dst_port = _safe_nonneg_int(pkt.get("dst_port", 0))
        tcp_flags = str(pkt.get("tcp_flags", ""))
        ip_version = _infer_ip_version(src_ip, pkt.get("ip_version"))

        if protocol in ("TCP", "IPv6-TCP"):
            self._observe_tcp(
                pkt=pkt,
                pkt_ts=pkt_ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                ip_version=ip_version,
                tcp_flags=tcp_flags,
            )
            return

        if protocol in ("UDP", "IPv6-UDP"):
            self._observe_udp(
                pkt=pkt,
                pkt_ts=pkt_ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                ip_version=ip_version,
            )
            return

        if protocol in ("ICMP", "ICMPv6"):
            self._observe_icmp(
                pkt=pkt,
                pkt_ts=pkt_ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                ip_version=6 if protocol == "ICMPv6" else 4,
                protocol=protocol,
            )
            return

        if protocol == "ARP":
            self._observe_arp(pkt=pkt, pkt_ts=pkt_ts)

    def _observe_tcp(
        self,
        *,
        pkt: Dict[str, Any],
        pkt_ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        ip_version: int,
        tcp_flags: str,
    ) -> None:
        if not src_ip or not dst_ip:
            return
        tokens = set(tcp_flags.split())

        # Support DNS over TCP port 53 when C++ DNS extractor provides dns_qr metadata
        if (
            (dst_port == 53 or src_port == 53)
            and "dns_qr" in pkt
            and pkt.get("dns_qr") is not None
        ):
            self._record_dns_packet(
                pkt=pkt,
                pkt_ts=pkt_ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                ip_version=ip_version,
            )

        # Track server responses (SYN ACK / RST) back onto the initiating client's probes
        if ("SYN" in tokens and "ACK" in tokens) or ("RST" in tokens):
            probe = self._pending_syn_probes.get((dst_ip, src_ip, src_port))
            if probe is not None:
                if "SYN" in tokens and "ACK" in tokens:
                    probe[3] = 1  # answered via SYN ACK
                elif "RST" in tokens and probe[3] == 0:
                    probe[3] = 2  # rejected via RST

        # Only client-initiated TCP SYN (without ACK) triggers scan/connection/sweep detectors
        if "SYN" not in tokens or "ACK" in tokens:
            return
        if _is_multicast_or_broadcast(dst_ip) or dst_port == 0:
            return

        src_act = self._get_or_create_source(src_ip, ip_version)
        probe_rec = [pkt_ts, dst_ip, dst_port, 0]  # 0=unanswered
        src_act.tcp_syns.append(probe_rec)

        probe_key = (src_ip, dst_ip, dst_port)
        self._pending_syn_probes[probe_key] = probe_rec
        self._pending_syn_probes.move_to_end(probe_key)
        if len(self._pending_syn_probes) > 4096:
            self._pending_syn_probes.popitem(last=False)

        max_window = max(
            self._cfg.port_scan_window,
            self._cfg.conn_window,
            self._cfg.recon_window,
        )
        self._prune_deque_left(src_act.tcp_syns, pkt_ts - max_window)

        self._evaluate_tcp_port_scan_and_recon(src_ip, src_act, pkt_ts)
        self._evaluate_excessive_connections(src_ip, src_act, pkt_ts)

    def _record_dns_packet(
        self,
        *,
        pkt: Dict[str, Any],
        pkt_ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        ip_version: int,
    ) -> None:
        domain = str(pkt.get("sni", "")).strip()
        has_qr = "dns_qr" in pkt and pkt.get("dns_qr") is not None
        if has_qr:
            self._dns_response_telemetry_seen = True
            qr = _safe_nonneg_int(pkt.get("dns_qr", 0))
            rcode = _safe_nonneg_int(pkt.get("dns_rcode", 0))
        else:
            qr = 1 if src_port == 53 else 0
            rcode = 0

        if qr == 0 and dst_port == 53 and not _is_multicast_or_broadcast(dst_ip):
            src_act = self._get_or_create_source(src_ip, ip_version)
            self._prune_deque_left(
                src_act.dns_queries, pkt_ts - self._cfg.dns_window
            )
            src_act.dns_queries.append((pkt_ts, domain, dst_ip))
            self._evaluate_dns(src_ip, src_act, pkt_ts)
        elif qr == 1 and has_qr and rcode in _DNS_FAILURE_RCODES:
            # Attribute DNS NXDOMAIN/SERVFAIL failures to the requesting client (dst_ip)
            client_ip = dst_ip
            client_ver = _infer_ip_version(client_ip)
            client_act = self._get_or_create_source(client_ip, client_ver)
            self._prune_deque_left(
                client_act.dns_failures, pkt_ts - self._cfg.dns_window
            )
            client_act.dns_failures.append((pkt_ts, domain, rcode, src_ip))
            self._evaluate_dns(client_ip, client_act, pkt_ts)

    def _observe_udp(
        self,
        *,
        pkt: Dict[str, Any],
        pkt_ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        ip_version: int,
    ) -> None:
        if not src_ip or not dst_ip:
            return

        # Exclude mDNS (5353) from DNS burst & UDP scan rules
        if src_port == 5353 or dst_port == 5353:
            return

        # DNS inspection on port 53
        if dst_port == 53 or src_port == 53:
            self._record_dns_packet(
                pkt=pkt,
                pkt_ts=pkt_ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                ip_version=ip_version,
            )
            return

        # Non-standard UDP destination port scan detection
        if (
            dst_port not in _STANDARD_UDP_PORTS
            and src_port not in _STANDARD_UDP_PORTS
            and dst_port > 0
            and not _is_multicast_or_broadcast(dst_ip)
        ):
            src_act = self._get_or_create_source(src_ip, ip_version)
            self._prune_deque_left(
                src_act.udp_probes, pkt_ts - self._cfg.port_scan_window
            )
            src_act.udp_probes.append((pkt_ts, dst_ip, dst_port))
            self._evaluate_udp_port_scan(src_ip, src_act, pkt_ts)

    def _observe_icmp(
        self,
        *,
        pkt: Dict[str, Any],
        pkt_ts: float,
        src_ip: str,
        dst_ip: str,
        ip_version: int,
        protocol: str,
    ) -> None:
        if not src_ip or _is_multicast_or_broadcast(dst_ip):
            return
        icmp_type = _safe_nonneg_int(pkt.get("icmp_type", 255), default=255)
        is_echo_req = (protocol == "ICMP" and icmp_type == 8) or (
            protocol == "ICMPv6" and icmp_type == 128
        )
        if not is_echo_req:
            return

        src_act = self._get_or_create_source(src_ip, ip_version)
        self._prune_deque_left(src_act.icmp_echoes, pkt_ts - self._cfg.recon_window)
        src_act.icmp_echoes.append((pkt_ts, dst_ip, protocol))

        targets = {d for (_t, d, _p) in src_act.icmp_echoes}
        n_targets = len(targets)
        severity: Optional[str] = None
        if n_targets >= self._cfg.recon_icmp_high_targets:
            severity = "HIGH"
        elif n_targets >= self._cfg.recon_icmp_medium_targets:
            severity = "MEDIUM"
        elif n_targets >= self._cfg.recon_icmp_low_targets:
            severity = "LOW"

        if severity:
            confidence = min(0.92, 0.55 + 0.35 * min(1.0, n_targets / 60.0))
            self._upsert_alert(
                category="NETWORK_RECON",
                src_ip=src_ip,
                ip_version=ip_version,
                scope_key=f"icmp_{protocol.lower()}_sweep",
                severity=severity,
                confidence=confidence,
                title=f"Potential {protocol} Horizontal Host Sweep",
                description=(
                    f"Host contacted {n_targets} distinct destinations via {protocol} Echo Requests "
                    f"within {int(self._cfg.recon_window)}s — suggestive of network reconnaissance."
                ),
                pkt_ts=pkt_ts,
                evidence={
                    "sweep_type": f"{protocol.lower()}_echo",
                    "unique_targets": n_targets,
                    "echo_requests": len(src_act.icmp_echoes),
                    "sample_targets": sorted(targets)[:10],
                    "window_seconds": self._cfg.recon_window,
                },
            )

    def _observe_arp(self, *, pkt: Dict[str, Any], pkt_ts: float) -> None:
        if str(pkt.get("arp_op", "")) != "request":
            return
        sender_ip = str(pkt.get("sender_ip", "")).strip()
        sender_mac = str(pkt.get("sender_mac", "")).strip()
        target_ip = str(pkt.get("target_ip", "")).strip()
        src_key = (
            sender_ip
            if sender_ip and sender_ip != "0.0.0.0"
            else sender_mac
        )
        if not src_key or not target_ip or _is_multicast_or_broadcast(target_ip):
            return
        if target_ip == sender_ip:
            return  # Gratuitous ARP for self

        src_act = self._get_or_create_source(src_key, 4 if "." in src_key else 0)
        self._prune_deque_left(
            src_act.arp_requests, pkt_ts - self._cfg.recon_arp_window
        )
        src_act.arp_requests.append((pkt_ts, target_ip))

        targets = {t for (_ts, t) in src_act.arp_requests}
        n_targets = len(targets)
        severity: Optional[str] = None
        if n_targets >= self._cfg.recon_arp_high_targets:
            severity = "HIGH"
        elif n_targets >= self._cfg.recon_arp_medium_targets:
            severity = "MEDIUM"
        elif n_targets >= self._cfg.recon_arp_low_targets:
            severity = "LOW"

        if severity:
            confidence = min(0.92, 0.58 + 0.34 * min(1.0, n_targets / 80.0))
            self._upsert_alert(
                category="NETWORK_RECON",
                src_ip=src_key,
                ip_version=src_act.ip_version,
                scope_key="arp_subnet_sweep",
                severity=severity,
                confidence=confidence,
                title="Potential ARP Subnet Discovery Sweep",
                description=(
                    f"Source issued ARP requests for {n_targets} distinct IPv4 targets within "
                    f"{int(self._cfg.recon_arp_window)}s — indicative of local subnet discovery."
                ),
                pkt_ts=pkt_ts,
                evidence={
                    "sweep_type": "arp_request",
                    "unique_targets": n_targets,
                    "arp_requests": len(src_act.arp_requests),
                    "sample_targets": sorted(targets)[:10],
                    "window_seconds": self._cfg.recon_arp_window,
                },
            )

    def _evaluate_tcp_port_scan_and_recon(
        self, src_ip: str, src_act: _SourceActivity, pkt_ts: float
    ) -> None:
        # 1. Vertical TCP Port Scan (30s window): group by dst_ip
        scan_cutoff = pkt_ts - self._cfg.port_scan_window
        per_target_ports: Dict[str, set[int]] = {}
        per_target_stats: Dict[str, List[int]] = {}  # [syn, syn_ack, rst]

        for ts, dst_ip, dst_port, outcome in src_act.tcp_syns:
            if ts < scan_cutoff:
                continue
            per_target_ports.setdefault(dst_ip, set()).add(dst_port)
            counters = per_target_stats.setdefault(dst_ip, [0, 0, 0])
            counters[0] += 1
            if outcome == 1:
                counters[1] += 1
            elif outcome == 2:
                counters[2] += 1

        vertical_targets_fired: set[str] = set()
        for dst_ip, ports in per_target_ports.items():
            n_ports = len(ports)
            syn_cnt, syn_ack_cnt, rst_cnt = per_target_stats[dst_ip]
            unanswered_or_rst = max(0, syn_cnt - syn_ack_cnt)
            unanswered_ratio = (
                unanswered_or_rst / syn_cnt if syn_cnt > 0 else 0.0
            )

            severity: Optional[str] = None
            if n_ports >= self._cfg.port_scan_critical_ports:
                severity = "CRITICAL"
            elif n_ports >= self._cfg.port_scan_high_ports:
                severity = "HIGH"
            elif n_ports >= self._cfg.port_scan_medium_ports:
                severity = "MEDIUM"
            elif (
                n_ports >= self._cfg.port_scan_low_ports
                and unanswered_ratio >= self._cfg.port_scan_low_unanswered_ratio
            ):
                severity = "LOW"

            if severity:
                vertical_targets_fired.add(dst_ip)
                confidence = min(
                    0.96,
                    0.50 + 0.25 * min(1.0, n_ports / 60.0) + 0.21 * unanswered_ratio,
                )
                self._upsert_alert(
                    category="PORT_SCAN",
                    src_ip=src_ip,
                    ip_version=src_act.ip_version,
                    scope_key=f"tcp:{dst_ip}",
                    severity=severity,
                    confidence=confidence,
                    title="Potential TCP Vertical Port Scan",
                    description=(
                        f"Initiator sent TCP SYN probes to {n_ports} distinct destination ports on "
                        f"{dst_ip} within {int(self._cfg.port_scan_window)}s (unconfirmed heuristic)."
                    ),
                    pkt_ts=pkt_ts,
                    evidence={
                        "transport": "TCP",
                        "target_ip": dst_ip,
                        "distinct_ports": n_ports,
                        "sample_ports": sorted(ports)[:15],
                        "syn_count": syn_cnt,
                        "syn_ack_count": syn_ack_cnt,
                        "rst_count": rst_cnt,
                        "unanswered_ratio": round(unanswered_ratio, 3),
                        "window_seconds": self._cfg.port_scan_window,
                    },
                )

        # 2. Horizontal TCP Reconnaissance Sweep (60s window): many targets, few ports
        recon_cutoff = pkt_ts - self._cfg.recon_window
        sweep_targets: set[str] = set()
        sweep_ports: set[int] = set()
        sweep_syns = 0
        sweep_syn_acks = 0
        sweep_rsts = 0
        for ts, dst_ip, dst_port, outcome in src_act.tcp_syns:
            if ts < recon_cutoff or dst_ip in vertical_targets_fired:
                continue
            sweep_targets.add(dst_ip)
            sweep_ports.add(dst_port)
            sweep_syns += 1
            if outcome == 1:
                sweep_syn_acks += 1
            elif outcome == 2:
                sweep_rsts += 1

        n_hosts = len(sweep_targets)
        # Keep horizontal sweep cleanly separated from multi-port single-host scans
        if n_hosts >= self._cfg.recon_tcp_medium_targets and len(sweep_ports) <= max(
            5, n_hosts // 2
        ):
            severity = "MEDIUM"
            if n_hosts >= self._cfg.recon_tcp_critical_targets:
                severity = "CRITICAL"
            elif n_hosts >= self._cfg.recon_tcp_high_targets:
                severity = "HIGH"

            unanswered_ratio = (
                max(0, sweep_syns - sweep_syn_acks) / sweep_syns
                if sweep_syns > 0
                else 0.0
            )
            confidence = min(
                0.95, 0.55 + 0.25 * min(1.0, n_hosts / 40.0) + 0.15 * unanswered_ratio
            )
            self._upsert_alert(
                category="NETWORK_RECON",
                src_ip=src_ip,
                ip_version=src_act.ip_version,
                scope_key="tcp_horizontal_sweep",
                severity=severity,
                confidence=confidence,
                title="Potential TCP Horizontal Host Sweep",
                description=(
                    f"Initiator sent TCP SYN probes to {n_hosts} distinct destination IPs across "
                    f"{len(sweep_ports)} port(s) within {int(self._cfg.recon_window)}s."
                ),
                pkt_ts=pkt_ts,
                evidence={
                    "sweep_type": "tcp_syn",
                    "unique_targets": n_hosts,
                    "distinct_ports": len(sweep_ports),
                    "probed_ports": sorted(sweep_ports)[:15],
                    "sample_targets": sorted(sweep_targets)[:10],
                    "syn_count": sweep_syns,
                    "syn_ack_count": sweep_syn_acks,
                    "rst_count": sweep_rsts,
                    "window_seconds": self._cfg.recon_window,
                },
            )

    def _evaluate_udp_port_scan(
        self, src_ip: str, src_act: _SourceActivity, pkt_ts: float
    ) -> None:
        cutoff = pkt_ts - self._cfg.port_scan_window
        per_target_ports: Dict[str, set[int]] = {}
        per_target_pkts: Dict[str, int] = {}
        for ts, dst_ip, dst_port in src_act.udp_probes:
            if ts < cutoff:
                continue
            per_target_ports.setdefault(dst_ip, set()).add(dst_port)
            per_target_pkts[dst_ip] = per_target_pkts.get(dst_ip, 0) + 1

        for dst_ip, ports in per_target_ports.items():
            n_ports = len(ports)
            if n_ports >= self._cfg.port_scan_udp_medium_ports:
                severity = "HIGH" if n_ports >= self._cfg.port_scan_high_ports else "MEDIUM"
                confidence = min(0.88, 0.55 + 0.30 * min(1.0, n_ports / 60.0))
                self._upsert_alert(
                    category="PORT_SCAN",
                    src_ip=src_ip,
                    ip_version=src_act.ip_version,
                    scope_key=f"udp:{dst_ip}",
                    severity=severity,
                    confidence=confidence,
                    title="Potential UDP Non-Standard Port Scan",
                    description=(
                        f"Host probed {n_ports} distinct non-standard UDP ports on {dst_ip} "
                        f"within {int(self._cfg.port_scan_window)}s (passive observation)."
                    ),
                    pkt_ts=pkt_ts,
                    evidence={
                        "transport": "UDP",
                        "target_ip": dst_ip,
                        "distinct_ports": n_ports,
                        "sample_ports": sorted(ports)[:15],
                        "udp_probes": per_target_pkts[dst_ip],
                        "window_seconds": self._cfg.port_scan_window,
                    },
                )

    def _evaluate_excessive_connections(
        self, src_ip: str, src_act: _SourceActivity, pkt_ts: float
    ) -> None:
        cutoff = pkt_ts - self._cfg.conn_window
        attempts = 0
        syn_ack_cnt = 0
        rst_cnt = 0
        targets: set[str] = set()
        ports: set[int] = set()

        for ts, dst_ip, dst_port, outcome in src_act.tcp_syns:
            if ts < cutoff:
                continue
            attempts += 1
            targets.add(dst_ip)
            ports.add(dst_port)
            if outcome == 1:
                syn_ack_cnt += 1
            elif outcome == 2:
                rst_cnt += 1

        unanswered = max(0, attempts - syn_ack_cnt)
        unanswered_ratio = unanswered / attempts if attempts > 0 else 0.0

        severity: Optional[str] = None
        if attempts >= self._cfg.conn_critical_attempts:
            severity = "CRITICAL"
        elif attempts >= self._cfg.conn_high_attempts:
            severity = "HIGH"
        elif attempts >= self._cfg.conn_medium_attempts or (
            attempts >= self._cfg.conn_medium_unanswered_attempts
            and unanswered_ratio >= self._cfg.conn_medium_unanswered_ratio
        ):
            severity = "MEDIUM"
        elif (
            attempts >= self._cfg.conn_low_attempts
            and unanswered_ratio >= self._cfg.conn_low_unanswered_ratio
        ):
            severity = "LOW"

        if severity:
            confidence = min(
                0.95,
                0.48 + 0.27 * min(1.0, attempts / 250.0) + 0.20 * unanswered_ratio,
            )
            self._upsert_alert(
                category="EXCESSIVE_CONNECTIONS",
                src_ip=src_ip,
                ip_version=src_act.ip_version,
                scope_key="tcp_syn_burst",
                severity=severity,
                confidence=confidence,
                title="Excessive Connection Attempt Rate",
                description=(
                    f"Host initiated {attempts} TCP SYN attempts across {len(targets)} target(s) "
                    f"in {int(self._cfg.conn_window)}s (unanswered/RST ratio {unanswered_ratio:.2f})."
                ),
                pkt_ts=pkt_ts,
                evidence={
                    "connection_attempts": attempts,
                    "distinct_targets": len(targets),
                    "distinct_ports": len(ports),
                    "syn_ack_count": syn_ack_cnt,
                    "rst_count": rst_cnt,
                    "unanswered_ratio": round(unanswered_ratio, 3),
                    "sample_targets": sorted(targets)[:10],
                    "window_seconds": self._cfg.conn_window,
                },
            )

    def _evaluate_dns(
        self, src_ip: str, src_act: _SourceActivity, pkt_ts: float
    ) -> None:
        cutoff = pkt_ts - self._cfg.dns_window
        query_count = 0
        dedup_domains: set[str] = set()
        resolvers: set[str] = set()
        last_seen_domain_ts: Dict[str, float] = {}
        dedup_query_events = 0

        for ts, domain, resolver_ip in src_act.dns_queries:
            if ts < cutoff:
                continue
            query_count += 1
            if resolver_ip:
                resolvers.add(resolver_ip)
            if domain:
                prev = last_seen_domain_ts.get(domain)
                if prev is None or (ts - prev) > 1.0:
                    dedup_domains.add(domain)
                    dedup_query_events += 1
                    last_seen_domain_ts[domain] = ts

        nxdomain_count = 0
        servfail_count = 0
        failed_domains: set[str] = set()
        for ts, domain, rcode, resolver_ip in src_act.dns_failures:
            if ts < cutoff:
                continue
            if rcode == 3:
                nxdomain_count += 1
            elif rcode == 2:
                servfail_count += 1
            if domain:
                failed_domains.add(domain)
            if resolver_ip:
                resolvers.add(resolver_ip)

        failure_count = nxdomain_count + servfail_count
        unique_domains = len(dedup_domains)

        severity: Optional[str] = None
        reasons: List[str] = []

        if (
            query_count >= self._cfg.dns_high_queries
            or unique_domains >= self._cfg.dns_high_domains
            or failure_count >= self._cfg.dns_high_failures
        ):
            severity = "HIGH"
        elif (
            query_count >= self._cfg.dns_medium_queries
            or unique_domains >= self._cfg.dns_medium_domains
            or failure_count >= self._cfg.dns_medium_failures
        ):
            severity = "MEDIUM"
        elif (
            query_count >= self._cfg.dns_low_queries
            or unique_domains >= self._cfg.dns_low_domains
            or failure_count >= self._cfg.dns_low_failures
        ):
            severity = "LOW"

        if not severity:
            return

        if query_count >= self._cfg.dns_low_queries:
            reasons.append(f"{query_count} queries")
        if unique_domains >= self._cfg.dns_low_domains:
            reasons.append(f"{unique_domains} unique domains")
        if nxdomain_count > 0 and failure_count >= self._cfg.dns_low_failures:
            reasons.append(f"{nxdomain_count} NXDOMAIN")
        if servfail_count > 0 and failure_count >= self._cfg.dns_low_failures:
            reasons.append(f"{servfail_count} SERVFAIL")

        if failure_count >= self._cfg.dns_low_failures and nxdomain_count >= servfail_count:
            title = "Elevated DNS Failure / NXDOMAIN Rate"
        elif failure_count >= self._cfg.dns_low_failures:
            title = "Elevated DNS SERVFAIL Response Rate"
        else:
            title = "Suspicious DNS Query Burst"

        confidence = min(
            0.88,
            0.45
            + 0.22 * min(1.0, max(query_count / 250.0, unique_domains / 120.0))
            + 0.21 * min(1.0, failure_count / 45.0),
        )
        self._upsert_alert(
            category="SUSPICIOUS_DNS",
            src_ip=src_ip,
            ip_version=src_act.ip_version,
            scope_key="dns_activity",
            severity=severity,
            confidence=confidence,
            title=title,
            description=(
                f"Elevated DNS behaviour observed ({', '.join(reasons)}) within "
                f"{int(self._cfg.dns_window)}s — passive heuristic indicator (not confirmed DGA/tunneling)."
            ),
            pkt_ts=pkt_ts,
            evidence={
                "dns_queries": query_count,
                "deduplicated_lookups": dedup_query_events,
                "unique_domains": unique_domains,
                "nxdomain_count": nxdomain_count,
                "servfail_count": servfail_count,
                "failed_responses": failure_count,
                "sample_domains": sorted(dedup_domains | failed_domains)[:10],
                "resolver_ips": sorted(resolvers)[:5],
                "response_telemetry_available": self._dns_response_telemetry_seen,
                "window_seconds": self._cfg.dns_window,
            },
        )

    def _evict_alert_if_full(self) -> None:
        if len(self._alerts) < max(1, self._cfg.max_alerts):
            return
        # Prefer evicting the oldest resolved alert before evicting any active alert
        for key, alert in self._alerts.items():
            if alert["status"] == "resolved":
                del self._alerts[key]
                return
        self._alerts.popitem(last=False)

    @staticmethod
    def _append_alert_history(
        alert: Dict[str, Any],
        *,
        event_type: str,
        ts: float,
        ts_iso: str,
        summary: str,
        severity: str,
        hit_count: int,
    ) -> None:
        history: List[Dict[str, Any]] = alert.setdefault("history", [])
        entry = {
            "event_type": event_type,
            "timestamp": ts_iso,
            "ts": ts,
            "severity": severity,
            "hit_count": hit_count,
            "summary": summary,
        }
        if len(history) < _MAX_ALERT_HISTORY_EVENTS:
            history.append(entry)
            return
        # Preserve first_detected milestone and evict the oldest intermediate entry
        if len(history) > 1:
            del history[1]
        history.append(entry)

    def _upsert_alert(
        self,
        *,
        category: str,
        src_ip: str,
        ip_version: int,
        scope_key: str,
        severity: str,
        confidence: float,
        title: str,
        description: str,
        pkt_ts: float,
        evidence: Dict[str, Any],
    ) -> None:
        dedup_key = (category, src_ip, scope_key)
        existing = self._alerts.get(dedup_key)
        ts_iso = _iso_from_ts(pkt_ts)
        rounded_conf = round(confidence, 2)

        if existing is not None and existing["status"] == "active":
            prev_severity = existing["severity"]
            existing["last_seen"] = ts_iso
            existing["last_seen_ts"] = max(existing["last_seen_ts"], pkt_ts)
            existing["hit_count"] += 1
            escalated = False
            if _SEVERITY_ORDER[severity] > _SEVERITY_ORDER[prev_severity]:
                escalated = True
                existing["severity"] = severity
                existing["title"] = title
            elif _SEVERITY_ORDER[severity] == _SEVERITY_ORDER[prev_severity]:
                existing["title"] = title
            existing["confidence"] = max(existing["confidence"], rounded_conf)
            existing["description"] = description
            existing["evidence"] = evidence

            if escalated:
                self._append_alert_history(
                    existing,
                    event_type="severity_escalated",
                    ts=pkt_ts,
                    ts_iso=ts_iso,
                    summary=(
                        f"Severity escalated from {prev_severity} to {severity} "
                        f"at hit #{existing['hit_count']}."
                    ),
                    severity=existing["severity"],
                    hit_count=existing["hit_count"],
                )
            elif existing["hit_count"] in _UPDATE_MILESTONE_HITS:
                self._append_alert_history(
                    existing,
                    event_type="alert_updated",
                    ts=pkt_ts,
                    ts_iso=ts_iso,
                    summary=(
                        f"Matching activity continued (hit #{existing['hit_count']}, "
                        f"severity {existing['severity']})."
                    ),
                    severity=existing["severity"],
                    hit_count=existing["hit_count"],
                )
            self._alerts.move_to_end(dedup_key)
            return

        # Either new alert key or previously RESOLVED alert re-occurring
        if existing is not None:
            del self._alerts[dedup_key]
        else:
            self._evict_alert_if_full()

        self._alert_seq += 1
        alert_record = {
            "id": f"THR-{self._alert_seq:04d}",
            "category": category,
            "severity": severity,
            "status": "active",
            "confidence": rounded_conf,
            "src_ip": src_ip,
            "ip_version": ip_version,
            "target_scope": scope_key,
            "title": title,
            "description": description,
            "hit_count": 1,
            "first_seen": ts_iso,
            "last_seen": ts_iso,
            "resolved_at": None,
            "first_seen_ts": pkt_ts,
            "last_seen_ts": pkt_ts,
            "resolved_at_ts": None,
            "evidence": evidence,
            "history": [],
        }
        self._append_alert_history(
            alert_record,
            event_type="alert_detected",
            ts=pkt_ts,
            ts_iso=ts_iso,
            summary=f"Initial {severity} detection: {title}.",
            severity=severity,
            hit_count=1,
        )
        self._alerts[dedup_key] = alert_record

    def get_thresholds_dict(self) -> Dict[str, Any]:
        c = self._cfg
        return {
            "port_scan": {
                "window_seconds": c.port_scan_window,
                "tcp_low_ports": c.port_scan_low_ports,
                "tcp_low_unanswered_ratio": c.port_scan_low_unanswered_ratio,
                "tcp_medium_ports": c.port_scan_medium_ports,
                "tcp_high_ports": c.port_scan_high_ports,
                "tcp_critical_ports": c.port_scan_critical_ports,
                "udp_medium_ports": c.port_scan_udp_medium_ports,
            },
            "excessive_connections": {
                "window_seconds": c.conn_window,
                "low_attempts": c.conn_low_attempts,
                "low_unanswered_ratio": c.conn_low_unanswered_ratio,
                "medium_attempts": c.conn_medium_attempts,
                "medium_unanswered_attempts": c.conn_medium_unanswered_attempts,
                "medium_unanswered_ratio": c.conn_medium_unanswered_ratio,
                "high_attempts": c.conn_high_attempts,
                "critical_attempts": c.conn_critical_attempts,
            },
            "suspicious_dns": {
                "window_seconds": c.dns_window,
                "low_queries": c.dns_low_queries,
                "medium_queries": c.dns_medium_queries,
                "high_queries": c.dns_high_queries,
                "low_domains": c.dns_low_domains,
                "medium_domains": c.dns_medium_domains,
                "high_domains": c.dns_high_domains,
                "low_failures": c.dns_low_failures,
                "medium_failures": c.dns_medium_failures,
                "high_failures": c.dns_high_failures,
            },
            "network_recon": {
                "tcp_icmp_window_seconds": c.recon_window,
                "arp_window_seconds": c.recon_arp_window,
                "tcp_medium_targets": c.recon_tcp_medium_targets,
                "tcp_high_targets": c.recon_tcp_high_targets,
                "tcp_critical_targets": c.recon_tcp_critical_targets,
                "icmp_low_targets": c.recon_icmp_low_targets,
                "icmp_medium_targets": c.recon_icmp_medium_targets,
                "icmp_high_targets": c.recon_icmp_high_targets,
                "arp_low_targets": c.recon_arp_low_targets,
                "arp_medium_targets": c.recon_arp_medium_targets,
                "arp_high_targets": c.recon_arp_high_targets,
            },
            "lifecycle": {
                "resolve_timeout_seconds": c.resolve_timeout_seconds,
                "max_tracked_sources": c.max_sources,
                "max_retained_alerts": c.max_alerts,
            },
        }

    def get_summary(self, *, status: Dict[str, Any]) -> Dict[str, Any]:
        self.resolve_stale_alerts()
        by_severity = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        by_category = {cat: 0 for cat in sorted(VALID_THREAT_CATEGORIES)}
        active_total = 0
        resolved_total = 0

        for alert in self._alerts.values():
            if alert["status"] == "active":
                active_total += 1
                by_severity[alert["severity"]] += 1
                by_category[alert["category"]] += 1
            else:
                resolved_total += 1

        return {
            "status": status,
            "mode": "passive",
            "active_alerts": active_total,
            "resolved_alerts": resolved_total,
            "total_retained_alerts": len(self._alerts),
            "by_severity": by_severity,
            "by_category": by_category,
            "tracked_sources": len(self._sources),
            "max_tracked_sources": self._cfg.max_sources,
            "max_retained_alerts": self._cfg.max_alerts,
            "dns_response_telemetry_available": self._dns_response_telemetry_seen,
            "thresholds": self.get_thresholds_dict(),
        }

    def get_alerts(
        self,
        *,
        limit: int = 100,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        self.resolve_stale_alerts()
        total_retained = len(self._alerts)

        status_f = (status or "all").strip().lower()
        sev_f = (severity or "ALL").strip().upper()
        cat_f = (category or "ALL").strip().upper()
        q = search.strip().lower() if search and search.strip() else None

        items: List[Dict[str, Any]] = []
        for alert in reversed(self._alerts.values()):
            if status_f != "all" and alert["status"] != status_f:
                continue
            if sev_f != "ALL" and alert["severity"] != sev_f:
                continue
            if cat_f != "ALL" and alert["category"] != cat_f:
                continue
            if q:
                ev_str = " ".join(
                    [
                        str(alert.get("src_ip", "")),
                        str(alert.get("target_scope", "")),
                        str(alert.get("title", "")),
                        str(alert.get("description", "")),
                        " ".join(str(x) for x in alert["evidence"].get("sample_domains", [])),
                        " ".join(str(x) for x in alert["evidence"].get("sample_targets", [])),
                        str(alert["evidence"].get("target_ip", "")),
                    ]
                ).lower()
                if q not in ev_str:
                    continue

            public_alert = {
                k: v
                for k, v in alert.items()
                if k not in ("first_seen_ts", "last_seen_ts", "resolved_at_ts", "history")
            }
            items.append(public_alert)

        # Group active alerts ahead of resolved alerts, ordered newest first within each group
        active_items = [a for a in items if a["status"] == "active"]
        resolved_items = [a for a in items if a["status"] == "resolved"]
        active_items.sort(key=lambda a: a["last_seen"], reverse=True)
        resolved_items.sort(key=lambda a: a["last_seen"], reverse=True)
        ordered = (active_items + resolved_items)[:limit]

        return {
            "count": len(ordered),
            "total_retained": total_retained,
            "alerts": ordered,
        }

    def get_alert_by_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Return a deep-enough safe copy of a retained alert, including recorded lifecycle history."""
        self.resolve_stale_alerts()
        needle = alert_id.strip().upper()
        for alert in self._alerts.values():
            if alert["id"] == needle:
                return {
                    **{
                        k: v
                        for k, v in alert.items()
                        if k
                        not in (
                            "first_seen_ts",
                            "last_seen_ts",
                            "resolved_at_ts",
                            "history",
                            "evidence",
                        )
                    },
                    "evidence": dict(alert["evidence"]),
                    "history": [dict(h) for h in alert.get("history", [])],
                }
        return None

    def get_rules(self) -> Dict[str, Any]:
        return {
            "mode": "passive",
            "dns_response_telemetry_available": self._dns_response_telemetry_seen,
            "windows": {
                "port_scan_seconds": self._cfg.port_scan_window,
                "excessive_connections_seconds": self._cfg.conn_window,
                "suspicious_dns_seconds": self._cfg.dns_window,
                "network_recon_tcp_icmp_seconds": self._cfg.recon_window,
                "network_recon_arp_seconds": self._cfg.recon_arp_window,
                "resolve_timeout_seconds": self._cfg.resolve_timeout_seconds,
            },
            "thresholds": self.get_thresholds_dict(),
            "rules": [
                {
                    "category": "PORT_SCAN",
                    "name": "Port Scanning Detection",
                    "description": "Detects TCP SYN probes (without ACK) and non-standard UDP probes targeting many distinct ports on a host.",
                    "supports_ipv4": True,
                    "supports_ipv6": True,
                },
                {
                    "category": "EXCESSIVE_CONNECTIONS",
                    "name": "Excessive Connection Attempts",
                    "description": "Detects elevated TCP SYN connection initiation rates per source IP, weighted by unanswered/RST responses.",
                    "supports_ipv4": True,
                    "supports_ipv6": True,
                },
                {
                    "category": "SUSPICIOUS_DNS",
                    "name": "Suspicious DNS Behaviour",
                    "description": "Detects DNS query bursts, unique domain bursts (1s A/AAAA deduplicated), and NXDOMAIN/SERVFAIL failure bursts while excluding mDNS (5353).",
                    "supports_ipv4": True,
                    "supports_ipv6": True,
                },
                {
                    "category": "NETWORK_RECON",
                    "name": "Network Reconnaissance",
                    "description": "Detects horizontal host sweeps across TCP SYN, ICMP/ICMPv6 Echo Requests, and ARP requests while excluding broadcast/multicast.",
                    "supports_ipv4": True,
                    "supports_ipv6": True,
                },
            ],
            "limitations": [
                "Passive heuristic detection indicates suspicious patterns rather than confirmed compromise and does not block traffic.",
                "Fixed default thresholds may trigger on legitimate high-concurrency tools or network scanners running on the host.",
                "Alerts and sliding windows are held strictly in bounded memory and reset on backend restart or new capture start.",
            ],
        }
