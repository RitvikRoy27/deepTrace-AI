from __future__ import annotations

import csv
import io
import ipaddress
import math
from collections import OrderedDict, deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple

from app.services.threat_detector import ThreatThresholds

VALID_DISPOSITIONS = (
    "Under Investigation",
    "Benign Activity",
    "Suspicious Activity",
    "Escalated",
)
VALID_DISPOSITION_SET = frozenset(VALID_DISPOSITIONS)
DEFAULT_DISPOSITION = "Unreviewed"

VOLATILE_WORKSPACE_NOTICE = (
    "Analyst notes and dispositions are stored in bounded in-memory state only "
    "and will reset when the backend restarts or a new capture session starts."
)
HEURISTIC_EXPORT_DISCLAIMER = (
    "Passive heuristic detection evidence only. Alerts and correlated IP/domain "
    "records do not constitute proof of compromise or causal attribution. "
    "Raw packet payloads are never stored or exported. Retained telemetry is "
    "subject to bounded in-memory ring/LRU eviction limits."
)

_DNS_RCODE_LABELS = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def _normalize_ip(value: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        return ""
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return cleaned.lower()


def _parse_iso_epoch(iso_str: Optional[str]) -> Optional[float]:
    if not iso_str or not isinstance(iso_str, str):
        return None
    cleaned = iso_str.strip()
    if not cleaned:
        return None
    try:
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts = dt.timestamp()
        return ts if math.isfinite(ts) else None
    except ValueError:
        return None


def _safe_csv_cell(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "@", "\t", "\r"):
        return "'" + text
    return text


def _extract_alert_targets(alert: Dict[str, Any]) -> Dict[str, Any]:
    ev = alert.get("evidence") or {}
    target_ips: List[str] = []
    seen_ips: set[str] = set()

    for raw_ip in [ev.get("target_ip"), *(ev.get("sample_targets") or [])]:
        if raw_ip:
            norm = _normalize_ip(str(raw_ip))
            if norm and norm not in seen_ips:
                seen_ips.add(norm)
                target_ips.append(str(raw_ip).strip())

    ports: List[int] = []
    seen_ports: set[int] = set()
    for raw_port in [*(ev.get("sample_ports") or []), *(ev.get("probed_ports") or [])]:
        try:
            port_val = int(raw_port)
        except (TypeError, ValueError):
            continue
        if port_val > 0 and port_val not in seen_ports:
            seen_ports.add(port_val)
            ports.append(port_val)

    domains: List[str] = []
    seen_domains: set[str] = set()
    for raw_dom in ev.get("sample_domains") or []:
        dom = str(raw_dom or "").strip()
        if dom and dom.lower() not in seen_domains:
            seen_domains.add(dom.lower())
            domains.append(dom)

    resolvers = [
        str(ip).strip()
        for ip in (ev.get("resolver_ips") or [])
        if str(ip or "").strip()
    ]

    return {
        "target_ips": target_ips,
        "normalized_target_ips": seen_ips,
        "ports": sorted(ports),
        "domains": domains,
        "normalized_domains": seen_domains,
        "resolver_ips": resolvers,
        "normalized_resolvers": {_normalize_ip(ip) for ip in resolvers},
    }


def _build_alert_explanation(
    alert: Dict[str, Any], cfg: ThreatThresholds
) -> Dict[str, Any]:
    """Explain exact rule, configured threshold, observed metric, and heuristic rationale."""
    category = str(alert.get("category", ""))
    severity = str(alert.get("severity", "LOW"))
    scope = str(alert.get("target_scope", ""))
    ev = alert.get("evidence") or {}

    if category == "PORT_SCAN":
        transport = str(ev.get("transport", "TCP")).upper()
        distinct_ports = int(ev.get("distinct_ports", 0) or 0)
        window = int(ev.get("window_seconds", cfg.port_scan_window) or cfg.port_scan_window)
        if transport == "UDP":
            threshold_map = {
                "window_seconds": cfg.port_scan_window,
                "medium_distinct_ports": cfg.port_scan_udp_medium_ports,
                "high_distinct_ports": cfg.port_scan_high_ports,
            }
            threshold_text = (
                f"UDP non-standard port scan rule ({severity}): "
                f">= {cfg.port_scan_high_ports if severity == 'HIGH' else cfg.port_scan_udp_medium_ports} "
                f"distinct non-standard UDP ports within {window}s."
            )
            why = (
                f"Source host {alert['src_ip']} sent UDP datagrams to {distinct_ports} distinct "
                f"non-standard destination ports on {ev.get('target_ip', 'target')} within {window}s."
            )
        else:
            syn_cnt = int(ev.get("syn_count", 0) or 0)
            syn_ack = int(ev.get("syn_ack_count", 0) or 0)
            rst_cnt = int(ev.get("rst_count", 0) or 0)
            ratio = float(ev.get("unanswered_ratio", 0.0) or 0.0)
            threshold_map = {
                "window_seconds": cfg.port_scan_window,
                "low_ports": cfg.port_scan_low_ports,
                "low_unanswered_ratio": cfg.port_scan_low_unanswered_ratio,
                "medium_ports": cfg.port_scan_medium_ports,
                "high_ports": cfg.port_scan_high_ports,
                "critical_ports": cfg.port_scan_critical_ports,
            }
            sev_ports = {
                "LOW": cfg.port_scan_low_ports,
                "MEDIUM": cfg.port_scan_medium_ports,
                "HIGH": cfg.port_scan_high_ports,
                "CRITICAL": cfg.port_scan_critical_ports,
            }.get(severity, cfg.port_scan_low_ports)
            threshold_text = (
                f"TCP vertical port scan rule ({severity}): >= {sev_ports} distinct destination ports "
                f"within {window}s"
                + (
                    f" with unanswered/RST ratio >= {cfg.port_scan_low_unanswered_ratio}"
                    if severity == "LOW"
                    else ""
                )
                + "."
            )
            why = (
                f"Source host {alert['src_ip']} initiated {syn_cnt} TCP SYN probes (without ACK) across "
                f"{distinct_ports} distinct ports on {ev.get('target_ip', 'target')} in {window}s; "
                f"{syn_ack} answered with SYN-ACK, {rst_cnt} returned RST ({ratio * 100:.1f}% unanswered/RST)."
            )
        return {
            "rule_id": "RULE_PORT_SCAN",
            "rule_name": "Port Scanning Detection",
            "window_seconds": window,
            "configured_thresholds": threshold_map,
            "triggered_threshold": threshold_text,
            "observed_metric": f"{distinct_ports} distinct destination ports",
            "why_triggered": why,
            "non_authoritative_note": "Passive heuristic indicator; verify whether legitimate service discovery or scanner tooling ran from this host.",
        }

    if category == "EXCESSIVE_CONNECTIONS":
        attempts = int(ev.get("connection_attempts", 0) or 0)
        targets = int(ev.get("distinct_targets", 0) or 0)
        ratio = float(ev.get("unanswered_ratio", 0.0) or 0.0)
        window = int(ev.get("window_seconds", cfg.conn_window) or cfg.conn_window)
        threshold_map = {
            "window_seconds": cfg.conn_window,
            "low_attempts": cfg.conn_low_attempts,
            "low_unanswered_ratio": cfg.conn_low_unanswered_ratio,
            "medium_attempts": cfg.conn_medium_attempts,
            "medium_unanswered_attempts": cfg.conn_medium_unanswered_attempts,
            "medium_unanswered_ratio": cfg.conn_medium_unanswered_ratio,
            "high_attempts": cfg.conn_high_attempts,
            "critical_attempts": cfg.conn_critical_attempts,
        }
        threshold_text = (
            f"Excessive connection rule ({severity}): "
            + {
                "LOW": f">= {cfg.conn_low_attempts} SYN attempts with unanswered ratio >= {cfg.conn_low_unanswered_ratio}",
                "MEDIUM": f">= {cfg.conn_medium_attempts} SYN attempts or >= {cfg.conn_medium_unanswered_attempts} with unanswered ratio >= {cfg.conn_medium_unanswered_ratio}",
                "HIGH": f">= {cfg.conn_high_attempts} SYN attempts",
                "CRITICAL": f">= {cfg.conn_critical_attempts} SYN attempts",
            }.get(severity, f">= {cfg.conn_low_attempts} SYN attempts")
            + f" within {window}s."
        )
        why = (
            f"Source {alert['src_ip']} sent {attempts} TCP SYN attempts toward {targets} destination IP(s) "
            f"over {window}s, with an unanswered/RST ratio of {ratio * 100:.1f}%."
        )
        return {
            "rule_id": "RULE_EXCESSIVE_CONNECTIONS",
            "rule_name": "Excessive Connection Attempts",
            "window_seconds": window,
            "configured_thresholds": threshold_map,
            "triggered_threshold": threshold_text,
            "observed_metric": f"{attempts} SYN attempts ({ratio * 100:.1f}% unanswered/RST)",
            "why_triggered": why,
            "non_authoritative_note": "High concurrency (e.g., browsers, package managers, or health checks) can also elevate SYN counts.",
        }

    if category == "SUSPICIOUS_DNS":
        queries = int(ev.get("dns_queries", 0) or 0)
        uniq_dom = int(ev.get("unique_domains", 0) or 0)
        failures = int(ev.get("failed_responses", 0) or 0)
        nx = int(ev.get("nxdomain_count", 0) or 0)
        sf = int(ev.get("servfail_count", 0) or 0)
        window = int(ev.get("window_seconds", cfg.dns_window) or cfg.dns_window)
        threshold_map = {
            "window_seconds": cfg.dns_window,
            "low_queries": cfg.dns_low_queries,
            "medium_queries": cfg.dns_medium_queries,
            "high_queries": cfg.dns_high_queries,
            "low_domains": cfg.dns_low_domains,
            "medium_domains": cfg.dns_medium_domains,
            "high_domains": cfg.dns_high_domains,
            "low_failures": cfg.dns_low_failures,
            "medium_failures": cfg.dns_medium_failures,
            "high_failures": cfg.dns_high_failures,
        }
        threshold_text = (
            f"Suspicious DNS rule ({severity}): within {window}s, queries >= "
            f"{getattr(cfg, f'dns_{severity.lower()}_queries', cfg.dns_low_queries)}, "
            f"deduped unique domains >= {getattr(cfg, f'dns_{severity.lower()}_domains', cfg.dns_low_domains)}, "
            f"or NXDOMAIN/SERVFAIL >= {getattr(cfg, f'dns_{severity.lower()}_failures', cfg.dns_low_failures)} (mDNS port 5353 excluded)."
        )
        why = (
            f"Host {alert['src_ip']} generated {queries} DNS queries across {uniq_dom} deduplicated unique domain(s) "
            f"and {failures} failed responses (NXDOMAIN={nx}, SERVFAIL={sf}) within {window}s."
        )
        return {
            "rule_id": "RULE_SUSPICIOUS_DNS",
            "rule_name": "Suspicious DNS Behaviour",
            "window_seconds": window,
            "configured_thresholds": threshold_map,
            "triggered_threshold": threshold_text,
            "observed_metric": f"{queries} queries, {uniq_dom} unique domains, {failures} failures",
            "why_triggered": why,
            "non_authoritative_note": "Volume and failure bursts are heuristic signals and are not proof of DGA or DNS tunneling.",
        }

    # NETWORK_RECON
    sweep_type = str(ev.get("sweep_type", scope))
    targets = int(ev.get("unique_targets", 0) or 0)
    window = int(
        ev.get(
            "window_seconds",
            cfg.recon_arp_window if "arp" in sweep_type else cfg.recon_window,
        )
        or cfg.recon_window
    )
    if "arp" in sweep_type:
        threshold_map = {
            "window_seconds": cfg.recon_arp_window,
            "low_targets": cfg.recon_arp_low_targets,
            "medium_targets": cfg.recon_arp_medium_targets,
            "high_targets": cfg.recon_arp_high_targets,
        }
        mode_label = "ARP subnet sweep"
    elif "icmp" in sweep_type:
        threshold_map = {
            "window_seconds": cfg.recon_window,
            "low_targets": cfg.recon_icmp_low_targets,
            "medium_targets": cfg.recon_icmp_medium_targets,
            "high_targets": cfg.recon_icmp_high_targets,
        }
        mode_label = "ICMP/ICMPv6 echo sweep"
    else:
        threshold_map = {
            "window_seconds": cfg.recon_window,
            "medium_targets": cfg.recon_tcp_medium_targets,
            "high_targets": cfg.recon_tcp_high_targets,
            "critical_targets": cfg.recon_tcp_critical_targets,
        }
        mode_label = "TCP SYN horizontal sweep"

    return {
        "rule_id": "RULE_NETWORK_RECON",
        "rule_name": "Network Reconnaissance",
        "window_seconds": window,
        "configured_thresholds": threshold_map,
        "triggered_threshold": f"{mode_label} rule ({severity}) crossed for {targets} distinct unicast targets within {window}s.",
        "observed_metric": f"{targets} distinct target hosts ({mode_label})",
        "why_triggered": (
            f"Source {alert['src_ip']} contacted {targets} distinct non-broadcast/non-multicast destinations via "
            f"{mode_label} within {window}s."
        ),
        "non_authoritative_note": "Host sweeps may reflect monitoring, discovery utilities, or actual reconnaissance; validate the source host.",
    }


class ThreatInvestigator:
    """Bounded in-memory alert investigation, flow/DNS/protocol correlation, timeline, and export."""

    def __init__(
        self,
        *,
        max_workspaces: int = 200,
        max_notes_per_alert: int = 50,
        max_note_length: int = 1000,
        max_flows: int = 150,
        max_records_per_type: int = 100,
        max_timeline_events: int = 250,
    ) -> None:
        self._max_workspaces = max(1, max_workspaces)
        self._max_notes_per_alert = max(1, max_notes_per_alert)
        self._max_note_length = max(1, max_note_length)
        self._max_flows = max(1, max_flows)
        self._max_records_per_type = max(1, max_records_per_type)
        self._max_timeline_events = max(1, max_timeline_events)

        self._workspaces: OrderedDict[str, Dict[str, Any]] = OrderedDict()

    def clear(self) -> None:
        """Reset all volatile analyst notes and dispositions on capture session reset."""
        self._workspaces.clear()

    def _get_or_create_workspace(self, alert_id: str) -> Dict[str, Any]:
        key = alert_id.strip().upper()
        ws = self._workspaces.get(key)
        if ws is None:
            if len(self._workspaces) >= self._max_workspaces:
                self._workspaces.popitem(last=False)
            ws = {
                "alert_id": key,
                "disposition": DEFAULT_DISPOSITION,
                "disposition_updated_at": None,
                "notes": deque(maxlen=self._max_notes_per_alert),
                "note_seq": 0,
                "history": deque(maxlen=self._max_notes_per_alert + 16),
            }
            self._workspaces[key] = ws
        else:
            self._workspaces.move_to_end(key)
        return ws

    def get_workspace_summary(self, alert_id: str) -> Dict[str, Any]:
        """Return lightweight disposition and note count without creating empty workspaces."""
        key = alert_id.strip().upper()
        ws = self._workspaces.get(key)
        if ws is None:
            return {
                "disposition": DEFAULT_DISPOSITION,
                "disposition_updated_at": None,
                "note_count": 0,
            }
        return {
            "disposition": ws["disposition"],
            "disposition_updated_at": ws["disposition_updated_at"],
            "note_count": len(ws["notes"]),
        }

    def get_workspace_detail(self, alert_id: str) -> Dict[str, Any]:
        key = alert_id.strip().upper()
        ws = self._workspaces.get(key)
        notes = [dict(n) for n in ws["notes"]] if ws is not None else []
        return {
            "alert_id": key,
            "disposition": ws["disposition"] if ws else DEFAULT_DISPOSITION,
            "disposition_updated_at": ws["disposition_updated_at"] if ws else None,
            "note_count": len(notes),
            "max_notes": self._max_notes_per_alert,
            "max_note_length": self._max_note_length,
            "notes": list(reversed(notes)),
            "allowed_dispositions": list(VALID_DISPOSITIONS),
            "is_volatile": True,
            "persistence_notice": VOLATILE_WORKSPACE_NOTICE,
        }

    def set_disposition(self, alert_id: str, disposition: str) -> Dict[str, Any]:
        cleaned = str(disposition or "").strip()
        if cleaned not in VALID_DISPOSITION_SET:
            allowed = ", ".join(VALID_DISPOSITIONS)
            raise ValueError(
                f"Invalid disposition '{disposition}'. Allowed values: {allowed}."
            )
        ws = self._get_or_create_workspace(alert_id)
        now_iso = datetime.now(timezone.utc).isoformat()
        prev = ws["disposition"]
        ws["disposition"] = cleaned
        ws["disposition_updated_at"] = now_iso
        ws["history"].append(
            {
                "event_type": "disposition_updated",
                "timestamp": now_iso,
                "summary": (
                    f"Analyst set disposition from '{prev}' to '{cleaned}' "
                    f"(manual triage state; detector severity unchanged)."
                ),
            }
        )
        return self.get_workspace_detail(alert_id)

    def add_note(self, alert_id: str, text: str) -> Dict[str, Any]:
        cleaned = str(text or "").strip()
        if not cleaned:
            raise ValueError("Analyst note cannot be empty.")
        if len(cleaned) > self._max_note_length:
            raise ValueError(
                f"Analyst note exceeds maximum length of {self._max_note_length} characters."
            )
        ws = self._get_or_create_workspace(alert_id)
        ws["note_seq"] += 1
        now_iso = datetime.now(timezone.utc).isoformat()
        note = {
            "id": f"NOTE-{ws['note_seq']:04d}",
            "text": cleaned,
            "created_at": now_iso,
        }
        ws["notes"].append(note)
        ws["history"].append(
            {
                "event_type": "analyst_note",
                "timestamp": now_iso,
                "summary": f"Analyst added note {note['id']}: {cleaned[:140]}",
            }
        )
        return {
            "note": note,
            "workspace": self.get_workspace_detail(alert_id),
        }

    def correlate_alert(
        self,
        alert: Dict[str, Any],
        telemetry: Dict[str, Any],
        *,
        flow_limit: Optional[int] = None,
        record_limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Correlate retained flows, DNS, host, ICMP, and ARP records against an alert."""
        f_cap = min(self._max_flows, max(1, flow_limit or self._max_flows))
        r_cap = min(
            self._max_records_per_type,
            max(1, record_limit or self._max_records_per_type),
        )
        targets = _extract_alert_targets(alert)
        src_norm = _normalize_ip(str(alert.get("src_ip", "")))
        src_mac_or_raw = str(alert.get("src_ip", "")).strip().lower()
        target_norms = targets["normalized_target_ips"]
        resolver_norms = targets["normalized_resolvers"]
        dom_norms = targets["normalized_domains"]
        alert_ports = set(targets["ports"])
        category = str(alert.get("category", ""))

        # 1. Correlate TCP/UDP flows by source IP, target IP, resolver IP, or domain/SNI
        matched_flows: List[Tuple[Tuple[int, str], Dict[str, Any]]] = []
        total_matching_flows = 0
        for flow in telemetry.get("flows", []):
            f_src = _normalize_ip(flow.get("src_ip", ""))
            f_dst = _normalize_ip(flow.get("dst_ip", ""))
            f_sni = str(flow.get("sni", "") or "").strip().lower()

            shares_src = bool(src_norm) and (f_src == src_norm or f_dst == src_norm)
            shares_target = bool(target_norms) and (
                f_src in target_norms or f_dst in target_norms
            )
            shares_resolver = bool(resolver_norms) and (
                f_src in resolver_norms or f_dst in resolver_norms
            )
            shares_domain = bool(dom_norms) and f_sni in dom_norms

            if not (shares_src or shares_domain):
                continue

            if shares_src and shares_target:
                basis = "source_and_target_ip"
                priority = 4
            elif shares_src and shares_domain:
                basis = "source_and_domain"
                priority = 4
            elif shares_src and shares_resolver:
                basis = "source_and_resolver"
                priority = 3
            elif shares_src:
                basis = "source_ip"
                priority = 2
            else:
                basis = "alert_domain"
                priority = 1

            # Boost slightly if destination or source port was part of alert's probed ports
            if shares_src and alert_ports and (
                int(flow.get("dst_port", 0) or 0) in alert_ports
                or int(flow.get("src_port", 0) or 0) in alert_ports
            ):
                priority = max(priority, 3)

            total_matching_flows += 1
            safe_flow = {
                "flow_id": flow.get("flow_id", ""),
                "ip_version": flow.get("ip_version", 4),
                "src_ip": flow.get("src_ip", ""),
                "dst_ip": flow.get("dst_ip", ""),
                "src_port": flow.get("src_port", 0),
                "dst_port": flow.get("dst_port", 0),
                "protocol": flow.get("protocol", ""),
                "app": flow.get("app", "Unknown"),
                "sni": flow.get("sni", ""),
                "inspection_source": flow.get("inspection_source", "NONE"),
                "state": flow.get("state", "active"),
                "action": flow.get("action", "FORWARD"),
                "packets": flow.get("packets", 0),
                "bytes": flow.get("bytes", 0),
                "packets_out": flow.get("packets_out", 0),
                "packets_in": flow.get("packets_in", 0),
                "bytes_out": flow.get("bytes_out", 0),
                "bytes_in": flow.get("bytes_in", 0),
                "tcp_flags_seen": list(flow.get("tcp_flags_seen", [])),
                "first_seen": flow.get("first_seen", ""),
                "last_seen": flow.get("last_seen", ""),
                "correlation_basis": basis,
                "correlation_note": "Temporal/host correlation in retained telemetry — sharing an IP or domain does not prove causality.",
            }
            matched_flows.append(((priority, str(flow.get("last_seen", ""))), safe_flow))

        matched_flows.sort(key=lambda pair: pair[0], reverse=True)
        correlated_flows = [item[1] for item in matched_flows[:f_cap]]

        # 2. Correlate DNS records (source IP or alert domains)
        matched_dns: List[Dict[str, Any]] = []
        total_matching_dns = 0
        for rec in reversed(telemetry.get("dns_records", [])):
            r_src = _normalize_ip(rec.get("src_ip", ""))
            r_dst = _normalize_ip(rec.get("dst_ip", ""))
            r_dom = str(rec.get("domain", "") or "").strip().lower()

            shares_host = bool(src_norm) and (r_src == src_norm or r_dst == src_norm)
            shares_domain = bool(dom_norms) and r_dom in dom_norms
            if not (shares_host or shares_domain):
                continue

            total_matching_dns += 1
            if len(matched_dns) >= r_cap:
                continue

            qr = rec.get("dns_qr")
            rcode = rec.get("dns_rcode")
            rcode_name = (
                _DNS_RCODE_LABELS.get(int(rcode), f"RCODE_{rcode}")
                if isinstance(rcode, int) or (isinstance(rcode, str) and rcode.isdigit())
                else None
            )
            basis = (
                "source_and_domain"
                if shares_host and shares_domain
                else ("alert_domain" if shares_domain else "source_ip")
            )
            matched_dns.append(
                {
                    "packet_id": rec.get("packet_id", 0),
                    "timestamp": rec.get("timestamp", ""),
                    "domain": rec.get("domain", ""),
                    "src_ip": rec.get("src_ip", ""),
                    "dst_ip": rec.get("dst_ip", ""),
                    "src_port": rec.get("src_port", 0),
                    "dst_port": rec.get("dst_port", 0),
                    "protocol": rec.get("protocol", ""),
                    "dns_qr": qr,
                    "dns_role": "response" if qr == 1 else ("query" if qr == 0 else "unknown"),
                    "dns_rcode": rcode,
                    "dns_rcode_name": rcode_name,
                    "dns_qtype": rec.get("dns_qtype"),
                    "size": rec.get("size", 0),
                    "correlation_basis": basis,
                }
            )

        # 3. Correlate TLS SNI / HTTP Host / QUIC Host records
        matched_hosts: List[Dict[str, Any]] = []
        total_matching_hosts = 0
        for rec in reversed(telemetry.get("host_records", [])):
            h_src = _normalize_ip(rec.get("src_ip", ""))
            h_dst = _normalize_ip(rec.get("dst_ip", ""))
            h_name = str(rec.get("host", "") or "").strip().lower()
            shares_host = bool(src_norm) and (h_src == src_norm or h_dst == src_norm)
            shares_domain = bool(dom_norms) and h_name in dom_norms
            if not (shares_host or shares_domain):
                continue
            total_matching_hosts += 1
            if len(matched_hosts) >= r_cap:
                continue
            matched_hosts.append(
                {
                    "packet_id": rec.get("packet_id", 0),
                    "timestamp": rec.get("timestamp", ""),
                    "host": rec.get("host", ""),
                    "app": rec.get("app", "Unknown"),
                    "inspection_source": rec.get("inspection_source", "NONE"),
                    "src_ip": rec.get("src_ip", ""),
                    "dst_ip": rec.get("dst_ip", ""),
                    "src_port": rec.get("src_port", 0),
                    "dst_port": rec.get("dst_port", 0),
                    "protocol": rec.get("protocol", ""),
                    "correlation_basis": "source_and_domain"
                    if shares_host and shares_domain
                    else ("alert_domain" if shares_domain else "source_ip"),
                }
            )

        # 4. Correlate ICMP/ICMPv6 and ARP records
        matched_icmp: List[Dict[str, Any]] = []
        total_matching_icmp = 0
        for rec in reversed(telemetry.get("icmp_records", [])):
            i_src = _normalize_ip(rec.get("src_ip", ""))
            i_dst = _normalize_ip(rec.get("dst_ip", ""))
            if not (i_src == src_norm or i_dst == src_norm):
                continue
            total_matching_icmp += 1
            if len(matched_icmp) >= r_cap:
                continue
            matched_icmp.append(
                {
                    "packet_id": rec.get("packet_id", 0),
                    "timestamp": rec.get("timestamp", ""),
                    "ip_version": rec.get("ip_version", 4),
                    "protocol": rec.get("protocol", "ICMP"),
                    "src_ip": rec.get("src_ip", ""),
                    "dst_ip": rec.get("dst_ip", ""),
                    "icmp_type": rec.get("icmp_type", 0),
                    "icmp_code": rec.get("icmp_code", 0),
                    "icmp_id": rec.get("icmp_id"),
                    "icmp_seq": rec.get("icmp_seq"),
                    "size": rec.get("size", 0),
                }
            )

        matched_arp: List[Dict[str, Any]] = []
        total_matching_arp = 0
        for rec in reversed(telemetry.get("arp_records", [])):
            s_ip = _normalize_ip(rec.get("sender_ip", ""))
            t_ip = _normalize_ip(rec.get("target_ip", ""))
            s_mac = str(rec.get("sender_mac", "") or "").strip().lower()
            t_mac = str(rec.get("target_mac", "") or "").strip().lower()
            matches_src = (
                (bool(src_norm) and (s_ip == src_norm or t_ip == src_norm))
                or (bool(src_mac_or_raw) and (s_mac == src_mac_or_raw or t_mac == src_mac_or_raw))
            )
            if not matches_src:
                continue
            total_matching_arp += 1
            if len(matched_arp) >= r_cap:
                continue
            matched_arp.append(
                {
                    "packet_id": rec.get("packet_id", 0),
                    "timestamp": rec.get("timestamp", ""),
                    "arp_op": rec.get("arp_op", ""),
                    "sender_ip": rec.get("sender_ip", ""),
                    "sender_mac": rec.get("sender_mac", ""),
                    "target_ip": rec.get("target_ip", ""),
                    "target_mac": rec.get("target_mac", ""),
                    "size": rec.get("size", 0),
                }
            )

        # 5. Assess incomplete / expired / unavailable telemetry honestly
        gaps: List[str] = [
            "Raw packet payloads are never captured, stored, or correlated in backend telemetry."
        ]
        limits = telemetry.get("buffer_limits") or {}
        if limits.get("max_flows") and limits.get("retained_flows", 0) >= limits["max_flows"]:
            gaps.append(
                f"TCP/UDP flow table is at capacity ({limits['retained_flows']}/{limits['max_flows']}); older flows may have been evicted."
            )
        if limits.get("max_dns_records") and limits.get("retained_dns_records", 0) >= limits["max_dns_records"]:
            gaps.append(
                f"DNS history buffer is at capacity ({limits['retained_dns_records']}/{limits['max_dns_records']}); earlier queries or responses may be unavailable."
            )
        sweep_type = str((alert.get("evidence") or {}).get("sweep_type", ""))
        if not correlated_flows and category in ("PORT_SCAN", "EXCESSIVE_CONNECTIONS"):
            gaps.append(
                "No retained TCP/UDP flows matched this alert; flow records may have expired or been evicted from the bounded table."
            )
        elif category == "SUSPICIOUS_DNS" and not matched_dns:
            gaps.append(
                "No retained DNS query/response records matched this alert's source IP or sample domains; older DNS records may have rotated out."
            )
        elif "icmp" in sweep_type and not matched_icmp:
            gaps.append(
                "No retained ICMP/ICMPv6 records matched this alert source IP; earlier echo probes may have rolled out of the 200-record buffer."
            )
        elif "arp" in sweep_type and not matched_arp:
            gaps.append(
                "No retained ARP records matched this alert source; earlier ARP requests may have rolled out of the 200-record buffer."
            )

        if total_matching_flows > len(correlated_flows):
            gaps.append(
                f"Displayed correlated flows capped at {len(correlated_flows)} of {total_matching_flows} matching retained flows."
            )

        return {
            "flows": correlated_flows,
            "total_matching_flows": total_matching_flows,
            "dns_records": matched_dns,
            "total_matching_dns": total_matching_dns,
            "host_records": matched_hosts,
            "total_matching_hosts": total_matching_hosts,
            "icmp_records": matched_icmp,
            "total_matching_icmp": total_matching_icmp,
            "arp_records": matched_arp,
            "total_matching_arp": total_matching_arp,
            "telemetry_gaps": gaps,
            "buffer_limits": limits,
            "correlation_disclaimer": (
                "Correlated flows and records share an IP address, resolver, or domain in bounded telemetry. "
                "Shared attributes indicate temporal/host association only and do not establish causal proof."
            ),
        }

    def build_timeline(
        self,
        alert: Dict[str, Any],
        correlation: Dict[str, Any],
        *,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Build a strictly timestamp-transparent chronological event timeline."""
        cap = min(
            self._max_timeline_events,
            max(1, limit or self._max_timeline_events),
        )
        ws = self._workspaces.get(str(alert["id"]).upper())
        events: List[Tuple[int, float, int, Dict[str, Any]]] = []
        seq = 0
        missing_ts_count = 0

        def push_event(
            *,
            timestamp: Optional[str],
            source_type: str,
            event_type: str,
            title: str,
            summary: str,
            metadata: Optional[Dict[str, Any]] = None,
        ) -> None:
            nonlocal seq, missing_ts_count
            seq += 1
            epoch = _parse_iso_epoch(timestamp)
            if epoch is None:
                missing_ts_count += 1
                sort_bucket = 1
                sort_epoch = 0.0
                ts_status = "unavailable"
                ordering_basis = "inferred_from_buffer_order"
                clean_ts = None
            else:
                sort_bucket = 0
                sort_epoch = epoch
                ts_status = "recorded"
                ordering_basis = "recorded_timestamp"
                clean_ts = timestamp
            events.append(
                (
                    sort_bucket,
                    sort_epoch,
                    seq,
                    {
                        "event_id": f"EVT-{seq:04d}",
                        "timestamp": clean_ts,
                        "timestamp_status": ts_status,
                        "ordering_basis": ordering_basis,
                        "source_type": source_type,
                        "event_type": event_type,
                        "title": title,
                        "summary": summary,
                        "metadata": metadata or {},
                    },
                )
            )

        # 1. Alert lifecycle milestones
        history = alert.get("history") or []
        if history:
            for item in history:
                etype = item.get("event_type", "alert_updated")
                label_map = {
                    "alert_detected": "Alert First Detected",
                    "severity_escalated": "Alert Severity Escalated",
                    "alert_updated": "Alert Activity Milestone",
                    "alert_resolved": "Alert Transitioned to RESOLVED",
                }
                push_event(
                    timestamp=item.get("timestamp"),
                    source_type="alert_lifecycle",
                    event_type=etype,
                    title=label_map.get(etype, "Alert Update"),
                    summary=item.get("summary", alert.get("description", "")),
                    metadata={
                        "severity": item.get("severity"),
                        "hit_count": item.get("hit_count"),
                    },
                )
        else:
            push_event(
                timestamp=alert.get("first_seen"),
                source_type="alert_lifecycle",
                event_type="alert_detected",
                title="Alert First Detected",
                summary=alert.get("description", ""),
                metadata={"severity": alert.get("severity"), "hit_count": 1},
            )
            if alert.get("last_seen") and alert.get("last_seen") != alert.get("first_seen"):
                push_event(
                    timestamp=alert.get("last_seen"),
                    source_type="alert_lifecycle",
                    event_type="alert_updated",
                    title="Latest Matching Alert Activity",
                    summary=f"Hit count reached {alert.get('hit_count', 1)}.",
                    metadata={
                        "severity": alert.get("severity"),
                        "hit_count": alert.get("hit_count", 1),
                    },
                )

        # 2. Correlated TCP/UDP flow first/last sightings
        for flow in correlation.get("flows", []):
            src_endpoint = f"{flow['src_ip']}:{flow['src_port']}"
            dst_endpoint = f"{flow['dst_ip']}:{flow['dst_port']}"
            domain_suffix = f" ({flow['sni']})" if flow.get("sni") else ""
            push_event(
                timestamp=flow.get("first_seen"),
                source_type="flow",
                event_type="flow_observed",
                title=f"{flow['protocol']} Flow Observed ({flow['app']})",
                summary=(
                    f"{src_endpoint} <-> {dst_endpoint}{domain_suffix} · "
                    f"{flow['packets']} pkt(s), {flow['bytes']} B ({flow['state']}, match: {flow['correlation_basis']})."
                ),
                metadata={
                    "flow_id": flow.get("flow_id"),
                    "correlation_basis": flow.get("correlation_basis"),
                    "state": flow.get("state"),
                },
            )
            if (
                flow.get("last_seen")
                and flow.get("first_seen")
                and flow.get("last_seen") != flow.get("first_seen")
            ):
                push_event(
                    timestamp=flow.get("last_seen"),
                    source_type="flow",
                    event_type="flow_latest_activity",
                    title=f"{flow['protocol']} Flow Latest Packet",
                    summary=(
                        f"Continued activity on {src_endpoint} <-> {dst_endpoint}{domain_suffix} "
                        f"(out {flow['packets_out']} / in {flow['packets_in']} pkts)."
                    ),
                    metadata={
                        "flow_id": flow.get("flow_id"),
                        "tcp_flags": flow.get("tcp_flags_seen", []),
                    },
                )

        # 3. Correlated DNS observations
        for dns in correlation.get("dns_records", []):
            role = dns.get("dns_role", "query")
            rcode_name = dns.get("dns_rcode_name")
            status_part = f" [{rcode_name}]" if role == "response" and rcode_name else ""
            push_event(
                timestamp=dns.get("timestamp"),
                source_type="dns",
                event_type=f"dns_{role}",
                title=f"DNS {role.title()}{status_part}: {dns.get('domain', '')}",
                summary=(
                    f"{dns.get('src_ip')}:{dns.get('src_port')} -> {dns.get('dst_ip')}:{dns.get('dst_port')} "
                    f"(match: {dns.get('correlation_basis')})."
                ),
                metadata={
                    "packet_id": dns.get("packet_id"),
                    "dns_qr": dns.get("dns_qr"),
                    "dns_rcode": dns.get("dns_rcode"),
                    "dns_qtype": dns.get("dns_qtype"),
                },
            )

        # 4. Correlated Host SNI / HTTP Host observations
        for host in correlation.get("host_records", []):
            push_event(
                timestamp=host.get("timestamp"),
                source_type="host_inspection",
                event_type="host_observed",
                title=f"{host.get('inspection_source', 'SNI')}: {host.get('host', '')}",
                summary=(
                    f"{host.get('src_ip')}:{host.get('src_port')} -> {host.get('dst_ip')}:{host.get('dst_port')} "
                    f"classified as {host.get('app', 'Unknown')}."
                ),
                metadata={"packet_id": host.get("packet_id"), "app": host.get("app")},
            )

        # 5. Correlated ICMP/ICMPv6 and ARP observations
        for icmp in correlation.get("icmp_records", []):
            push_event(
                timestamp=icmp.get("timestamp"),
                source_type="icmp",
                event_type="icmp_observed",
                title=f"{icmp.get('protocol', 'ICMP')} Type {icmp.get('icmp_type')} Code {icmp.get('icmp_code')}",
                summary=f"{icmp.get('src_ip')} -> {icmp.get('dst_ip')} ({icmp.get('size', 0)} B).",
                metadata={"packet_id": icmp.get("packet_id")},
            )

        for arp in correlation.get("arp_records", []):
            push_event(
                timestamp=arp.get("timestamp"),
                source_type="arp",
                event_type="arp_observed",
                title=f"ARP {str(arp.get('arp_op', '')).upper()}",
                summary=(
                    f"{arp.get('sender_ip')} ({arp.get('sender_mac')}) -> "
                    f"{arp.get('target_ip')} ({arp.get('target_mac')})."
                ),
                metadata={"packet_id": arp.get("packet_id")},
            )

        # 6. Analyst workspace events
        if ws is not None:
            for act in ws.get("history", ()):
                push_event(
                    timestamp=act.get("timestamp"),
                    source_type="analyst_workspace",
                    event_type=act.get("event_type", "analyst_action"),
                    title=(
                        "Analyst Disposition Updated"
                        if act.get("event_type") == "disposition_updated"
                        else "Analyst Note Recorded"
                    ),
                    summary=act.get("summary", ""),
                    metadata={"volatile": True},
                )

        events.sort(key=lambda item: (item[0], item[1], item[2]))
        total_events = len(events)
        trimmed = [item[3] for item in events[:cap]]

        notes: List[str] = [
            "Events with valid telemetry timestamps are ordered chronologically using their recorded UTC timestamps."
        ]
        if missing_ts_count > 0:
            notes.append(
                f"{missing_ts_count} event(s) lacked a recorded timestamp and are explicitly marked 'unavailable' with buffer-inferred ordering."
            )
        if total_events > cap:
            notes.append(
                f"Timeline truncated to {cap} of {total_events} available events to keep responses bounded."
            )

        return {
            "count": len(trimmed),
            "total_events": total_events,
            "missing_timestamp_events": missing_ts_count,
            "timeline_notes": notes,
            "events": trimmed,
        }

    def get_investigation(
        self,
        alert: Dict[str, Any],
        telemetry: Dict[str, Any],
        thresholds: ThreatThresholds,
        *,
        status: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Return full Step 6 investigation bundle for a single alert."""
        targets = _extract_alert_targets(alert)
        explanation = _build_alert_explanation(alert, thresholds)
        correlation = self.correlate_alert(alert, telemetry)
        timeline = self.build_timeline(alert, correlation)
        workspace = self.get_workspace_detail(alert["id"])

        public_alert = {
            k: v for k, v in alert.items() if k != "history"
        }
        return {
            "status": status,
            "alert": public_alert,
            "targets": {
                "target_ips": targets["target_ips"],
                "ports": targets["ports"],
                "domains": targets["domains"],
                "resolver_ips": targets["resolver_ips"],
            },
            "explanation": explanation,
            "workspace": workspace,
            "correlation": correlation,
            "timeline": timeline,
        }

    def export_investigation(
        self,
        alert: Dict[str, Any],
        telemetry: Dict[str, Any],
        thresholds: ThreatThresholds,
        *,
        status: Dict[str, Any],
        fmt: str,
    ) -> Tuple[str, str, Any]:
        """Generate bounded JSON or CSV evidence export excluding raw packet payloads."""
        norm_fmt = str(fmt or "").strip().lower()
        if norm_fmt not in ("json", "csv"):
            raise ValueError(
                f"Invalid export format '{fmt}'. Allowed values: json, csv."
            )

        generated_at = datetime.now(timezone.utc).isoformat()
        bundle = self.get_investigation(
            alert,
            telemetry,
            thresholds,
            status=status,
        )
        alert_id = alert["id"]

        if norm_fmt == "json":
            payload = {
                "export_metadata": {
                    "generated_at": generated_at,
                    "format": "json",
                    "platform": "DeepTrace AI",
                    "raw_payloads_included": False,
                    "disclaimer": HEURISTIC_EXPORT_DISCLAIMER,
                },
                "alert": bundle["alert"],
                "targets": bundle["targets"],
                "explanation": bundle["explanation"],
                "investigation": bundle["workspace"],
                "correlated_telemetry": {
                    "flows": bundle["correlation"]["flows"],
                    "dns_records": bundle["correlation"]["dns_records"],
                    "host_records": bundle["correlation"]["host_records"],
                    "icmp_records": bundle["correlation"]["icmp_records"],
                    "arp_records": bundle["correlation"]["arp_records"],
                    "correlation_disclaimer": bundle["correlation"]["correlation_disclaimer"],
                },
                "timeline": bundle["timeline"],
                "telemetry_gaps": bundle["correlation"]["telemetry_gaps"],
            }
            return (
                "application/json",
                f"deeptrace-alert-{alert_id}.json",
                payload,
            )

        # CSV export
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "record_type",
                "timestamp",
                "timestamp_status",
                "generated_at",
                "alert_id",
                "category",
                "severity",
                "alert_status",
                "disposition",
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "protocol",
                "app",
                "domain_or_sni",
                "packets",
                "bytes",
                "summary",
                "disclaimer",
            ]
        )

        ws = bundle["workspace"]
        disposition = ws["disposition"]
        writer.writerow(
            [
                "ALERT",
                _safe_csv_cell(alert.get("first_seen")),
                "recorded",
                generated_at,
                alert_id,
                alert.get("category", ""),
                alert.get("severity", ""),
                alert.get("status", ""),
                disposition,
                _safe_csv_cell(alert.get("src_ip", "")),
                _safe_csv_cell(", ".join(bundle["targets"]["target_ips"][:5])),
                "",
                _safe_csv_cell(", ".join(str(p) for p in bundle["targets"]["ports"][:10])),
                "",
                "",
                _safe_csv_cell(", ".join(bundle["targets"]["domains"][:5])),
                "",
                "",
                _safe_csv_cell(
                    f"{alert.get('title', '')} | Hits={alert.get('hit_count', 1)} | "
                    f"Rule={bundle['explanation']['triggered_threshold']}"
                ),
                HEURISTIC_EXPORT_DISCLAIMER,
            ]
        )

        for note in ws["notes"]:
            writer.writerow(
                [
                    "ANALYST_NOTE",
                    _safe_csv_cell(note.get("created_at")),
                    "recorded",
                    generated_at,
                    alert_id,
                    alert.get("category", ""),
                    alert.get("severity", ""),
                    alert.get("status", ""),
                    disposition,
                    _safe_csv_cell(alert.get("src_ip", "")),
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    _safe_csv_cell(f"{note.get('id')}: {note.get('text')}"),
                    HEURISTIC_EXPORT_DISCLAIMER,
                ]
            )

        for flow in bundle["correlation"]["flows"]:
            writer.writerow(
                [
                    "CORRELATED_FLOW",
                    _safe_csv_cell(flow.get("last_seen") or flow.get("first_seen")),
                    "recorded" if (flow.get("last_seen") or flow.get("first_seen")) else "unavailable",
                    generated_at,
                    alert_id,
                    alert.get("category", ""),
                    alert.get("severity", ""),
                    alert.get("status", ""),
                    disposition,
                    _safe_csv_cell(flow.get("src_ip", "")),
                    _safe_csv_cell(flow.get("dst_ip", "")),
                    flow.get("src_port", ""),
                    flow.get("dst_port", ""),
                    _safe_csv_cell(flow.get("protocol", "")),
                    _safe_csv_cell(flow.get("app", "")),
                    _safe_csv_cell(flow.get("sni", "")),
                    flow.get("packets", 0),
                    flow.get("bytes", 0),
                    _safe_csv_cell(
                        f"State={flow.get('state')} Match={flow.get('correlation_basis')}"
                    ),
                    HEURISTIC_EXPORT_DISCLAIMER,
                ]
            )

        for evt in bundle["timeline"]["events"]:
            writer.writerow(
                [
                    "TIMELINE_EVENT",
                    _safe_csv_cell(evt.get("timestamp") or ""),
                    evt.get("timestamp_status", "unavailable"),
                    generated_at,
                    alert_id,
                    alert.get("category", ""),
                    alert.get("severity", ""),
                    alert.get("status", ""),
                    disposition,
                    _safe_csv_cell(alert.get("src_ip", "")),
                    "",
                    "",
                    "",
                    _safe_csv_cell(evt.get("source_type", "")),
                    "",
                    "",
                    "",
                    "",
                    _safe_csv_cell(f"{evt.get('title')}: {evt.get('summary')}"),
                    HEURISTIC_EXPORT_DISCLAIMER,
                ]
            )

        return (
            "text/csv; charset=utf-8",
            f"deeptrace-alert-{alert_id}.csv",
            buf.getvalue(),
        )
