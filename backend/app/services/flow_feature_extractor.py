from __future__ import annotations

import math
import time
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from app.services.dpi_aggregator import (
    _FLOW_PROTOCOLS,
    _HOST_SOURCES,
    _UNCLASSIFIED_APPS,
    _canonical_flow_key,
    _format_flow_id,
    _safe_nonneg_int,
)

FLOW_FEATURE_SCHEMA_VERSION = "1.0.0"
_MAX_DOMAINS_PER_FLOW = 32
_EXPIRY_CHECK_INTERVAL_PACKETS = 128

FLOW_FEATURE_SPEC: Tuple[Tuple[str, str, str], ...] = (
    ("ip_version", "int", "IP version (4 or 6, 0 if unknown)"),
    ("protocol_num", "int", "IANA transport protocol number (6=TCP, 17=UDP, 0=other)"),
    ("src_port", "int", "Flow initiator source port (0-65535)"),
    ("dst_port", "int", "Flow responder destination port (0-65535)"),
    ("dst_port_is_well_known", "int", "1 if 1 <= dst_port <= 1023 else 0"),
    ("flow_duration_s", "float", "Observed flow duration in seconds (>= 0.0)"),
    ("fwd_packets", "int", "Packet count from flow initiator to responder"),
    ("bwd_packets", "int", "Packet count from flow responder to initiator"),
    ("total_packets", "int", "Total bidirectional packets in flow"),
    ("fwd_bytes", "int", "Total wire bytes in forward direction"),
    ("bwd_bytes", "int", "Total wire bytes in backward direction"),
    ("total_bytes", "int", "Total bidirectional wire bytes"),
    ("fwd_payload_bytes", "int", "Total L4 payload bytes in forward direction"),
    ("bwd_payload_bytes", "int", "Total L4 payload bytes in backward direction"),
    ("total_payload_bytes", "int", "Total bidirectional L4 payload bytes"),
    ("packet_rate_pps", "float", "total_packets / flow_duration_s (0.0 when duration == 0)"),
    ("byte_rate_bps", "float", "total_bytes / flow_duration_s (0.0 when duration == 0)"),
    ("mean_packet_size", "float", "Mean wire packet size across flow"),
    ("min_packet_size", "int", "Minimum wire packet size observed in flow"),
    ("max_packet_size", "int", "Maximum wire packet size observed in flow"),
    ("mean_payload_len", "float", "Mean L4 payload length across flow"),
    ("mean_iat_s", "float", "Mean inter-arrival time in seconds across positive packet intervals"),
    ("bwd_fwd_packet_ratio", "float", "bwd_packets / fwd_packets (0.0 when fwd_packets == 0)"),
    ("bwd_fwd_byte_ratio", "float", "bwd_bytes / fwd_bytes (0.0 when fwd_bytes == 0)"),
    ("syn_count", "int", "Packets containing TCP SYN flag"),
    ("syn_without_ack_count", "int", "Packets containing TCP SYN without ACK"),
    ("syn_ack_count", "int", "Packets containing both TCP SYN and ACK"),
    ("ack_count", "int", "Packets containing TCP ACK flag"),
    ("fin_count", "int", "Packets containing TCP FIN flag"),
    ("rst_count", "int", "Packets containing TCP RST flag"),
    ("psh_count", "int", "Packets containing TCP PSH flag"),
    ("urg_count", "int", "Packets containing TCP URG flag"),
    ("syn_ratio", "float", "syn_count / total_packets"),
    ("rst_ratio", "float", "rst_count / total_packets"),
    ("has_dns", "int", "1 if DNS metadata or port 53 observed in flow else 0"),
    ("dns_query_count", "int", "DNS query packets (dns_qr == 0)"),
    ("dns_response_count", "int", "DNS response packets (dns_qr == 1)"),
    ("dns_nxdomain_count", "int", "DNS NXDOMAIN responses (dns_rcode == 3)"),
    ("dns_servfail_count", "int", "DNS SERVFAIL responses (dns_rcode == 2)"),
    ("dns_unique_domains", "int", "Unique DNS domain names observed in flow (capped at 32)"),
    ("has_sni", "int", "1 if TLS SNI, HTTP Host, or QUIC SNI was extracted else 0"),
    ("is_classified", "int", "1 if L7 application identified beyond Unknown/Other else 0"),
    ("is_blocked", "int", "1 if flow was dropped/blocked by DPI policy else 0"),
    ("is_closed", "int", "1 if TCP FIN or RST observed in flow else 0"),
)

FLOW_FEATURE_NAMES: Tuple[str, ...] = tuple(name for name, _, _ in FLOW_FEATURE_SPEC)


def _finite_float(value: float, default: float = 0.0) -> float:
    return float(value) if math.isfinite(value) else default


def _protocol_to_num(protocol: str) -> int:
    if protocol in ("TCP", "IPv6-TCP"):
        return 6
    if protocol in ("UDP", "IPv6-UDP"):
        return 17
    return 0


def _packet_epoch(pkt: Dict[str, Any]) -> Optional[float]:
    try:
        ts_sec = float(pkt.get("ts_sec", 0) or 0)
        ts_usec = float(pkt.get("ts_usec", 0) or 0)
    except (TypeError, ValueError):
        return None
    if ts_sec <= 0 or not math.isfinite(ts_sec) or not math.isfinite(ts_usec):
        return None
    return ts_sec + max(0.0, ts_usec) / 1_000_000.0


class FlowFeatureExtractor:
    """Bounded, stateless-payload extractor producing ML-ready numerical flow features."""

    def __init__(
        self,
        *,
        max_flows: int = 1000,
        idle_timeout_seconds: float = 300.0,
    ) -> None:
        self._max_flows = max(1, int(max_flows))
        self._idle_timeout = max(1.0, float(idle_timeout_seconds))
        self._flows: OrderedDict[Tuple[str, str, int, str, int], Dict[str, Any]] = (
            OrderedDict()
        )
        self._packets_observed: int = 0
        self._total_flows_seen: int = 0
        self._evicted_flows: int = 0
        self._expired_flows: int = 0
        self._last_packet_ts: float = 0.0
        self._last_packet_wall: float = 0.0

    def clear(self) -> None:
        """Reset retained flow accumulators for a new capture session."""
        self._flows.clear()
        self._packets_observed = 0
        self._total_flows_seen = 0
        self._evicted_flows = 0
        self._expired_flows = 0
        self._last_packet_ts = 0.0
        self._last_packet_wall = 0.0

    def _effective_now(self) -> float:
        if self._last_packet_ts <= 0.0:
            return time.time()
        return self._last_packet_ts + max(
            0.0, time.monotonic() - self._last_packet_wall
        )

    def expire_stale_flows(self, current_ts: Optional[float] = None) -> int:
        """Evict flows idle longer than idle_timeout_seconds cleanly in LRU order."""
        now_ts = current_ts if current_ts is not None else self._effective_now()
        if not math.isfinite(now_ts) or now_ts <= 0.0:
            return 0
        cutoff = now_ts - self._idle_timeout
        expired_keys = [
            key
            for key, flow in self._flows.items()
            if flow["last_seen_ts"] > 0.0 and flow["last_seen_ts"] < cutoff
        ]
        for key in expired_keys:
            del self._flows[key]
        self._expired_flows += len(expired_keys)
        return len(expired_keys)

    def observe_packet(self, pkt: Dict[str, Any]) -> None:
        """Accumulate packet metadata into canonical bidirectional flow feature state."""
        if not isinstance(pkt, dict):
            return
        protocol = str(pkt.get("protocol", "OTHER"))
        if protocol not in _FLOW_PROTOCOLS:
            return

        src_ip = str(pkt.get("src_ip", "")).strip()
        dst_ip = str(pkt.get("dst_ip", "")).strip()
        if not src_ip or not dst_ip:
            return

        src_port = min(65535, _safe_nonneg_int(pkt.get("src_port", 0)))
        dst_port = min(65535, _safe_nonneg_int(pkt.get("dst_port", 0)))
        size = _safe_nonneg_int(pkt.get("size", 0))
        payload_len = _safe_nonneg_int(pkt.get("payload_len", 0))
        action = str(pkt.get("action", "FORWARD"))
        app = str(pkt.get("app", "Unknown")) or "Unknown"
        sni = str(pkt.get("sni", "")).strip()
        source = str(pkt.get("inspection_source", "NONE")) or "NONE"
        tcp_flags = str(pkt.get("tcp_flags", ""))
        ip_version = _safe_nonneg_int(
            pkt.get(
                "ip_version",
                6 if protocol.startswith("IPv6") or ":" in src_ip else 4,
            )
        )
        if ip_version not in (4, 6):
            ip_version = 6 if ":" in src_ip else (4 if "." in src_ip else 0)

        pkt_ts = _packet_epoch(pkt)
        if pkt_ts is not None:
            self._last_packet_ts = max(self._last_packet_ts, pkt_ts)
            self._last_packet_wall = time.monotonic()

        self._packets_observed += 1
        if (
            self._packets_observed % _EXPIRY_CHECK_INTERVAL_PACKETS == 0
            and pkt_ts is not None
        ):
            self.expire_stale_flows(pkt_ts)

        key = _canonical_flow_key(src_ip, src_port, dst_ip, dst_port, protocol)
        flow = self._flows.get(key)
        if flow is None:
            while len(self._flows) >= self._max_flows:
                self._flows.popitem(last=False)
                self._evicted_flows += 1

            init_ts = pkt_ts if pkt_ts is not None else 0.0
            flow = {
                "flow_id": _format_flow_id(key),
                "ip_version": ip_version,
                "protocol": protocol,
                "protocol_num": _protocol_to_num(protocol),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "app": app,
                "sni": sni,
                "inspection_source": source,
                "first_seen_ts": init_ts,
                "last_seen_ts": init_ts,
                "prev_pkt_ts": init_ts,
                "iat_sum_s": 0.0,
                "iat_count": 0,
                "fwd_packets": 0,
                "bwd_packets": 0,
                "fwd_bytes": 0,
                "bwd_bytes": 0,
                "fwd_payload_bytes": 0,
                "bwd_payload_bytes": 0,
                "min_packet_size": size,
                "max_packet_size": size,
                "syn_count": 0,
                "syn_without_ack_count": 0,
                "syn_ack_count": 0,
                "ack_count": 0,
                "fin_count": 0,
                "rst_count": 0,
                "psh_count": 0,
                "urg_count": 0,
                "has_dns": False,
                "dns_query_count": 0,
                "dns_response_count": 0,
                "dns_nxdomain_count": 0,
                "dns_servfail_count": 0,
                "dns_domains": set(),
                "has_sni": False,
                "is_classified": False,
                "is_blocked": False,
                "is_closed": False,
            }
            self._flows[key] = flow
            self._total_flows_seen += 1
        else:
            self._flows.move_to_end(key)

        is_forward = src_ip == flow["src_ip"] and src_port == flow["src_port"]
        if is_forward:
            flow["fwd_packets"] += 1
            flow["fwd_bytes"] += size
            flow["fwd_payload_bytes"] += payload_len
        else:
            flow["bwd_packets"] += 1
            flow["bwd_bytes"] += size
            flow["bwd_payload_bytes"] += payload_len

        if size < flow["min_packet_size"]:
            flow["min_packet_size"] = size
        if size > flow["max_packet_size"]:
            flow["max_packet_size"] = size

        if pkt_ts is not None:
            if flow["first_seen_ts"] <= 0.0:
                flow["first_seen_ts"] = pkt_ts
                flow["last_seen_ts"] = pkt_ts
                flow["prev_pkt_ts"] = pkt_ts
            else:
                if pkt_ts > flow["prev_pkt_ts"]:
                    flow["iat_sum_s"] += pkt_ts - flow["prev_pkt_ts"]
                    flow["iat_count"] += 1
                    flow["prev_pkt_ts"] = pkt_ts
                if pkt_ts < flow["first_seen_ts"]:
                    flow["first_seen_ts"] = pkt_ts
                if pkt_ts > flow["last_seen_ts"]:
                    flow["last_seen_ts"] = pkt_ts

        if tcp_flags and protocol in ("TCP", "IPv6-TCP"):
            tokens = set(tcp_flags.split())
            has_syn = "SYN" in tokens
            has_ack = "ACK" in tokens
            if has_syn:
                flow["syn_count"] += 1
                if has_ack:
                    flow["syn_ack_count"] += 1
                else:
                    flow["syn_without_ack_count"] += 1
            if has_ack:
                flow["ack_count"] += 1
            if "FIN" in tokens:
                flow["fin_count"] += 1
                flow["is_closed"] = True
            if "RST" in tokens:
                flow["rst_count"] += 1
                flow["is_closed"] = True
            if "PSH" in tokens:
                flow["psh_count"] += 1
            if "URG" in tokens:
                flow["urg_count"] += 1

        if (
            src_port == 53
            or dst_port == 53
            or source == "DNS_QUERY"
            or ("dns_qr" in pkt and pkt.get("dns_qr") is not None)
        ):
            flow["has_dns"] = True
            has_qr = "dns_qr" in pkt and pkt.get("dns_qr") is not None
            qr = _safe_nonneg_int(pkt.get("dns_qr", 0)) if has_qr else (1 if src_port == 53 else 0)
            if qr == 0:
                flow["dns_query_count"] += 1
            elif qr == 1:
                flow["dns_response_count"] += 1
                if has_qr:
                    rcode = _safe_nonneg_int(pkt.get("dns_rcode", 0))
                    if rcode == 3:
                        flow["dns_nxdomain_count"] += 1
                    elif rcode == 2:
                        flow["dns_servfail_count"] += 1
            if sni and len(flow["dns_domains"]) < _MAX_DOMAINS_PER_FLOW:
                flow["dns_domains"].add(sni.lower())

        if sni and source in _HOST_SOURCES:
            flow["has_sni"] = True
            if not flow["sni"]:
                flow["sni"] = sni
        elif sni and not flow["sni"] and source != "DNS_QUERY":
            flow["has_sni"] = True
            flow["sni"] = sni

        if app not in _UNCLASSIFIED_APPS:
            flow["is_classified"] = True
            if flow["app"] in _UNCLASSIFIED_APPS:
                flow["app"] = app

        if action == "DROP":
            flow["is_blocked"] = True

    @classmethod
    def extract_feature_dict(cls, flow: Dict[str, Any]) -> Dict[str, float | int]:
        """Compute deterministic, finite ML feature mapping for one retained flow."""
        fwd_pkts = _safe_nonneg_int(flow.get("fwd_packets", 0))
        bwd_pkts = _safe_nonneg_int(flow.get("bwd_packets", 0))
        total_pkts = fwd_pkts + bwd_pkts

        fwd_bytes = _safe_nonneg_int(flow.get("fwd_bytes", 0))
        bwd_bytes = _safe_nonneg_int(flow.get("bwd_bytes", 0))
        total_bytes = fwd_bytes + bwd_bytes

        fwd_pay = _safe_nonneg_int(flow.get("fwd_payload_bytes", 0))
        bwd_pay = _safe_nonneg_int(flow.get("bwd_payload_bytes", 0))
        total_pay = fwd_pay + bwd_pay

        first_ts = float(flow.get("first_seen_ts", 0.0) or 0.0)
        last_ts = float(flow.get("last_seen_ts", 0.0) or 0.0)
        duration_s = (
            max(0.0, last_ts - first_ts)
            if first_ts > 0.0 and last_ts >= first_ts
            else 0.0
        )
        duration_s = _finite_float(duration_s)

        pkt_rate = _finite_float(total_pkts / duration_s) if duration_s > 0.0 else 0.0
        byte_rate = _finite_float(total_bytes / duration_s) if duration_s > 0.0 else 0.0
        mean_pkt_size = _finite_float(total_bytes / total_pkts) if total_pkts > 0 else 0.0
        mean_pay_len = _finite_float(total_pay / total_pkts) if total_pkts > 0 else 0.0

        iat_count = _safe_nonneg_int(flow.get("iat_count", 0))
        iat_sum = float(flow.get("iat_sum_s", 0.0) or 0.0)
        mean_iat = _finite_float(iat_sum / iat_count) if iat_count > 0 else 0.0

        bwd_fwd_pkt_ratio = _finite_float(bwd_pkts / fwd_pkts) if fwd_pkts > 0 else 0.0
        bwd_fwd_byte_ratio = _finite_float(bwd_bytes / fwd_bytes) if fwd_bytes > 0 else 0.0

        syn_count = _safe_nonneg_int(flow.get("syn_count", 0))
        rst_count = _safe_nonneg_int(flow.get("rst_count", 0))
        syn_ratio = _finite_float(syn_count / total_pkts) if total_pkts > 0 else 0.0
        rst_ratio = _finite_float(rst_count / total_pkts) if total_pkts > 0 else 0.0

        dst_port = _safe_nonneg_int(flow.get("dst_port", 0))

        return {
            "ip_version": _safe_nonneg_int(flow.get("ip_version", 0)),
            "protocol_num": _safe_nonneg_int(flow.get("protocol_num", 0)),
            "src_port": _safe_nonneg_int(flow.get("src_port", 0)),
            "dst_port": dst_port,
            "dst_port_is_well_known": 1 if 1 <= dst_port <= 1023 else 0,
            "flow_duration_s": round(duration_s, 6),
            "fwd_packets": fwd_pkts,
            "bwd_packets": bwd_pkts,
            "total_packets": total_pkts,
            "fwd_bytes": fwd_bytes,
            "bwd_bytes": bwd_bytes,
            "total_bytes": total_bytes,
            "fwd_payload_bytes": fwd_pay,
            "bwd_payload_bytes": bwd_pay,
            "total_payload_bytes": total_pay,
            "packet_rate_pps": round(pkt_rate, 6),
            "byte_rate_bps": round(byte_rate, 6),
            "mean_packet_size": round(mean_pkt_size, 4),
            "min_packet_size": _safe_nonneg_int(flow.get("min_packet_size", 0)) if total_pkts > 0 else 0,
            "max_packet_size": _safe_nonneg_int(flow.get("max_packet_size", 0)) if total_pkts > 0 else 0,
            "mean_payload_len": round(mean_pay_len, 4),
            "mean_iat_s": round(mean_iat, 6),
            "bwd_fwd_packet_ratio": round(bwd_fwd_pkt_ratio, 6),
            "bwd_fwd_byte_ratio": round(bwd_fwd_byte_ratio, 6),
            "syn_count": syn_count,
            "syn_without_ack_count": _safe_nonneg_int(flow.get("syn_without_ack_count", 0)),
            "syn_ack_count": _safe_nonneg_int(flow.get("syn_ack_count", 0)),
            "ack_count": _safe_nonneg_int(flow.get("ack_count", 0)),
            "fin_count": _safe_nonneg_int(flow.get("fin_count", 0)),
            "rst_count": rst_count,
            "psh_count": _safe_nonneg_int(flow.get("psh_count", 0)),
            "urg_count": _safe_nonneg_int(flow.get("urg_count", 0)),
            "syn_ratio": round(syn_ratio, 6),
            "rst_ratio": round(rst_ratio, 6),
            "has_dns": 1 if flow.get("has_dns") else 0,
            "dns_query_count": _safe_nonneg_int(flow.get("dns_query_count", 0)),
            "dns_response_count": _safe_nonneg_int(flow.get("dns_response_count", 0)),
            "dns_nxdomain_count": _safe_nonneg_int(flow.get("dns_nxdomain_count", 0)),
            "dns_servfail_count": _safe_nonneg_int(flow.get("dns_servfail_count", 0)),
            "dns_unique_domains": len(flow.get("dns_domains") or ()),
            "has_sni": 1 if flow.get("has_sni") else 0,
            "is_classified": 1 if flow.get("is_classified") else 0,
            "is_blocked": 1 if flow.get("is_blocked") else 0,
            "is_closed": 1 if flow.get("is_closed") else 0,
        }

    @classmethod
    def extract_feature_vector(cls, flow: Dict[str, Any]) -> List[float]:
        """Return strictly ordered float vector aligned with FLOW_FEATURE_NAMES."""
        mapping = cls.extract_feature_dict(flow)
        return [float(mapping[name]) for name in FLOW_FEATURE_NAMES]

    @staticmethod
    def get_schema() -> Dict[str, Any]:
        return {
            "schema_version": FLOW_FEATURE_SCHEMA_VERSION,
            "feature_count": len(FLOW_FEATURE_SPEC),
            "feature_names": list(FLOW_FEATURE_NAMES),
            "features": [
                {"index": idx, "name": name, "dtype": dtype, "description": desc}
                for idx, (name, dtype, desc) in enumerate(FLOW_FEATURE_SPEC)
            ],
            "missing_and_edge_rules": {
                "single_packet_or_zero_duration_rates": 0.0,
                "zero_forward_packet_or_byte_ratios": 0.0,
                "missing_timestamps_duration_s": 0.0,
                "non_tcp_flags": 0,
                "max_unique_dns_domains_per_flow": _MAX_DOMAINS_PER_FLOW,
            },
        }

    def get_flow_features(
        self,
        *,
        limit: int = 200,
        min_packets: int = 1,
        only_closed: bool = False,
        expire_before_read: bool = True,
    ) -> Dict[str, Any]:
        """Export bounded, ML-ready feature records and numeric vectors without payloads."""
        if expire_before_read and self._last_packet_ts > 0.0:
            self.expire_stale_flows()

        min_pkts = max(1, int(min_packets))
        cap = max(1, int(limit))
        records: List[Dict[str, Any]] = []

        for flow in reversed(self._flows.values()):
            total_pkts = flow["fwd_packets"] + flow["bwd_packets"]
            if total_pkts < min_pkts:
                continue
            if only_closed and not flow["is_closed"]:
                continue

            feat_dict = self.extract_feature_dict(flow)
            feat_vec = [float(feat_dict[name]) for name in FLOW_FEATURE_NAMES]
            records.append(
                {
                    "flow_id": flow["flow_id"],
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "protocol": flow["protocol"],
                    "app": flow["app"],
                    "sni": flow["sni"],
                    "features": feat_dict,
                    "vector": feat_vec,
                }
            )
            if len(records) >= cap:
                break

        return {
            "schema_version": FLOW_FEATURE_SCHEMA_VERSION,
            "feature_count": len(FLOW_FEATURE_NAMES),
            "retained_flows": len(self._flows),
            "total_flows_seen": self._total_flows_seen,
            "evicted_flows": self._evicted_flows,
            "expired_flows": self._expired_flows,
            "count": len(records),
            "flows": records,
        }
