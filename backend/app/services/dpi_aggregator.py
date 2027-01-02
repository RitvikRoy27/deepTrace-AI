from __future__ import annotations

from collections import OrderedDict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

VALID_INSPECTION_SOURCES = frozenset(
    {
        "NONE",
        "PORT_FALLBACK",
        "TLS_SNI",
        "HTTP_HOST",
        "DNS_QUERY",
        "QUIC_SNI",
        "ICMP_HEADER",
        "ARP_HEADER",
    }
)
VALID_FLOW_STATES = frozenset({"active", "closed", "blocked"})
VALID_DOMAIN_SOURCES = frozenset({"all", "dns", "tls", "http", "quic"})
VALID_PROTOCOL_KINDS = frozenset({"all", "icmp", "icmpv6", "arp", "unsupported"})
_FLOW_PROTOCOLS = frozenset({"TCP", "UDP", "IPv6-TCP", "IPv6-UDP"})
_UNCLASSIFIED_APPS = frozenset({"", "Unknown", "Other"})
_HOST_SOURCES = frozenset({"TLS_SNI", "HTTP_HOST", "QUIC_SNI"})


def _empty_protocol_stats() -> Dict[str, Any]:
    return {
        "ip_versions": {
            "ipv4": {"packets": 0, "bytes": 0},
            "ipv6": {"packets": 0, "bytes": 0},
            "non_ip": {"packets": 0, "bytes": 0},
        },
        "protocols": {
            "tcp": {"packets": 0, "bytes": 0},
            "udp": {"packets": 0, "bytes": 0},
            "icmp": {"packets": 0, "bytes": 0},
            "icmpv6": {"packets": 0, "bytes": 0},
            "arp": {"packets": 0, "bytes": 0, "requests": 0, "replies": 0},
            "other_ethertype": {"packets": 0, "bytes": 0},
            "unsupported": {"packets": 0, "bytes": 0},
        },
        "flows": {
            "ipv4_flows": 0,
            "ipv6_flows": 0,
            "tcp_flows": 0,
            "udp_flows": 0,
            "active_flows": 0,
            "total_flows_seen": 0,
        },
        "ethertypes": [],
        "unsupported_breakdown": [],
    }


def _canonical_flow_key(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    protocol: str,
) -> Tuple[str, str, int, str, int]:
    """Return direction-independent key matching C++ FiveTuple::canonical()."""
    fwd = (src_ip, src_port, dst_ip, dst_port)
    rev = (dst_ip, dst_port, src_ip, src_port)
    if fwd <= rev:
        return (protocol, src_ip, src_port, dst_ip, dst_port)
    return (protocol, dst_ip, dst_port, src_ip, src_port)


def _format_flow_id(key: Tuple[str, str, int, str, int]) -> str:
    protocol, ip_a, port_a, ip_b, port_b = key
    return f"{protocol}|{ip_a}:{port_a}<->{ip_b}:{port_b}"


def _safe_nonneg_int(value: Any, default: int = 0) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed >= 0 else 0


class DpiAggregator:
    """Bounded in-memory aggregator for C++ DPI telemetry events."""

    def __init__(
        self,
        max_flows: int = 1000,
        max_dns_records: int = 300,
        max_host_records: int = 300,
        max_apps: int = 128,
        max_domains: int = 500,
        max_icmp_records: int = 200,
        max_arp_records: int = 200,
        max_unsupported_records: int = 200,
    ) -> None:
        self._max_flows = max(1, max_flows)
        self._max_apps = max(1, max_apps)
        self._max_domains = max(1, max_domains)

        self._flows: OrderedDict[Tuple[str, str, int, str, int], Dict[str, Any]] = (
            OrderedDict()
        )
        self._dns_records: Deque[Dict[str, Any]] = deque(maxlen=max(1, max_dns_records))
        self._host_records: Deque[Dict[str, Any]] = deque(
            maxlen=max(1, max_host_records)
        )
        self._icmp_records: Deque[Dict[str, Any]] = deque(
            maxlen=max(1, max_icmp_records)
        )
        self._arp_records: Deque[Dict[str, Any]] = deque(maxlen=max(1, max_arp_records))
        self._unsupported_records: Deque[Dict[str, Any]] = deque(
            maxlen=max(1, max_unsupported_records)
        )

        self._cpp_app_breakdown: List[Dict[str, Any]] = []
        self._cpp_top_domains: List[Dict[str, Any]] = []
        self._cpp_protocol_stats: Optional[Dict[str, Any]] = None
        self._live_proto_counts: Dict[str, Any] = _empty_protocol_stats()
        self._live_ethertypes: Dict[str, Dict[str, Any]] = {}
        self._live_unsupported: Dict[str, Dict[str, Any]] = {}
        self._total_flows_seen: int = 0
        self._has_cpp_stats: bool = False

        # Cumulative bounded detection counters (retained accurately even as deques roll over)
        self._sni_detections: int = 0
        self._http_host_detections: int = 0
        self._quic_sni_detections: int = 0
        self._dns_query_count: int = 0
        self._blocked_packets: int = 0

    def clear(self) -> None:
        """Reset all aggregated inspection state when starting a fresh session."""
        self._flows.clear()
        self._dns_records.clear()
        self._host_records.clear()
        self._icmp_records.clear()
        self._arp_records.clear()
        self._unsupported_records.clear()
        self._cpp_app_breakdown = []
        self._cpp_top_domains = []
        self._cpp_protocol_stats = None
        self._live_proto_counts = _empty_protocol_stats()
        self._live_ethertypes = {}
        self._live_unsupported = {}
        self._total_flows_seen = 0
        self._has_cpp_stats = False
        self._sni_detections = 0
        self._http_host_detections = 0
        self._quic_sni_detections = 0
        self._dns_query_count = 0
        self._blocked_packets = 0

    def _record_live_ethertype(self, ether_type: str, ether_name: str, size: int, supported: bool) -> None:
        if not ether_type:
            return
        entry = self._live_ethertypes.get(ether_type)
        if entry is None:
            if len(self._live_ethertypes) >= 64:
                return
            entry = {
                "ether_type": ether_type,
                "name": ether_name or ether_type,
                "packets": 0,
                "bytes": 0,
                "supported": supported,
            }
            self._live_ethertypes[ether_type] = entry
        entry["packets"] += 1
        entry["bytes"] += size

    def _record_live_unsupported(self, label: str, size: int) -> None:
        entry = self._live_unsupported.get(label)
        if entry is None:
            if len(self._live_unsupported) >= 64:
                return
            entry = {"label": label, "packets": 0, "bytes": 0}
            self._live_unsupported[label] = entry
        entry["packets"] += 1
        entry["bytes"] += size

    def observe_packet(self, pkt: Dict[str, Any]) -> None:
        """Fold a single normalized C++ packet record into bounded DPI & protocol state."""
        src_ip = str(pkt.get("src_ip", ""))
        dst_ip = str(pkt.get("dst_ip", ""))
        src_port = _safe_nonneg_int(pkt.get("src_port", 0))
        dst_port = _safe_nonneg_int(pkt.get("dst_port", 0))
        protocol = str(pkt.get("protocol", "OTHER"))
        size = _safe_nonneg_int(pkt.get("size", 0))
        payload_len = _safe_nonneg_int(pkt.get("payload_len", 0))
        action = str(pkt.get("action", "FORWARD"))
        app = str(pkt.get("app", "Unknown")) or "Unknown"
        sni = str(pkt.get("sni", ""))
        source = str(pkt.get("inspection_source", "NONE")) or "NONE"
        tcp_flags = str(pkt.get("tcp_flags", ""))
        ts = str(pkt.get("timestamp", ""))
        pkt_id = _safe_nonneg_int(pkt.get("id", 0))
        ip_version = _safe_nonneg_int(
            pkt.get("ip_version", 6 if protocol.startswith("IPv6") or ":" in src_ip else (4 if protocol in ("TCP", "UDP", "ICMP") else 0))
        )

        if action == "DROP":
            self._blocked_packets += 1

        # Interim live protocol accounting (superseded by authoritative C++ stats when available)
        ip_buckets = self._live_proto_counts["ip_versions"]
        proto_buckets = self._live_proto_counts["protocols"]
        if ip_version == 4:
            ip_buckets["ipv4"]["packets"] += 1
            ip_buckets["ipv4"]["bytes"] += size
        elif ip_version == 6:
            ip_buckets["ipv6"]["packets"] += 1
            ip_buckets["ipv6"]["bytes"] += size
        else:
            ip_buckets["non_ip"]["packets"] += 1
            ip_buckets["non_ip"]["bytes"] += size

        ether_type = str(pkt.get("ether_type", ""))
        ether_name = str(pkt.get("ether_type_name", ""))
        if not ether_type:
            if ip_version == 4:
                ether_type, ether_name = "0x0800", "IPv4"
            elif ip_version == 6:
                ether_type, ether_name = "0x86dd", "IPv6"
            elif protocol == "ARP":
                ether_type, ether_name = "0x0806", "ARP"

        # Separate flow-oriented TCP/UDP traffic from control/non-flow protocols
        if protocol in _FLOW_PROTOCOLS:
            self._record_live_ethertype(ether_type, ether_name, size, True)
            if protocol in ("TCP", "IPv6-TCP"):
                proto_buckets["tcp"]["packets"] += 1
                proto_buckets["tcp"]["bytes"] += size
            else:
                proto_buckets["udp"]["packets"] += 1
                proto_buckets["udp"]["bytes"] += size

            discovered_domain = self._update_flow(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=protocol,
                ip_version=ip_version or 4,
                size=size,
                payload_len=payload_len,
                action=action,
                app=app,
                sni=sni,
                source=source,
                tcp_flags=tcp_flags,
                ts=ts,
                pkt_id=pkt_id,
            )

            if source == "DNS_QUERY" or (app == "DNS" and sni):
                is_dns_error_resp = (
                    pkt.get("dns_qr") == 1 and pkt.get("dns_rcode") in (2, 3)
                )
                if (discovered_domain or not sni) and not is_dns_error_resp:
                    self._dns_query_count += 1
                if sni and (discovered_domain or is_dns_error_resp):
                    self._dns_records.append(
                        {
                            "packet_id": pkt_id,
                            "timestamp": ts,
                            "domain": sni,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "src_port": src_port,
                            "dst_port": dst_port,
                            "protocol": protocol,
                            "dns_qr": pkt.get("dns_qr"),
                            "dns_rcode": pkt.get("dns_rcode"),
                            "dns_qtype": pkt.get("dns_qtype"),
                            "size": size,
                            "payload_len": payload_len,
                            "action": action,
                        }
                    )
            elif sni and discovered_domain and source in _HOST_SOURCES:
                if source == "TLS_SNI":
                    self._sni_detections += 1
                elif source == "HTTP_HOST":
                    self._http_host_detections += 1
                elif source == "QUIC_SNI":
                    self._quic_sni_detections += 1

                self._host_records.append(
                    {
                        "packet_id": pkt_id,
                        "timestamp": ts,
                        "host": sni,
                        "app": app,
                        "inspection_source": source,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "protocol": protocol,
                        "tcp_flags": tcp_flags,
                        "size": size,
                        "payload_len": payload_len,
                        "action": action,
                    }
                )
            return

        if protocol in ("ICMP", "ICMPv6"):
            self._record_live_ethertype(ether_type, ether_name, size, True)
            key = "icmpv6" if protocol == "ICMPv6" else "icmp"
            proto_buckets[key]["packets"] += 1
            proto_buckets[key]["bytes"] += size
            self._icmp_records.append(
                {
                    "packet_id": pkt_id,
                    "timestamp": ts,
                    "ip_version": 6 if protocol == "ICMPv6" else 4,
                    "protocol": protocol,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "icmp_type": _safe_nonneg_int(pkt.get("icmp_type", 0)),
                    "icmp_code": _safe_nonneg_int(pkt.get("icmp_code", 0)),
                    "icmp_id": pkt.get("icmp_id"),
                    "icmp_seq": pkt.get("icmp_seq"),
                    "size": size,
                    "payload_len": payload_len,
                }
            )
            return

        if protocol == "ARP":
            self._record_live_ethertype(ether_type or "0x0806", ether_name or "ARP", size, True)
            arp_op = str(pkt.get("arp_op", "other"))
            proto_buckets["arp"]["packets"] += 1
            proto_buckets["arp"]["bytes"] += size
            if arp_op == "request":
                proto_buckets["arp"]["requests"] += 1
            elif arp_op == "reply":
                proto_buckets["arp"]["replies"] += 1
            self._arp_records.append(
                {
                    "packet_id": pkt_id,
                    "timestamp": ts,
                    "arp_op": arp_op,
                    "arp_opcode": _safe_nonneg_int(pkt.get("arp_opcode", 0)),
                    "sender_mac": str(pkt.get("sender_mac", "")),
                    "sender_ip": str(pkt.get("sender_ip", src_ip)),
                    "target_mac": str(pkt.get("target_mac", "")),
                    "target_ip": str(pkt.get("target_ip", dst_ip)),
                    "size": size,
                }
            )
            return

        # Unsupported IP protocol or non-IP EtherType
        is_supported_et = ether_type in ("0x0800", "0x86dd", "0x0806")
        if not is_supported_et:
            proto_buckets["other_ethertype"]["packets"] += 1
            proto_buckets["other_ethertype"]["bytes"] += size
        self._record_live_ethertype(ether_type or "unknown", ether_name or protocol, size, is_supported_et)
        proto_buckets["unsupported"]["packets"] += 1
        proto_buckets["unsupported"]["bytes"] += size
        label = (
            f"EtherType {ether_name}"
            if not is_supported_et and ether_name
            else protocol
        )
        self._record_live_unsupported(label, size)
        self._unsupported_records.append(
            {
                "packet_id": pkt_id,
                "timestamp": ts,
                "ip_version": ip_version,
                "protocol": protocol,
                "ether_type": ether_type,
                "ether_type_name": ether_name or protocol,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "size": size,
            }
        )

    def _update_flow(
        self,
        *,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        protocol: str,
        ip_version: int,
        size: int,
        payload_len: int,
        action: str,
        app: str,
        sni: str,
        source: str,
        tcp_flags: str,
        ts: str,
        pkt_id: int,
    ) -> bool:
        key = _canonical_flow_key(src_ip, src_port, dst_ip, dst_port, protocol)
        flow = self._flows.get(key)
        prev_sni = "" if flow is None else flow["sni"]
        if flow is None:
            if len(self._flows) >= self._max_flows:
                self._flows.popitem(last=False)
            flow = {
                "flow_id": _format_flow_id(key),
                "ip_version": ip_version,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "app": app,
                "sni": sni,
                "inspection_source": source,
                "action": action,
                "state": "blocked" if action == "DROP" else "active",
                "packets": 0,
                "bytes": 0,
                "payload_bytes": 0,
                "packets_out": 0,
                "packets_in": 0,
                "bytes_out": 0,
                "bytes_in": 0,
                "tcp_flags_seen": [],
                "first_seen": ts,
                "last_seen": ts,
                "last_packet_id": pkt_id,
            }
            self._flows[key] = flow
        else:
            self._flows.move_to_end(key)

        is_outbound = src_ip == flow["src_ip"] and src_port == flow["src_port"]
        flow["packets"] += 1
        flow["bytes"] += size
        flow["payload_bytes"] += payload_len
        if is_outbound:
            flow["packets_out"] += 1
            flow["bytes_out"] += size
        else:
            flow["packets_in"] += 1
            flow["bytes_in"] += size

        if ts:
            if not flow["first_seen"]:
                flow["first_seen"] = ts
            flow["last_seen"] = ts
        flow["last_packet_id"] = pkt_id

        if tcp_flags and tcp_flags not in flow["tcp_flags_seen"] and len(flow["tcp_flags_seen"]) < 16:
            flow["tcp_flags_seen"].append(tcp_flags)

        if action == "DROP":
            flow["action"] = "DROP"
            flow["state"] = "blocked"
        elif flow["state"] != "blocked" and ("FIN" in tcp_flags or "RST" in tcp_flags):
            flow["state"] = "closed"

        # Upgrade classification smoothly from unknown/port-fallback to named/SNI/Host
        if flow["app"] in _UNCLASSIFIED_APPS and app not in _UNCLASSIFIED_APPS:
            flow["app"] = app
        if sni and (not flow["sni"] or (source == "DNS_QUERY" and sni != flow["sni"])):
            flow["sni"] = sni
            if app not in _UNCLASSIFIED_APPS:
                flow["app"] = app
        if flow["inspection_source"] in ("NONE", "PORT_FALLBACK") and source not in (
            "NONE",
            "PORT_FALLBACK",
        ):
            flow["inspection_source"] = source
        elif flow["inspection_source"] == "NONE" and source != "NONE":
            flow["inspection_source"] = source

        return bool(sni and sni != prev_sni)

    def observe_stats(self, event: Dict[str, Any]) -> None:
        """Consume authoritative app_breakdown and top_domains from C++ stats events."""
        self._has_cpp_stats = True
        flows_seen = _safe_nonneg_int(event.get("total_flows_seen", 0))
        if flows_seen >= self._total_flows_seen:
            self._total_flows_seen = flows_seen

        raw_apps = event.get("app_breakdown")
        if isinstance(raw_apps, list):
            normalized_apps: List[Dict[str, Any]] = []
            for item in raw_apps[: self._max_apps]:
                if not isinstance(item, dict):
                    continue
                normalized_apps.append(
                    {
                        "app": str(item.get("app", "Unknown")) or "Unknown",
                        "flows": _safe_nonneg_int(item.get("flows", 0)),
                        "packets": _safe_nonneg_int(item.get("packets", 0)),
                        "bytes": _safe_nonneg_int(item.get("bytes", 0)),
                    }
                )
            normalized_apps.sort(
                key=lambda x: (x["packets"], x["bytes"], x["flows"]), reverse=True
            )
            self._cpp_app_breakdown = normalized_apps

        raw_domains = event.get("top_domains")
        if isinstance(raw_domains, list):
            normalized_domains: List[Dict[str, Any]] = []
            for item in raw_domains[: self._max_domains]:
                if not isinstance(item, dict):
                    continue
                domain = str(item.get("domain", "")).strip()
                if not domain:
                    continue
                normalized_domains.append(
                    {
                        "domain": domain,
                        "app": str(item.get("app", "Unknown")) or "Unknown",
                        "flows": _safe_nonneg_int(item.get("flows", 0)),
                        "packets": _safe_nonneg_int(item.get("packets", 0)),
                        "bytes": _safe_nonneg_int(item.get("bytes", 0)),
                    }
                )
            normalized_domains.sort(
                key=lambda x: (x["packets"], x["bytes"], x["flows"]), reverse=True
            )
            self._cpp_top_domains = normalized_domains

        raw_proto = event.get("protocol_stats")
        if isinstance(raw_proto, dict):
            self._cpp_protocol_stats = self._normalize_protocol_stats(raw_proto)

    def _normalize_protocol_stats(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        norm = _empty_protocol_stats()

        ip_raw = raw.get("ip_versions") or {}
        if isinstance(ip_raw, dict):
            for key in ("ipv4", "ipv6", "non_ip"):
                bucket = ip_raw.get(key) or {}
                if isinstance(bucket, dict):
                    norm["ip_versions"][key] = {
                        "packets": _safe_nonneg_int(bucket.get("packets", 0)),
                        "bytes": _safe_nonneg_int(bucket.get("bytes", 0)),
                    }

        proto_raw = raw.get("protocols") or {}
        if isinstance(proto_raw, dict):
            for key in ("tcp", "udp", "icmp", "icmpv6", "other_ethertype", "unsupported"):
                bucket = proto_raw.get(key) or {}
                if isinstance(bucket, dict):
                    norm["protocols"][key] = {
                        "packets": _safe_nonneg_int(bucket.get("packets", 0)),
                        "bytes": _safe_nonneg_int(bucket.get("bytes", 0)),
                    }
            arp_bucket = proto_raw.get("arp") or {}
            if isinstance(arp_bucket, dict):
                norm["protocols"]["arp"] = {
                    "packets": _safe_nonneg_int(arp_bucket.get("packets", 0)),
                    "bytes": _safe_nonneg_int(arp_bucket.get("bytes", 0)),
                    "requests": _safe_nonneg_int(arp_bucket.get("requests", 0)),
                    "replies": _safe_nonneg_int(arp_bucket.get("replies", 0)),
                }

        flows_raw = raw.get("flows") or {}
        if isinstance(flows_raw, dict):
            for key in (
                "ipv4_flows",
                "ipv6_flows",
                "tcp_flows",
                "udp_flows",
                "active_flows",
                "total_flows_seen",
            ):
                norm["flows"][key] = _safe_nonneg_int(flows_raw.get(key, 0))

        et_raw = raw.get("ethertypes") or []
        if isinstance(et_raw, list):
            eth_list = []
            for item in et_raw[:64]:
                if not isinstance(item, dict):
                    continue
                eth_list.append(
                    {
                        "ether_type": str(item.get("ether_type", "")),
                        "name": str(item.get("name", "")),
                        "packets": _safe_nonneg_int(item.get("packets", 0)),
                        "bytes": _safe_nonneg_int(item.get("bytes", 0)),
                        "supported": bool(item.get("supported", False)),
                    }
                )
            norm["ethertypes"] = eth_list

        unsup_raw = raw.get("unsupported_breakdown") or []
        if isinstance(unsup_raw, list):
            unsup_list = []
            for item in unsup_raw[:64]:
                if not isinstance(item, dict):
                    continue
                unsup_list.append(
                    {
                        "label": str(item.get("label", "Unsupported")),
                        "packets": _safe_nonneg_int(item.get("packets", 0)),
                        "bytes": _safe_nonneg_int(item.get("bytes", 0)),
                    }
                )
            norm["unsupported_breakdown"] = unsup_list

        return norm

    def _effective_protocol_stats(self) -> Dict[str, Any]:
        live_total = sum(
            v["packets"] for v in self._live_proto_counts["ip_versions"].values()
        )
        if self._cpp_protocol_stats is not None:
            cpp_total = sum(
                v["packets"] for v in self._cpp_protocol_stats["ip_versions"].values()
            )
            if cpp_total >= live_total:
                return self._cpp_protocol_stats

        live = {
            "ip_versions": {
                k: dict(v) for k, v in self._live_proto_counts["ip_versions"].items()
            },
            "protocols": {
                k: dict(v) for k, v in self._live_proto_counts["protocols"].items()
            },
            "flows": {
                "ipv4_flows": sum(1 for f in self._flows.values() if f["ip_version"] == 4),
                "ipv6_flows": sum(1 for f in self._flows.values() if f["ip_version"] == 6),
                "tcp_flows": sum(1 for f in self._flows.values() if "TCP" in f["protocol"]),
                "udp_flows": sum(1 for f in self._flows.values() if "UDP" in f["protocol"]),
                "active_flows": sum(1 for f in self._flows.values() if f["state"] == "active"),
                "total_flows_seen": len(self._flows),
            },
            "ethertypes": sorted(
                self._live_ethertypes.values(),
                key=lambda x: x["packets"],
                reverse=True,
            ),
            "unsupported_breakdown": sorted(
                self._live_unsupported.values(),
                key=lambda x: x["packets"],
                reverse=True,
            ),
        }
        return live

    def _build_flow_fallback_apps(self) -> List[Dict[str, Any]]:
        buckets: Dict[str, Dict[str, Any]] = {}
        for flow in self._flows.values():
            app_name = flow["app"]
            entry = buckets.get(app_name)
            if entry is None:
                entry = {"app": app_name, "flows": 0, "packets": 0, "bytes": 0}
                buckets[app_name] = entry
            entry["flows"] += 1
            entry["packets"] += flow["packets"]
            entry["bytes"] += flow["bytes"]
        result = sorted(
            buckets.values(),
            key=lambda x: (x["packets"], x["bytes"], x["flows"]),
            reverse=True,
        )
        return result[: self._max_apps]

    def _build_flow_fallback_domains(self) -> List[Dict[str, Any]]:
        buckets: Dict[str, Dict[str, Any]] = {}
        for flow in self._flows.values():
            domain = flow["sni"]
            if not domain:
                continue
            entry = buckets.get(domain)
            if entry is None:
                entry = {
                    "domain": domain,
                    "app": flow["app"],
                    "flows": 0,
                    "packets": 0,
                    "bytes": 0,
                }
                buckets[domain] = entry
            entry["flows"] += 1
            entry["packets"] += flow["packets"]
            entry["bytes"] += flow["bytes"]
        result = sorted(
            buckets.values(),
            key=lambda x: (x["packets"], x["bytes"], x["flows"]),
            reverse=True,
        )
        return result[: self._max_domains]

    def get_summary(
        self,
        *,
        status: Dict[str, Any],
        stats: Dict[str, Any],
        top_n: int = 20,
    ) -> Dict[str, Any]:
        """Build consolidated DPI summary payload without triggering new capture."""
        if self._has_cpp_stats and self._cpp_app_breakdown:
            raw_apps = self._cpp_app_breakdown
            stats_source = "cpp_engine"
        elif self._flows:
            raw_apps = self._build_flow_fallback_apps()
            stats_source = "flow_buffer"
        else:
            raw_apps = []
            stats_source = "cpp_engine" if self._has_cpp_stats else "none"

        total_app_packets = sum(item["packets"] for item in raw_apps)
        app_breakdown = [
            {
                **item,
                "share_pct": round((item["packets"] * 100.0 / total_app_packets), 2)
                if total_app_packets > 0
                else 0.0,
            }
            for item in raw_apps[:top_n]
        ]

        if self._has_cpp_stats and self._cpp_top_domains:
            top_domains = self._cpp_top_domains[:top_n]
        elif self._flows:
            top_domains = self._build_flow_fallback_domains()[:top_n]
        else:
            top_domains = []

        # Classification counts prefer C++ breakdown when populated; fall back to observed flows
        if raw_apps:
            unidentified_flows = sum(
                item["flows"]
                for item in raw_apps
                if item["app"] in _UNCLASSIFIED_APPS
            )
            total_tracked_flows = sum(item["flows"] for item in raw_apps)
            classified_flows = max(0, total_tracked_flows - unidentified_flows)
        else:
            unidentified_flows = 0
            total_tracked_flows = 0
            classified_flows = 0

        classification_rate = (
            round((classified_flows * 100.0 / total_tracked_flows), 2)
            if total_tracked_flows > 0
            else 0.0
        )

        return {
            "status": status,
            "traffic": {
                **stats,
                "total_flows_seen": max(self._total_flows_seen, len(self._flows)),
            },
            "classification": {
                "classified_flows": classified_flows,
                "unidentified_flows": unidentified_flows,
                "total_tracked_flows": total_tracked_flows,
                "classification_rate": classification_rate,
                "sni_detections": self._sni_detections,
                "http_host_detections": self._http_host_detections,
                "quic_sni_detections": self._quic_sni_detections,
                "dns_queries": self._dns_query_count,
                "blocked_packets": self._blocked_packets,
            },
            "protocol_stats": self._effective_protocol_stats(),
            "app_breakdown": app_breakdown,
            "top_domains": top_domains,
            "stats_source": stats_source,
            "buffer_limits": {
                "max_flows": self._max_flows,
                "max_dns_records": self._dns_records.maxlen or 0,
                "max_host_records": self._host_records.maxlen or 0,
                "max_icmp_records": self._icmp_records.maxlen or 0,
                "max_arp_records": self._arp_records.maxlen or 0,
                "max_unsupported_records": self._unsupported_records.maxlen or 0,
                "retained_flows": len(self._flows),
                "retained_dns_records": len(self._dns_records),
                "retained_host_records": len(self._host_records),
                "retained_icmp_records": len(self._icmp_records),
                "retained_arp_records": len(self._arp_records),
                "retained_unsupported_records": len(self._unsupported_records),
            },
        }

    def get_flows(
        self,
        *,
        limit: int = 100,
        app: Optional[str] = None,
        protocol: Optional[str] = None,
        ip_version: Optional[int] = None,
        inspection_source: Optional[str] = None,
        state: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return filtered active and recently observed bidirectional TCP/UDP flows (newest first)."""
        total_retained = len(self._flows)
        items = list(self._flows.values())

        if ip_version in (4, 6):
            items = [f for f in items if f.get("ip_version") == ip_version]

        if app and app.strip():
            target_app = app.strip().lower()
            items = [f for f in items if f["app"].lower() == target_app]

        if protocol and protocol.strip() and protocol.strip().upper() != "ALL":
            target_proto = protocol.strip().upper()
            if target_proto == "OTHER":
                items = [f for f in items if f["protocol"] not in ("TCP", "UDP")]
            else:
                items = [f for f in items if f["protocol"].upper() == target_proto]

        if inspection_source and inspection_source.strip():
            target_src = inspection_source.strip().upper()
            items = [
                f for f in items if f["inspection_source"].upper() == target_src
            ]

        if state and state.strip():
            target_state = state.strip().lower()
            items = [f for f in items if f["state"].lower() == target_state]

        if search and search.strip():
            q = search.strip().lower()
            items = [
                f
                for f in items
                if q in f["src_ip"].lower()
                or q in f["dst_ip"].lower()
                or q in str(f["src_port"])
                or q in str(f["dst_port"])
                or q in f["protocol"].lower()
                or q in f["app"].lower()
                or q in f["sni"].lower()
                or q in f["inspection_source"].lower()
            ]

        if limit > 0:
            items = items[-limit:]
        newest_first = [{**f, "tcp_flags_seen": list(f["tcp_flags_seen"])} for f in reversed(items)]
        return {
            "count": len(newest_first),
            "total_retained": total_retained,
            "flows": newest_first,
        }

    def get_domains(
        self,
        *,
        limit: int = 50,
        source: Optional[str] = None,
        app: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return aggregated domain metrics, DNS queries, and TLS SNI / HTTP Host records."""
        src_filter = (source or "all").strip().lower()
        app_filter = app.strip().lower() if app and app.strip() else None
        q = search.strip().lower() if search and search.strip() else None

        domain_source = (
            list(self._cpp_top_domains)
            if (self._has_cpp_stats and self._cpp_top_domains)
            else self._build_flow_fallback_domains()
        )
        filtered_domains = [
            d
            for d in domain_source
            if (not app_filter or d["app"].lower() == app_filter)
            and (not q or q in d["domain"].lower() or q in d["app"].lower())
        ]

        dns_items: List[Dict[str, Any]] = []
        if src_filter in ("all", "dns"):
            dns_items = [
                r
                for r in reversed(self._dns_records)
                if (not app_filter or app_filter == "dns")
                and (
                    not q
                    or q in r["domain"].lower()
                    or q in r["src_ip"].lower()
                    or q in r["dst_ip"].lower()
                )
            ]

        host_source_map = {"tls": "TLS_SNI", "http": "HTTP_HOST", "quic": "QUIC_SNI"}
        host_items: List[Dict[str, Any]] = []
        if src_filter in ("all", "tls", "http", "quic"):
            expected_src = host_source_map.get(src_filter)
            host_items = [
                r
                for r in reversed(self._host_records)
                if (not expected_src or r["inspection_source"] == expected_src)
                and (not app_filter or r["app"].lower() == app_filter)
                and (
                    not q
                    or q in r["host"].lower()
                    or q in r["app"].lower()
                    or q in r["src_ip"].lower()
                    or q in r["dst_ip"].lower()
                )
            ]

        return {
            "summary": {
                "unique_domains": len(domain_source),
                "dns_record_count": len(self._dns_records),
                "dns_query_count": self._dns_query_count,
                "tls_sni_count": self._sni_detections,
                "http_host_count": self._http_host_detections,
                "quic_sni_count": self._quic_sni_detections,
            },
            "top_domains": filtered_domains[:limit],
            "dns_queries": dns_items[:limit],
            "host_records": host_items[:limit],
        }

    def get_protocols(
        self,
        *,
        limit: int = 50,
        kind: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return protocol statistics plus bounded ICMP, ARP, and unsupported records."""
        kind_filter = (kind or "all").strip().lower()
        q = search.strip().lower() if search and search.strip() else None

        icmp_items: List[Dict[str, Any]] = []
        if kind_filter in ("all", "icmp", "icmpv6"):
            for rec in reversed(self._icmp_records):
                if kind_filter == "icmp" and rec["protocol"] != "ICMP":
                    continue
                if kind_filter == "icmpv6" and rec["protocol"] != "ICMPv6":
                    continue
                if q and not (
                    q in rec["src_ip"].lower()
                    or q in rec["dst_ip"].lower()
                    or q in rec["protocol"].lower()
                    or q in str(rec["icmp_type"])
                ):
                    continue
                icmp_items.append(rec)

        arp_items: List[Dict[str, Any]] = []
        if kind_filter in ("all", "arp"):
            for rec in reversed(self._arp_records):
                if q and not (
                    q in rec["sender_ip"].lower()
                    or q in rec["target_ip"].lower()
                    or q in rec["sender_mac"].lower()
                    or q in rec["target_mac"].lower()
                    or q in rec["arp_op"].lower()
                ):
                    continue
                arp_items.append(rec)

        unsup_items: List[Dict[str, Any]] = []
        if kind_filter in ("all", "unsupported"):
            for rec in reversed(self._unsupported_records):
                if q and not (
                    q in rec["protocol"].lower()
                    or q in rec["ether_type"].lower()
                    or q in rec["ether_type_name"].lower()
                    or q in rec["src_ip"].lower()
                    or q in rec["dst_ip"].lower()
                ):
                    continue
                unsup_items.append(rec)

        return {
            "protocol_stats": self._effective_protocol_stats(),
            "icmp_records": icmp_items[:limit],
            "arp_records": arp_items[:limit],
            "unsupported_records": unsup_items[:limit],
        }

    def snapshot_telemetry_for_correlation(self) -> Dict[str, Any]:
        """Return safe shallow copies of bounded telemetry records for alert investigation."""
        return {
            "flows": [
                {**f, "tcp_flags_seen": list(f["tcp_flags_seen"])}
                for f in self._flows.values()
            ],
            "dns_records": [dict(r) for r in self._dns_records],
            "host_records": [dict(r) for r in self._host_records],
            "icmp_records": [dict(r) for r in self._icmp_records],
            "arp_records": [dict(r) for r in self._arp_records],
            "buffer_limits": {
                "max_flows": self._max_flows,
                "retained_flows": len(self._flows),
                "max_dns_records": self._dns_records.maxlen or 0,
                "retained_dns_records": len(self._dns_records),
                "max_host_records": self._host_records.maxlen or 0,
                "retained_host_records": len(self._host_records),
                "max_icmp_records": self._icmp_records.maxlen or 0,
                "retained_icmp_records": len(self._icmp_records),
                "max_arp_records": self._arp_records.maxlen or 0,
                "retained_arp_records": len(self._arp_records),
            },
        }
