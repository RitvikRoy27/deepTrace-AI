export const LIVE_MONITOR_FILTERS = [
  { id: "ALL", label: "All" },
  { id: "IPV4", label: "IPv4" },
  { id: "IPV6", label: "IPv6" },
  { id: "TCP", label: "TCP" },
  { id: "UDP", label: "UDP" },
  { id: "ICMP", label: "ICMP" },
  { id: "ARP", label: "ARP" },
  { id: "OTHER", label: "Other" },
];

export const EXPLICIT_SUPPORTED_PROTOCOLS = new Set([
  "TCP",
  "UDP",
  "IPv6-TCP",
  "IPv6-UDP",
  "ICMP",
  "ICMPv6",
  "ARP",
]);

export function matchesProtocolFilter(pkt, filterId = "ALL") {
  if (!pkt) return false;
  const target = String(filterId || "ALL").toUpperCase();
  const proto = String(pkt.protocol || "");
  const protoUpper = proto.toUpperCase();
  const ipVer = Number(pkt.ip_version || 0);

  if (target === "ALL") return true;
  if (target === "IPV4") return ipVer === 4;
  if (target === "IPV6") return ipVer === 6;
  if (target === "TCP") return protoUpper === "TCP" || protoUpper === "IPV6-TCP";
  if (target === "UDP") return protoUpper === "UDP" || protoUpper === "IPV6-UDP";
  if (target === "ICMP") return protoUpper === "ICMP" || protoUpper === "ICMPV6";
  if (target === "ARP") return protoUpper === "ARP";
  if (target === "OTHER") return !EXPLICIT_SUPPORTED_PROTOCOLS.has(proto);

  return protoUpper === target;
}

export function matchesPacketSearch(pkt, searchQuery = "") {
  const q = String(searchQuery || "").trim().toLowerCase();
  if (!q) return true;
  if (!pkt) return false;

  const fields = [
    pkt.src_ip,
    pkt.dst_ip,
    pkt.src_port,
    pkt.dst_port,
    pkt.protocol,
    pkt.app,
    pkt.sni,
    pkt.tcp_flags,
    pkt.inspection_source,
    pkt.ether_type,
    pkt.ether_type_name,
    pkt.arp_op,
    pkt.sender_ip,
    pkt.target_ip,
  ];

  return fields.some((val) => val != null && String(val).toLowerCase().includes(q));
}

export function matchesPacketFilter(pkt, filterId = "ALL", searchQuery = "") {
  return matchesProtocolFilter(pkt, filterId) && matchesPacketSearch(pkt, searchQuery);
}
