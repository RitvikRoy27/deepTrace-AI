import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CloseIcon, RefreshIcon } from "../components/Icons.jsx";
import {
  fetchMonitorInterfaces,
  fetchMonitorPackets,
  fetchMonitorStats,
  fetchMonitorStatus,
  MONITOR_STREAM_ENDPOINT,
  startMonitor,
  stopMonitor,
} from "../services/api.js";
import { LIVE_MONITOR_FILTERS, matchesPacketFilter } from "../utils/packetFilters.js";

const DNS_RCODE_LABELS = {
  0: "NOERROR",
  1: "FORMERR",
  2: "SERVFAIL",
  3: "NXDOMAIN",
  5: "REFUSED",
};

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatPacketTime(tsSec, tsUsec) {
  if (!tsSec) return "—";
  const d = new Date(tsSec * 1000 + Math.floor((tsUsec || 0) / 1000));
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${d.toLocaleTimeString([], { hour12: false })}.${ms}`;
}

function buildPacketInfo(pkt) {
  if (pkt.protocol === "ARP") {
    const op = (pkt.arp_op || "").toLowerCase();
    if (op === "request") {
      return `Who has ${pkt.target_ip || "?"}? Tell ${pkt.sender_ip || pkt.sender_mac || "?"}`;
    }
    if (op === "reply") {
      return `${pkt.sender_ip || "?"} is at ${pkt.sender_mac || "?"}`;
    }
    return `ARP ${pkt.arp_op || ""}`.trim();
  }

  if (pkt.protocol === "ICMP" || pkt.protocol === "ICMPv6") {
    const t = pkt.icmp_type;
    const c = pkt.icmp_code;
    const isEchoReq = (pkt.protocol === "ICMP" && t === 8) || (pkt.protocol === "ICMPv6" && t === 128);
    const isEchoRep = (pkt.protocol === "ICMP" && t === 0) || (pkt.protocol === "ICMPv6" && t === 129);
    const label = isEchoReq
      ? "Echo (ping) request"
      : isEchoRep
        ? "Echo (ping) reply"
        : `Type ${t}, Code ${c}`;
    return pkt.icmp_id != null ? `${label} id=${pkt.icmp_id}, seq=${pkt.icmp_seq}` : label;
  }

  const parts = [];
  if (pkt.src_port || pkt.dst_port) {
    parts.push(`${pkt.src_port} → ${pkt.dst_port}`);
  }
  if (pkt.tcp_flags && pkt.tcp_flags !== "none") {
    parts.push(`[${pkt.tcp_flags}]`);
  }
  if (pkt.dns_qr != null) {
    const role = pkt.dns_qr === 1 ? "DNS Response" : "DNS Query";
    const rc =
      pkt.dns_qr === 1 && pkt.dns_rcode != null
        ? ` ${DNS_RCODE_LABELS[pkt.dns_rcode] || `RCODE=${pkt.dns_rcode}`}`
        : "";
    parts.push(`${role}${rc}${pkt.sni ? ` ${pkt.sni}` : ""}`);
  } else {
    if (pkt.app && pkt.app !== "Unknown") parts.push(`App: ${pkt.app}`);
    if (pkt.sni) parts.push(`SNI: ${pkt.sni}`);
  }
  if (pkt.action === "DROP") parts.push("[DROPPED]");
  if (pkt.unsupported && pkt.ether_type_name) parts.push(`EtherType: ${pkt.ether_type_name}`);

  return parts.join(" ") || `Len=${pkt.payload_len ?? pkt.size}`;
}

function getRowColorClass(pkt, isSelected) {
  if (isSelected) {
    return "bg-[#304671]/65 text-dark-on-surface";
  }
  if (pkt.action === "DROP" || String(pkt.tcp_flags || "").includes("RST")) {
    return "bg-[#93000A]/20 hover:bg-[#93000A]/30";
  }
  if (pkt.protocol === "ARP") {
    return "bg-[#2C2412]/45 hover:bg-[#3A2F16]/60";
  }
  if (pkt.protocol === "ICMP" || pkt.protocol === "ICMPv6") {
    return "bg-[#3D2A05]/25 hover:bg-[#3D2A05]/40";
  }
  if (String(pkt.protocol).startsWith("IPv6")) {
    return "bg-[#304671]/20 hover:bg-[#304671]/35";
  }
  if (pkt.protocol === "UDP") {
    return "bg-[#0D3B29]/22 hover:bg-[#0D3B29]/36";
  }
  if (pkt.protocol === "TCP") {
    return "bg-[#191B23]/95 hover:bg-[#272A31]";
  }
  return "bg-[#191B23]/95 hover:bg-[#272A31]";
}

function DetailSection({ title, defaultOpen = true, children }) {
  return (
    <details
      open={defaultOpen}
      className="rounded border border-dark-outline-variant/50 bg-dark-surface-container-lowest/90"
    >
      <summary className="cursor-pointer select-none px-3 py-2 font-label text-[12px] font-medium text-dark-primary hover:bg-dark-surface-container-high/60">
        {title}
      </summary>
      <div className="border-t border-dark-outline-variant/40 px-3 py-2.5 font-mono text-[12px] text-dark-on-surface-variant">
        {children}
      </div>
    </details>
  );
}

export default function LiveMonitorPage() {
  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState("");
  const [loadingInterfaces, setLoadingInterfaces] = useState(true);

  const [monitorStatus, setMonitorStatus] = useState(null);
  const [stats, setStats] = useState(null);
  const [packets, setPackets] = useState([]);
  const [streamConnected, setStreamConnected] = useState(false);

  const [viewPaused, setViewPaused] = useState(false);
  const [selectedPacket, setSelectedPacket] = useState(null);
  const [detailsOpen, setDetailsOpen] = useState(false);

  const [actionLoading, setActionLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");

  const [protocolFilter, setProtocolFilter] = useState("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const packetFetchSeqRef = useRef(0);

  const loadFilteredPackets = useCallback(async (filterId) => {
    const reqSeq = ++packetFetchSeqRef.current;
    try {
      const packetData = await fetchMonitorPackets({
        limit: 250,
        protocol: filterId,
      });
      if (reqSeq === packetFetchSeqRef.current) {
        setPackets(packetData?.packets || []);
      }
    } catch {
      // Preserve existing packets and rely on SSE / status error handling
    }
  }, []);

  const loadInterfaces = useCallback(async () => {
    setLoadingInterfaces(true);
    try {
      const data = await fetchMonitorInterfaces();
      const list = data?.interfaces || [];
      setInterfaces(list);
      setSelectedInterface((prev) => {
        if (prev && list.some((i) => i.index === prev)) return prev;
        const wifi = list.find((i) => i.name.toLowerCase().includes("wi-fi"));
        return wifi ? wifi.index : list[0]?.index || "";
      });
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Failed to load capture interfaces."
      );
    } finally {
      setLoadingInterfaces(false);
    }
  }, []);

  const loadInitialState = useCallback(async () => {
    try {
      const [statusData, statsData, packetData] = await Promise.all([
        fetchMonitorStatus(),
        fetchMonitorStats(),
        fetchMonitorPackets({ limit: 250 }),
      ]);
      setMonitorStatus(statusData);
      setStats(statsData);
      setPackets(packetData?.packets || []);
      if (statusData?.interface?.index) {
        setSelectedInterface(statusData.interface.index);
      }
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Unable to reach monitor backend."
      );
    }
  }, []);

  useEffect(() => {
    loadInterfaces();
    loadInitialState();
  }, [loadInterfaces, loadInitialState]);

  useEffect(() => {
    const streamParams = new URLSearchParams({ limit: "250" });
    if (protocolFilter && protocolFilter !== "ALL") {
      streamParams.set("protocol", protocolFilter);
    }
    const source = new EventSource(`${MONITOR_STREAM_ENDPOINT}?${streamParams.toString()}`);
    source.onopen = () => setStreamConnected(true);
    source.addEventListener("snapshot", (event) => {
      try {
        const payload = JSON.parse(event.data);
        if (payload.status) setMonitorStatus(payload.status);
        if (payload.stats) setStats(payload.stats);
        if (!viewPaused && Array.isArray(payload.packets)) {
          setPackets(payload.packets);
        }
        setStreamConnected(true);
      } catch {
        // Ignore malformed SSE payload
      }
    });
    source.onerror = () => setStreamConnected(false);
    return () => source.close();
  }, [protocolFilter, viewPaused]);

  const handleStart = async () => {
    if (!selectedInterface) return;
    setActionLoading(true);
    setErrorMessage("");
    setSelectedPacket(null);
    setDetailsOpen(false);
    setViewPaused(false);
    try {
      const result = await startMonitor(selectedInterface);
      if (result?.status) setMonitorStatus(result.status);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to start capture.");
    } finally {
      setActionLoading(false);
    }
  };

  const handleStop = async () => {
    setActionLoading(true);
    setErrorMessage("");
    try {
      const result = await stopMonitor();
      if (result?.status) setMonitorStatus(result.status);
      if (result?.stats) setStats(result.stats);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to stop capture.");
    } finally {
      setActionLoading(false);
    }
  };

  const handleResumeLive = async () => {
    setViewPaused(false);
    await loadFilteredPackets(protocolFilter);
  };

  const handleSelectFilter = (nextFilter) => {
    setProtocolFilter(nextFilter);
    if (!viewPaused) {
      loadFilteredPackets(nextFilter);
    }
  };

  const captureStatus = monitorStatus?.capture_status || "idle";
  const isActive = Boolean(monitorStatus?.is_active);

  const filteredPackets = useMemo(
    () =>
      packets.filter((pkt) =>
        matchesPacketFilter(pkt, protocolFilter, searchQuery)
      ),
    [packets, protocolFilter, searchQuery]
  );

  const activeError = errorMessage || monitorStatus?.last_error || "";

  return (
    <main className="flex min-h-0 flex-1 flex-col gap-3 p-4 sm:px-6 sm:py-4">
      {/* A. Compact Horizontal Capture & Filter Toolbar */}
      <section
        aria-label="Capture Toolbar"
        className="dt-surface-card flex flex-col gap-2.5 rounded-md border border-dark-outline-variant/60 px-3.5 py-2.5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="iface-select" className="sr-only">
              Network interface
            </label>
            <select
              id="iface-select"
              value={selectedInterface}
              onChange={(e) => setSelectedInterface(e.target.value)}
              disabled={isActive || loadingInterfaces || interfaces.length === 0}
              className="rounded border border-dark-outline-variant/70 bg-dark-surface-container-lowest px-2.5 py-1.5 font-mono text-[12px] text-dark-on-surface focus:border-dark-primary focus:outline-none disabled:opacity-60 sm:w-56"
            >
              {interfaces.length === 0 ? (
                <option value="">
                  {loadingInterfaces ? "Loading interfaces..." : "No interfaces"}
                </option>
              ) : (
                interfaces.map((iface) => (
                  <option key={iface.index} value={iface.index}>
                    [{iface.index}] {iface.name}
                  </option>
                ))
              )}
            </select>

            <button
              type="button"
              onClick={loadInterfaces}
              disabled={isActive || loadingInterfaces}
              aria-label="Refresh interfaces"
              title="Refresh capture interfaces"
              className="inline-flex h-8 w-8 items-center justify-center rounded border border-dark-outline-variant/60 bg-dark-surface-container-lowest text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface disabled:opacity-50"
            >
              <RefreshIcon className={`h-3.5 w-3.5 ${loadingInterfaces ? "animate-spin text-dark-primary" : ""}`} />
            </button>

            <button
              type="button"
              onClick={handleStart}
              disabled={isActive || actionLoading || !selectedInterface}
              className="rounded bg-dark-primary-container px-3 py-1.5 font-label text-[12px] font-medium text-dark-on-primary-container hover:bg-dark-primary hover:text-dark-on-primary disabled:pointer-events-none disabled:opacity-40"
            >
              {actionLoading && !isActive ? "Starting..." : "Start Capture"}
            </button>

            <button
              type="button"
              onClick={handleStop}
              disabled={!isActive || actionLoading}
              className="rounded border border-dark-error/30 bg-dark-error-container px-3 py-1.5 font-label text-[12px] font-medium text-dark-on-error-container hover:bg-dark-error hover:text-dark-on-error disabled:pointer-events-none disabled:opacity-40"
            >
              {actionLoading && isActive ? "Stopping..." : "Stop Capture"}
            </button>

            <span
              role="status"
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 font-label text-[11px] font-medium ${
                isActive
                  ? "bg-success-container text-on-success-container"
                  : "bg-dark-surface-container-high text-dark-on-surface-variant"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${isActive ? "animate-pulse bg-success" : "bg-dark-outline"}`}
              />
              <span className="capitalize">{captureStatus}</span>
            </span>

            <span className="font-mono text-[12px] text-dark-on-surface-variant tabular-nums">
              {stats
                ? `${stats.total_packets.toLocaleString()} packets · ${formatBytes(stats.total_bytes)}`
                : "0 packets · 0 B"}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Display filter: IP, port, app, SNI..."
              aria-label="Filter packets"
              className="w-56 rounded border border-dark-outline-variant/70 bg-dark-surface-container-lowest px-2.5 py-1.5 font-mono text-[12px] text-dark-on-surface placeholder:text-dark-outline focus:border-dark-primary focus:outline-none"
            />

            <div
              className="flex flex-wrap items-center gap-0.5 rounded border border-dark-outline-variant/50 bg-dark-surface-container-lowest p-0.5"
              role="group"
              aria-label="Protocol filter"
            >
              {LIVE_MONITOR_FILTERS.map((p) => {
                const isSelected = protocolFilter === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    aria-pressed={isSelected}
                    onClick={() => handleSelectFilter(p.id)}
                    className={`rounded px-2 py-1 font-label text-[11px] font-medium transition-colors ${
                      isSelected
                        ? "bg-dark-primary-container text-dark-on-primary-container ring-1 ring-dark-primary/50"
                        : "text-dark-on-surface-variant hover:bg-dark-surface-container-high/50 hover:text-dark-on-surface"
                    }`}
                  >
                    {p.label}
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={viewPaused ? handleResumeLive : () => setViewPaused(true)}
              className={`rounded border px-2.5 py-1 font-label text-[11px] font-medium ${
                viewPaused
                  ? "border-warning/40 bg-warning-container text-on-warning-container"
                  : "border-dark-outline-variant/60 bg-dark-surface-container-lowest text-dark-on-surface-variant hover:text-dark-on-surface"
              }`}
            >
              {viewPaused ? "Resume" : "Freeze"}
            </button>

            <span className="hidden font-mono text-[11px] text-dark-outline sm:inline">
              {streamConnected ? "SSE Live" : "Reconnecting"}
            </span>
          </div>
        </div>

        {activeError && (
          <div
            role="alert"
            className="rounded border border-dark-error/40 bg-dark-error-container/85 px-3 py-1.5 text-xs text-dark-on-error-container"
          >
            {activeError}
          </div>
        )}
      </section>

      {/* B. Traditional Wireshark-Inspired Packet List (Primary Full-Width Focus) */}
      <section
        aria-label="Packet List"
        className="dt-surface-card flex flex-1 flex-col overflow-hidden rounded-md border border-dark-outline-variant/60"
      >
        {filteredPackets.length === 0 ? (
          <div className="px-6 py-16 text-center">
            <p className="text-sm font-medium text-dark-on-surface">
              {packets.length === 0
                ? isActive
                  ? "Listening for live packets..."
                  : "No packets captured"
                : "No packets match the display filter"}
            </p>
            <p className="mt-1 text-xs text-dark-on-surface-variant">
              {packets.length === 0
                ? "Select an interface and click Start Capture to begin packet inspection."
                : "Adjust or clear the filter bar above."}
            </p>
          </div>
        ) : (
          <div className={detailsOpen && selectedPacket ? "max-h-[46vh] overflow-auto" : "max-h-[70vh] overflow-auto"}>
            <table className="w-full border-collapse text-left">
              <thead className="sticky top-0 z-10 bg-dark-surface-container">
                <tr className="border-b border-dark-outline-variant/60">
                  <th scope="col" className="px-3 py-2 font-label text-[11px] font-medium text-dark-on-surface-variant">
                    No.
                  </th>
                  <th scope="col" className="px-3 py-2 font-label text-[11px] font-medium text-dark-on-surface-variant">
                    Time
                  </th>
                  <th scope="col" className="px-3 py-2 font-label text-[11px] font-medium text-dark-on-surface-variant">
                    Source
                  </th>
                  <th scope="col" className="px-3 py-2 font-label text-[11px] font-medium text-dark-on-surface-variant">
                    Destination
                  </th>
                  <th scope="col" className="px-3 py-2 font-label text-[11px] font-medium text-dark-on-surface-variant">
                    Protocol
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-label text-[11px] font-medium text-dark-on-surface-variant">
                    Length
                  </th>
                  <th scope="col" className="px-3 py-2 font-label text-[11px] font-medium text-dark-on-surface-variant">
                    Info
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-variant/30 font-mono text-[12px]">
                {filteredPackets.map((pkt) => {
                  const isSelected =
                    selectedPacket &&
                    selectedPacket.id === pkt.id &&
                    selectedPacket.ts_sec === pkt.ts_sec &&
                    selectedPacket.ts_usec === pkt.ts_usec;

                  return (
                    <tr
                      key={`${pkt.id}-${pkt.ts_sec}-${pkt.ts_usec}`}
                      aria-selected={isSelected ? "true" : "false"}
                      onClick={() => {
                        setSelectedPacket(pkt);
                        setDetailsOpen(true);
                      }}
                      className={`cursor-pointer transition-colors duration-120 ${getRowColorClass(pkt, isSelected)}`}
                    >
                      <td className="whitespace-nowrap px-3 py-1.5 text-dark-outline tabular-nums">
                        {pkt.id}
                      </td>
                      <td className="whitespace-nowrap px-3 py-1.5 text-dark-on-surface-variant tabular-nums">
                        {formatPacketTime(pkt.ts_sec, pkt.ts_usec)}
                      </td>
                      <td className="whitespace-nowrap px-3 py-1.5 text-dark-on-surface">
                        {pkt.src_ip}
                      </td>
                      <td className="whitespace-nowrap px-3 py-1.5 text-dark-on-surface">
                        {pkt.dst_ip}
                      </td>
                      <td
                        className="whitespace-nowrap px-3 py-1.5 text-dark-primary"
                        title={
                          pkt.ip_version === 4
                            ? `IPv4 · ${pkt.protocol}`
                            : pkt.ip_version === 6
                              ? `IPv6 · ${pkt.protocol}`
                              : pkt.protocol
                        }
                      >
                        {pkt.protocol}
                      </td>
                      <td className="whitespace-nowrap px-3 py-1.5 text-right text-dark-on-surface-variant tabular-nums">
                        {pkt.size}
                      </td>
                      <td className="max-w-md truncate px-3 py-1.5 text-dark-on-surface-variant">
                        {buildPacketInfo(pkt)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* C. Collapsible Lower Packet Details Panel (Wireshark Tree Sections) */}
      {detailsOpen && selectedPacket && (
        <section
          aria-label="Packet Details"
          className="dt-surface-panel flex flex-col gap-3 rounded-md border border-dark-outline-variant/60 p-4"
        >
          <div className="flex items-center justify-between border-b border-dark-outline-variant/40 pb-2">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-title text-[14px] font-semibold text-dark-on-surface">
                Packet #{selectedPacket.id} Details
              </h2>
              <span className="font-mono text-[12px] text-dark-outline">
                {formatPacketTime(selectedPacket.ts_sec, selectedPacket.ts_usec)} · {selectedPacket.size} bytes on wire
              </span>
            </div>
            <button
              type="button"
              onClick={() => setDetailsOpen(false)}
              aria-label="Collapse packet details"
              className="inline-flex items-center gap-1 rounded px-2 py-1 font-label text-[12px] text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface"
            >
              <CloseIcon className="h-3.5 w-3.5" />
              <span>Close</span>
            </button>
          </div>

          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
            <DetailSection title={`Ethernet II (${selectedPacket.size} bytes)`} defaultOpen>
              <div className="space-y-1">
                <div>Frame Size: {selectedPacket.size} bytes (payload: {selectedPacket.payload_len || 0} bytes)</div>
                {selectedPacket.ether_type && (
                  <div>
                    EtherType: {selectedPacket.ether_type_name || "Unknown"} ({selectedPacket.ether_type})
                  </div>
                )}
                {selectedPacket.sender_mac && <div>Sender MAC: {selectedPacket.sender_mac}</div>}
                {selectedPacket.target_mac && <div>Target MAC: {selectedPacket.target_mac}</div>}
              </div>
            </DetailSection>

            <DetailSection
              title={
                selectedPacket.ip_version === 6
                  ? `Internet Protocol Version 6 (IPv6)`
                  : selectedPacket.ip_version === 4
                    ? `Internet Protocol Version 4 (IPv4)`
                    : `Network Layer (${selectedPacket.protocol})`
              }
              defaultOpen
            >
              <div className="space-y-1">
                <div>IP Version: {selectedPacket.ip_version || "Non-IP"}</div>
                <div>Source Address: {selectedPacket.src_ip}</div>
                <div>Destination Address: {selectedPacket.dst_ip}</div>
                <div>Protocol: {selectedPacket.protocol}</div>
              </div>
            </DetailSection>

            {(selectedPacket.src_port > 0 ||
              selectedPacket.dst_port > 0 ||
              selectedPacket.icmp_type != null ||
              selectedPacket.arp_op) && (
              <DetailSection
                title={
                  selectedPacket.icmp_type != null
                    ? `${selectedPacket.protocol} Header`
                    : selectedPacket.arp_op
                      ? `Address Resolution Protocol (${selectedPacket.arp_op})`
                      : `Transport Protocol (${selectedPacket.protocol})`
                }
                defaultOpen
              >
                {selectedPacket.icmp_type != null ? (
                  <div className="space-y-1">
                    <div>Type: {selectedPacket.icmp_type} · Code: {selectedPacket.icmp_code}</div>
                    {selectedPacket.icmp_id != null && (
                      <div>Identifier: {selectedPacket.icmp_id} · Sequence: {selectedPacket.icmp_seq}</div>
                    )}
                  </div>
                ) : selectedPacket.arp_op ? (
                  <div className="space-y-1">
                    <div>Operation: {selectedPacket.arp_op.toUpperCase()} (opcode {selectedPacket.arp_opcode})</div>
                    <div>Sender IP: {selectedPacket.sender_ip || "—"}</div>
                    <div>Target IP: {selectedPacket.target_ip || "—"}</div>
                  </div>
                ) : (
                  <div className="space-y-1">
                    <div>Source Port: {selectedPacket.src_port}</div>
                    <div>Destination Port: {selectedPacket.dst_port}</div>
                    {selectedPacket.tcp_flags && <div>TCP Flags: {selectedPacket.tcp_flags}</div>}
                    <div>Payload Length: {selectedPacket.payload_len || 0} bytes · Action: {selectedPacket.action}</div>
                  </div>
                )}
              </DetailSection>
            )}

            {selectedPacket.dns_qr != null && (
              <DetailSection title="Domain Name System (DNS)" defaultOpen>
                <div className="space-y-1">
                  <div>Message Type: {selectedPacket.dns_qr === 1 ? "Response (QR=1)" : "Query (QR=0)"}</div>
                  {selectedPacket.dns_rcode != null && (
                    <div>
                      Response Code: {DNS_RCODE_LABELS[selectedPacket.dns_rcode] || selectedPacket.dns_rcode} ({selectedPacket.dns_rcode})
                    </div>
                  )}
                  {selectedPacket.dns_qtype != null && <div>Query Type (QTYPE): {selectedPacket.dns_qtype}</div>}
                  {selectedPacket.sni && <div>Queried Name: {selectedPacket.sni}</div>}
                </div>
              </DetailSection>
            )}

            <DetailSection title="Application Classification" defaultOpen>
              <div className="space-y-1">
                <div>Detected Application: {selectedPacket.app || "Unknown"}</div>
                <div>Inspection Source: {selectedPacket.inspection_source || "NONE"}</div>
                {selectedPacket.sni && <div>Extracted Hostname / SNI: {selectedPacket.sni}</div>}
                <div className="font-sans text-[11px] text-dark-outline">
                  Note: Encrypted TLS/HTTPS payloads are not decrypted; classification uses handshake SNI, HTTP Host, DNS, or port metadata.
                </div>
              </div>
            </DetailSection>
          </div>
        </section>
      )}
    </main>
  );
}
