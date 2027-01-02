import { useCallback, useEffect, useMemo, useState } from "react";
import { MonitorIcon, RefreshIcon } from "../components/Icons.jsx";
import {
  fetchMonitorInterfaces,
  fetchMonitorPackets,
  fetchMonitorStats,
  fetchMonitorStatus,
  MONITOR_STREAM_ENDPOINT,
  startMonitor,
  stopMonitor,
} from "../services/api.js";

const STATUS_STYLE = {
  idle: "border-slate-700/80 bg-slate-900 text-slate-400",
  starting: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
  initializing: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
  capturing: "border-teal-500/40 bg-teal-500/15 text-teal-300",
  running: "border-teal-500/40 bg-teal-500/15 text-teal-300",
  stopping: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  draining: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  stopped: "border-slate-700/80 bg-slate-900 text-slate-300",
  error: "border-rose-500/40 bg-rose-500/15 text-rose-300",
};

const PROTO_BADGE = {
  TCP: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
  UDP: "border-teal-500/30 bg-teal-500/10 text-teal-300",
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

function StatusPill({ label, value }) {
  const normalized = (value || "idle").toLowerCase();
  const cls = STATUS_STYLE[normalized] ?? STATUS_STYLE.idle;
  const isLive = normalized === "capturing" || normalized === "running";

  return (
    <div className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${cls}`}>
      <span
        className={`h-2 w-2 rounded-full ${
          isLive
            ? "animate-pulse bg-teal-400"
            : normalized === "error"
              ? "bg-rose-400"
              : "bg-slate-400"
        }`}
      />
      <span className="text-slate-400">{label}:</span>
      <span className="uppercase tracking-wider">{normalized}</span>
    </div>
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

  const [actionLoading, setActionLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");

  const [protocolFilter, setProtocolFilter] = useState("ALL");
  const [searchQuery, setSearchQuery] = useState("");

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
        fetchMonitorPackets({ limit: 150 }),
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
    const source = new EventSource(`${MONITOR_STREAM_ENDPOINT}?limit=150`);

    source.onopen = () => {
      setStreamConnected(true);
    };

    source.addEventListener("snapshot", (event) => {
      try {
        const payload = JSON.parse(event.data);
        if (payload.status) setMonitorStatus(payload.status);
        if (payload.stats) setStats(payload.stats);
        if (Array.isArray(payload.packets)) setPackets(payload.packets);
        setStreamConnected(true);
      } catch {
        // Ignore malformed SSE event payload
      }
    });

    source.onerror = () => {
      setStreamConnected(false);
    };

    return () => {
      source.close();
    };
  }, []);

  const handleStart = async () => {
    if (!selectedInterface) return;
    setActionLoading(true);
    setErrorMessage("");
    try {
      const result = await startMonitor(selectedInterface);
      if (result?.status) setMonitorStatus(result.status);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Failed to start capture."
      );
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
      setErrorMessage(
        err instanceof Error ? err.message : "Failed to stop capture."
      );
    } finally {
      setActionLoading(false);
    }
  };

  const captureStatus = monitorStatus?.capture_status || "idle";
  const processingStatus = monitorStatus?.processing_status || "idle";
  const isActive = Boolean(monitorStatus?.is_active);
  const hasTelemetry =
    stats !== null &&
    (isActive ||
      captureStatus === "stopped" ||
      stats.total_packets > 0 ||
      packets.length > 0);

  const filteredPackets = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return packets.filter((pkt) => {
      if (protocolFilter !== "ALL") {
        if (protocolFilter === "OTHER") {
          if (pkt.protocol === "TCP" || pkt.protocol === "UDP") return false;
        } else if (pkt.protocol !== protocolFilter) {
          return false;
        }
      }
      if (!query) return true;
      return (
        pkt.src_ip.toLowerCase().includes(query) ||
        pkt.dst_ip.toLowerCase().includes(query) ||
        String(pkt.src_port).includes(query) ||
        String(pkt.dst_port).includes(query) ||
        pkt.protocol.toLowerCase().includes(query) ||
        (pkt.app || "").toLowerCase().includes(query) ||
        (pkt.sni || "").toLowerCase().includes(query)
      );
    });
  }, [packets, protocolFilter, searchQuery]);

  const activeError = errorMessage || monitorStatus?.last_error || "";

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
              <MonitorIcon className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-slate-100">
                Live Network Monitor
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Windows Npcap (<code className="text-cyan-300">dumpcap.exe</code>) → WSL2 C++ DPI Engine real-time telemetry
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <StatusPill label="Capture" value={captureStatus} />
                <StatusPill label="DPI Engine" value={processingStatus} />
                <span className="rounded-full border border-slate-800 bg-[#070b12] px-2.5 py-1 text-[11px] text-slate-400">
                  Stream: {streamConnected ? "Live SSE" : "Reconnecting"}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
            <div className="flex items-center gap-2">
              <select
                aria-label="Network interface"
                value={selectedInterface}
                onChange={(e) => setSelectedInterface(e.target.value)}
                disabled={isActive || loadingInterfaces || interfaces.length === 0}
                className="w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-3 py-2 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none disabled:opacity-60 sm:w-64"
              >
                {interfaces.length === 0 ? (
                  <option value="">
                    {loadingInterfaces ? "Loading interfaces..." : "No interfaces available"}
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
                title="Refresh interfaces"
                className="rounded-lg border border-slate-700/80 bg-slate-900 p-2 text-slate-300 hover:border-cyan-500/40 hover:text-cyan-300 disabled:opacity-50"
              >
                <RefreshIcon
                  className={`h-4 w-4 ${loadingInterfaces ? "animate-spin text-cyan-400" : ""}`}
                />
              </button>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleStart}
                disabled={isActive || actionLoading || !selectedInterface}
                className="inline-flex flex-1 items-center justify-center rounded-lg border border-teal-500/40 bg-teal-500/15 px-4 py-2 text-xs font-semibold text-teal-300 transition-colors hover:bg-teal-500/25 disabled:cursor-not-allowed disabled:opacity-45 sm:flex-initial"
              >
                {actionLoading && !isActive ? "Starting..." : "Start Capture"}
              </button>

              <button
                type="button"
                onClick={handleStop}
                disabled={!isActive || actionLoading}
                className="inline-flex flex-1 items-center justify-center rounded-lg border border-rose-500/40 bg-rose-500/15 px-4 py-2 text-xs font-semibold text-rose-300 transition-colors hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-45 sm:flex-initial"
              >
                {actionLoading && isActive ? "Stopping..." : "Stop Capture"}
              </button>
            </div>
          </div>
        </div>

        {activeError && (
          <div
            className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200"
            role="alert"
          >
            <span className="font-semibold text-rose-300">Error: </span>
            {activeError}
          </div>
        )}
      </section>

      <section
        className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6"
        aria-label="Live Traffic Statistics"
      >
        <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Total Packets
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-100">
            {hasTelemetry ? stats.total_packets.toLocaleString() : "—"}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {hasTelemetry
              ? `${formatBytes(stats.total_bytes)} (${stats.packets_per_sec} pkt/s)`
              : "No active telemetry"}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
            TCP Packets
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-cyan-300">
            {hasTelemetry ? stats.tcp_packets.toLocaleString() : "—"}
          </p>
          <p className="mt-1 text-xs text-slate-500">Transport layer</p>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
            UDP Packets
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-teal-300">
            {hasTelemetry ? stats.udp_packets.toLocaleString() : "—"}
          </p>
          <p className="mt-1 text-xs text-slate-500">Datagram flows</p>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Other Protocols
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-200">
            {hasTelemetry ? stats.other_packets.toLocaleString() : "—"}
          </p>
          <p className="mt-1 text-xs text-slate-500">ICMP / IPv6 / ARP</p>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Active Flows
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-100">
            {hasTelemetry ? stats.active_connections.toLocaleString() : "—"}
          </p>
          <p className="mt-1 text-xs text-slate-500">5-tuple sessions</p>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Forwarded / Dropped
          </p>
          <p className="mt-1.5 font-mono text-xl font-semibold text-slate-100">
            {hasTelemetry
              ? `${stats.forwarded_packets} / ${stats.dropped_packets}`
              : "—"}
          </p>
          <p className="mt-1 text-xs text-slate-500">Policy decisions</p>
        </div>
      </section>

      <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-5">
        <div className="flex flex-col gap-3 border-b border-slate-800/80 pb-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Live Packet Stream
            </h3>
            <p className="mt-0.5 text-xs text-slate-500">
              Showing {filteredPackets.length} of {packets.length} recent buffered packets (metadata only)
            </p>
          </div>

          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter IP, port, app, or SNI..."
              aria-label="Filter packets"
              className="rounded-lg border border-slate-700/80 bg-[#070b12] px-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none sm:w-56"
            />

            <select
              aria-label="Protocol filter"
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              className="rounded-lg border border-slate-700/80 bg-[#070b12] px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
            >
              <option value="ALL">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="OTHER">Other (ICMP/IPv6/ARP)</option>
            </select>
          </div>
        </div>

        {filteredPackets.length === 0 ? (
          <div className="my-6 rounded-xl border border-dashed border-slate-800 bg-[#070b12] px-6 py-12 text-center">
            <p className="text-sm font-semibold text-slate-200">
              {packets.length === 0
                ? isActive
                  ? "Waiting for live packets from adapter..."
                  : "No network telemetry available"
                : "No packets match your current filter"}
            </p>
            <p className="mt-1.5 text-xs text-slate-500">
              {packets.length === 0
                ? "Select a Windows network interface and click Start Capture to stream live packet metadata."
                : "Clear or adjust the search query or protocol filter."}
            </p>
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800/80 text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="py-2.5 pr-3 font-medium">Time</th>
                  <th className="py-2.5 pr-3 font-medium">Source IP</th>
                  <th className="py-2.5 pr-3 font-medium">Src Port</th>
                  <th className="py-2.5 pr-3 font-medium">Destination IP</th>
                  <th className="py-2.5 pr-3 font-medium">Dst Port</th>
                  <th className="py-2.5 pr-3 font-medium">Proto</th>
                  <th className="py-2.5 pr-3 font-medium">Size</th>
                  <th className="py-2.5 pr-3 font-medium">App / SNI</th>
                  <th className="py-2.5 font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50 font-mono">
                {filteredPackets.map((pkt) => (
                  <tr
                    key={`${pkt.id}-${pkt.ts_sec}-${pkt.ts_usec}`}
                    className="hover:bg-slate-900/50"
                  >
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-400">
                      {formatPacketTime(pkt.ts_sec, pkt.ts_usec)}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-200">
                      {pkt.src_ip}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-300">
                      {pkt.src_port || "—"}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-200">
                      {pkt.dst_ip}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-300">
                      {pkt.dst_port || "—"}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3">
                      <span
                        className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                          PROTO_BADGE[pkt.protocol] ||
                          "border-slate-700 bg-slate-900 text-slate-300"
                        }`}
                      >
                        {pkt.protocol}
                      </span>
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-300">
                      {pkt.size} B
                    </td>
                    <td className="max-w-[200px] truncate py-2 pr-3 font-sans text-slate-300">
                      <span>{pkt.app || "Unknown"}</span>
                      {pkt.sni ? (
                        <span className="ml-1.5 font-mono text-[11px] text-cyan-300">
                          ({pkt.sni})
                        </span>
                      ) : null}
                    </td>
                    <td className="whitespace-nowrap py-2">
                      <span
                        className={`text-[11px] font-semibold ${
                          pkt.action === "DROP"
                            ? "text-rose-400"
                            : "text-teal-400"
                        }`}
                      >
                        {pkt.action}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
