import { useCallback, useEffect, useMemo, useState } from "react";
import { InspectionIcon, MonitorIcon, RefreshIcon } from "../components/Icons.jsx";
import {
  fetchDpiDomains,
  fetchDpiFlows,
  fetchDpiProtocols,
  fetchDpiSummary,
} from "../services/api.js";

const INSPECTION_SOURCES = [
  "ALL",
  "TLS_SNI",
  "HTTP_HOST",
  "DNS_QUERY",
  "QUIC_SNI",
  "PORT_FALLBACK",
  "NONE",
];

const FLOW_STATES = ["ALL", "active", "closed", "blocked"];
const PROTOCOL_OPTIONS = ["ALL", "TCP", "UDP", "IPv6-TCP", "IPv6-UDP", "OTHER"];
const IP_VERSION_OPTIONS = [
  { value: "ALL", label: "IPv4 + IPv6" },
  { value: "4", label: "IPv4 Only" },
  { value: "6", label: "IPv6 Only" },
];
const DOMAIN_SOURCES = [
  { value: "all", label: "All Sources" },
  { value: "dns", label: "DNS Only" },
  { value: "tls", label: "TLS SNI Only" },
  { value: "http", label: "HTTP Host Only" },
  { value: "quic", label: "QUIC SNI Only" },
];

const STATUS_BADGE = {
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

const SOURCE_BADGE = {
  TLS_SNI: "border-cyan-500/35 bg-cyan-500/10 text-cyan-300",
  HTTP_HOST: "border-teal-500/35 bg-teal-500/10 text-teal-300",
  DNS_QUERY: "border-sky-500/35 bg-sky-500/10 text-sky-300",
  QUIC_SNI: "border-indigo-500/35 bg-indigo-500/10 text-indigo-300",
  PORT_FALLBACK: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  NONE: "border-slate-700/80 bg-slate-900 text-slate-400",
};

const FLOW_STATE_BADGE = {
  active: "border-teal-500/35 bg-teal-500/10 text-teal-300",
  closed: "border-slate-700/80 bg-slate-900 text-slate-400",
  blocked: "border-rose-500/35 bg-rose-500/10 text-rose-300",
};

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatIsoTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${d.toLocaleTimeString([], { hour12: false })}.${ms}`;
}

function isIPv6Address(ip) {
  return typeof ip === "string" && ip.includes(":");
}

function isIPv6Flow(flow) {
  return (
    (flow?.protocol || "").startsWith("IPv6") ||
    flow?.protocol === "ICMPv6" ||
    isIPv6Address(flow?.src_ip) ||
    isIPv6Address(flow?.dst_ip)
  );
}

function IpFamilyBadge({ isV6 }) {
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${
        isV6
          ? "border-indigo-500/35 bg-indigo-500/10 text-indigo-300"
          : "border-slate-700/80 bg-slate-900 text-slate-400"
      }`}
    >
      {isV6 ? "IPv6" : "IPv4"}
    </span>
  );
}

function StatusPill({ label, value }) {
  const normalized = (value || "idle").toLowerCase();
  const cls = STATUS_BADGE[normalized] ?? STATUS_BADGE.idle;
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

export default function DpiInspectionPage({
  backendStatus,
  onOpenLiveMonitor,
  onRetryConnection,
}) {
  const [summary, setSummary] = useState(null);
  const [flowsData, setFlowsData] = useState({ count: 0, total_retained: 0, flows: [] });
  const [domainsData, setDomainsData] = useState({
    summary: null,
    top_domains: [],
    dns_queries: [],
    host_records: [],
  });
  const [protocolsData, setProtocolsData] = useState({
    protocol_stats: null,
    icmp_records: [],
    arp_records: [],
    unsupported_records: [],
  });

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [isBackendReachable, setIsBackendReachable] = useState(true);

  const [appFilter, setAppFilter] = useState("ALL");
  const [protocolFilter, setProtocolFilter] = useState("ALL");
  const [ipVersionFilter, setIpVersionFilter] = useState("ALL");
  const [sourceFilter, setSourceFilter] = useState("ALL");
  const [stateFilter, setStateFilter] = useState("ALL");
  const [domainSourceFilter, setDomainSourceFilter] = useState("all");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [recordLimit, setRecordLimit] = useState(100);

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
    }, 220);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const loadDpiData = useCallback(
    async ({ silent = false } = {}) => {
      if (!silent) {
        setRefreshing(true);
      }
      setErrorMessage("");

      try {
        const [summaryResp, flowsResp, domainsResp, protocolsResp] = await Promise.all([
          fetchDpiSummary({ topN: 20 }),
          fetchDpiFlows({
            limit: recordLimit,
            app: appFilter,
            protocol: protocolFilter,
            ipVersion: ipVersionFilter,
            inspectionSource: sourceFilter,
            state: stateFilter,
            search: debouncedSearch,
          }),
          fetchDpiDomains({
            limit: Math.min(300, recordLimit),
            source: domainSourceFilter,
            app: appFilter,
            search: debouncedSearch,
          }),
          fetchDpiProtocols({
            limit: Math.min(200, recordLimit),
            kind: "all",
            search: debouncedSearch,
          }),
        ]);

        setSummary(summaryResp);
        setFlowsData(flowsResp || { count: 0, total_retained: 0, flows: [] });
        setDomainsData(
          domainsResp || {
            summary: null,
            top_domains: [],
            dns_queries: [],
            host_records: [],
          }
        );
        setProtocolsData(
          protocolsResp || {
            protocol_stats: null,
            icmp_records: [],
            arp_records: [],
            unsupported_records: [],
          }
        );
        setIsBackendReachable(true);
      } catch (err) {
        const msg =
          err instanceof Error ? err.message : "Failed to load DPI telemetry.";
        setErrorMessage(msg);
        if (msg.toLowerCase().includes("unable to reach backend")) {
          setIsBackendReachable(false);
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [
      recordLimit,
      appFilter,
      protocolFilter,
      ipVersionFilter,
      sourceFilter,
      stateFilter,
      domainSourceFilter,
      debouncedSearch,
    ]
  );

  useEffect(() => {
    loadDpiData();
  }, [loadDpiData]);

  const isCaptureActive = Boolean(summary?.status?.is_active);

  useEffect(() => {
    if (!isCaptureActive) return undefined;
    const intervalId = setInterval(() => {
      loadDpiData({ silent: true });
    }, 2000);
    return () => clearInterval(intervalId);
  }, [isCaptureActive, loadDpiData]);

  const resetFilters = () => {
    setAppFilter("ALL");
    setProtocolFilter("ALL");
    setIpVersionFilter("ALL");
    setSourceFilter("ALL");
    setStateFilter("ALL");
    setDomainSourceFilter("all");
    setSearchInput("");
    setDebouncedSearch("");
  };

  const traffic = summary?.traffic;
  const classification = summary?.classification;
  const bufferLimits = summary?.buffer_limits;
  const appBreakdown = summary?.app_breakdown || [];
  const protocolStats = summary?.protocol_stats || protocolsData?.protocol_stats;
  const captureStatus = summary?.status?.capture_status || "idle";
  const processingStatus = summary?.status?.processing_status || "idle";

  const hasTelemetry =
    Boolean(summary) &&
    (isCaptureActive ||
      captureStatus === "stopped" ||
      (traffic?.total_packets || 0) > 0 ||
      (bufferLimits?.retained_flows || 0) > 0);

  const availableApps = useMemo(() => {
    const names = new Set(["ALL"]);
    for (const item of appBreakdown) {
      if (item?.app) names.add(item.app);
    }
    if (appFilter !== "ALL") names.add(appFilter);
    return Array.from(names);
  }, [appBreakdown, appFilter]);

  const flows = flowsData?.flows || [];
  const dnsQueries = domainsData?.dns_queries || [];
  const hostRecords = domainsData?.host_records || [];
  const icmpRecords = protocolsData?.icmp_records || [];
  const arpRecords = protocolsData?.arp_records || [];
  const unsupportedRecords = protocolsData?.unsupported_records || [];

  const disconnected =
    backendStatus === "disconnected" || !isBackendReachable;

  const hasActiveFilters =
    appFilter !== "ALL" ||
    protocolFilter !== "ALL" ||
    ipVersionFilter !== "ALL" ||
    sourceFilter !== "ALL" ||
    stateFilter !== "ALL" ||
    domainSourceFilter !== "all" ||
    Boolean(searchInput.trim());

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
              <InspectionIcon className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-slate-100">
                DPI Inspection
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Deep Packet Inspection telemetry from the active C++ engine pipeline (metadata only — HTTPS payloads remain encrypted)
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <StatusPill label="Capture" value={captureStatus} />
                <StatusPill label="DPI Engine" value={processingStatus} />
                <span className="rounded-full border border-slate-800 bg-[#070b12] px-2.5 py-1 text-[11px] text-slate-400">
                  Stats:{" "}
                  <span className="font-mono text-slate-300">
                    {summary?.stats_source || "none"}
                  </span>
                </span>
                {bufferLimits && (
                  <span className="rounded-full border border-slate-800 bg-[#070b12] px-2.5 py-1 font-mono text-[11px] text-slate-400">
                    Flows {bufferLimits.retained_flows}/{bufferLimits.max_flows} · DNS{" "}
                    {bufferLimits.retained_dns_records}/{bufferLimits.max_dns_records} · Hosts{" "}
                    {bufferLimits.retained_host_records}/{bufferLimits.max_host_records}
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => loadDpiData()}
              disabled={refreshing}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-300 disabled:opacity-60"
            >
              <RefreshIcon
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin text-cyan-400" : ""}`}
              />
              {refreshing ? "Refreshing..." : "Refresh"}
            </button>

            {onOpenLiveMonitor && (
              <button
                type="button"
                onClick={onOpenLiveMonitor}
                className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-3.5 py-2 text-xs font-medium text-cyan-300 transition-colors hover:bg-cyan-500/20"
              >
                <MonitorIcon className="h-3.5 w-3.5" />
                Live Network Monitor
              </button>
            )}
          </div>
        </div>

        <div className="mt-4 rounded-lg border border-slate-800/80 bg-[#070b12] px-3.5 py-2.5 text-[11px] text-slate-400">
          <span className="font-semibold text-slate-300">Inspection Scope:</span>{" "}
          Application classification (TLS SNI, HTTP Host, DNS) covers both{" "}
          <span className="text-cyan-300">IPv4 and IPv6 TCP/UDP</span> sessions.{" "}
          <span className="text-teal-300">ICMP, ICMPv6, ARP</span>, and unsupported EtherTypes are tracked outside TCP/UDP flow tables and excluded from application denominators. HTTPS payloads remain encrypted.
        </div>

        {disconnected && (
          <div
            className="mt-4 flex flex-col gap-3 rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200 sm:flex-row sm:items-center sm:justify-between"
            role="alert"
          >
            <div>
              <p className="font-semibold text-rose-300">
                Backend Disconnected
              </p>
              <p className="mt-0.5 text-rose-200/90">
                {errorMessage || "Unable to connect to the FastAPI backend at http://127.0.0.1:8000."}
              </p>
            </div>
            {onRetryConnection && (
              <button
                type="button"
                onClick={() => {
                  onRetryConnection();
                  loadDpiData();
                }}
                className="shrink-0 rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 py-1.5 font-medium text-rose-100 hover:bg-rose-500/30"
              >
                Retry Connection
              </button>
            )}
          </div>
        )}

        {!disconnected && errorMessage && (
          <div
            className="mt-4 rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200"
            role="alert"
          >
            <span className="font-semibold text-amber-300">API Error: </span>
            {errorMessage}
          </div>
        )}
      </section>

      {loading && !summary ? (
        <section className="flex flex-col items-center justify-center rounded-xl border border-slate-800/90 bg-[#0b111a] px-6 py-16 text-center">
          <RefreshIcon className="h-7 w-7 animate-spin text-cyan-400" />
          <p className="mt-3 text-sm font-medium text-slate-200">
            Loading DPI inspection telemetry...
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Querying summary, flows, and domain extraction buffers
          </p>
        </section>
      ) : (
        <>
          {/* 1. DPI Overview KPI Cards */}
          <section
            className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6"
            aria-label="DPI Overview Metrics"
          >
            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Total Packets
              </p>
              <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-100">
                {hasTelemetry ? traffic.total_packets.toLocaleString() : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasTelemetry
                  ? `${formatBytes(traffic.total_bytes)} · ${traffic.packets_per_sec} pkt/s`
                  : "Telemetry unavailable"}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Classification Rate
              </p>
              <p className="mt-1.5 font-mono text-2xl font-semibold text-cyan-300">
                {hasTelemetry ? `${classification.classification_rate}%` : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasTelemetry
                  ? `${classification.classified_flows} / ${classification.total_tracked_flows} TCP/UDP flows`
                  : "No classified flows"}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Active / Seen Flows
              </p>
              <p className="mt-1.5 font-mono text-2xl font-semibold text-teal-300">
                {hasTelemetry
                  ? `${traffic.active_connections} / ${traffic.total_flows_seen}`
                  : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasTelemetry
                  ? `${flowsData.total_retained} retained in window`
                  : "No tracked flows"}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                DNS Queries
              </p>
              <p className="mt-1.5 font-mono text-2xl font-semibold text-sky-300">
                {hasTelemetry ? classification.dns_queries.toLocaleString() : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasTelemetry
                  ? `${bufferLimits?.retained_dns_records || 0} retained lookups`
                  : "No DNS records"}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                TLS SNI / HTTP Host
              </p>
              <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-100">
                {hasTelemetry
                  ? `${classification.sni_detections} / ${classification.http_host_detections}`
                  : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasTelemetry
                  ? `SNI ${classification.sni_detections} · HTTP ${classification.http_host_detections}`
                  : "No host headers"}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Blocked Packets
              </p>
              <p className="mt-1.5 font-mono text-2xl font-semibold text-rose-300">
                {hasTelemetry ? traffic.dropped_packets.toLocaleString() : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasTelemetry
                  ? `${traffic.forwarded_packets.toLocaleString()} forwarded`
                  : "No rule actions"}
              </p>
            </div>
          </section>

          {!hasTelemetry ? (
            <section className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-[#070b12] px-6 py-14 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-full border border-slate-800 bg-slate-900/90 text-slate-400">
                <InspectionIcon className="h-5 w-5" />
              </div>
              <p className="mt-4 text-sm font-semibold text-slate-200">
                No inspection data available
              </p>
              <p className="mt-1.5 max-w-lg text-xs leading-relaxed text-slate-500">
                Start live packet capture in Live Network Monitor to populate application classifications, DNS queries, TLS SNI / HTTP Host extractions, and bidirectional flows. DPI Inspection shares the active monitor stream without starting a duplicate capture.
              </p>
              {onOpenLiveMonitor && (
                <button
                  type="button"
                  onClick={onOpenLiveMonitor}
                  className="mt-4 inline-flex items-center gap-2 rounded-lg border border-teal-500/40 bg-teal-500/15 px-4 py-2 text-xs font-semibold text-teal-300 hover:bg-teal-500/25"
                >
                  <MonitorIcon className="h-3.5 w-3.5" />
                  Go to Live Network Monitor
                </button>
              )}
            </section>
          ) : (
            <>
              {/* 2. Filtering Controls */}
              <section
                className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4"
                aria-label="DPI Telemetry Filters"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Inspection Filters
                    </h3>
                    <p className="text-[11px] text-slate-500">
                      Filter flows, domains, DNS lookups, and SNI/Host detections in real time
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <label className="text-[11px] text-slate-400">
                      Max Rows:
                      <select
                        aria-label="Max rows"
                        value={recordLimit}
                        onChange={(e) => setRecordLimit(Number(e.target.value))}
                        className="ml-2 rounded border border-slate-700/80 bg-[#070b12] px-2 py-1 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                      >
                        <option value={25}>25</option>
                        <option value={50}>50</option>
                        <option value={100}>100</option>
                        <option value={200}>200</option>
                      </select>
                    </label>
                    {hasActiveFilters && (
                      <button
                        type="button"
                        onClick={resetFilters}
                        className="rounded-lg border border-slate-700/80 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-cyan-500/40 hover:text-cyan-300"
                      >
                        Reset
                      </button>
                    )}
                  </div>
                </div>

                <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-7">
                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Domain / IP / Search
                    </label>
                    <input
                      type="text"
                      value={searchInput}
                      onChange={(e) => setSearchInput(e.target.value)}
                      placeholder="Domain, IP, port, SNI..."
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Application
                    </label>
                    <select
                      aria-label="Filter by application"
                      value={appFilter}
                      onChange={(e) => setAppFilter(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                    >
                      {availableApps.map((appName) => (
                        <option key={appName} value={appName}>
                          {appName === "ALL" ? "All Applications" : appName}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      IP Version
                    </label>
                    <select
                      aria-label="Filter by IP version"
                      value={ipVersionFilter}
                      onChange={(e) => setIpVersionFilter(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                    >
                      {IP_VERSION_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Protocol
                    </label>
                    <select
                      aria-label="Filter by protocol"
                      value={protocolFilter}
                      onChange={(e) => setProtocolFilter(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                    >
                      {PROTOCOL_OPTIONS.map((proto) => (
                        <option key={proto} value={proto}>
                          {proto === "ALL" ? "All Protocols" : proto}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Inspection Source
                    </label>
                    <select
                      aria-label="Filter by inspection source"
                      value={sourceFilter}
                      onChange={(e) => setSourceFilter(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                    >
                      {INSPECTION_SOURCES.map((src) => (
                        <option key={src} value={src}>
                          {src === "ALL" ? "All Sources" : src}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Flow State
                    </label>
                    <select
                      aria-label="Filter by flow state"
                      value={stateFilter}
                      onChange={(e) => setStateFilter(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                    >
                      {FLOW_STATES.map((st) => (
                        <option key={st} value={st}>
                          {st === "ALL" ? "All States" : st.toUpperCase()}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Domain Log Scope
                    </label>
                    <select
                      aria-label="Domain record source"
                      value={domainSourceFilter}
                      onChange={(e) => setDomainSourceFilter(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                    >
                      {DOMAIN_SOURCES.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              </section>

              {/* 3. Application Classification Breakdown */}
              <section className="rounded-xl border border-slate-800/90 bg-[#0b111a]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-4">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">
                      Application Classification Breakdown
                    </h3>
                    <p className="text-xs text-slate-500">
                      Packet, byte, flow, and traffic share across identified IPv4 & IPv6 TCP/UDP applications (click a row to filter)
                    </p>
                  </div>
                  <span className="font-mono text-xs text-slate-400">
                    {appBreakdown.length} applications
                  </span>
                </div>

                <div className="overflow-x-auto">
                  <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                    <thead className="bg-[#070b12] text-[11px] uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-4 py-3 font-semibold">Application</th>
                        <th className="px-4 py-3 font-semibold text-right">Flows</th>
                        <th className="px-4 py-3 font-semibold text-right">Packets</th>
                        <th className="px-4 py-3 font-semibold text-right">Bytes</th>
                        <th className="px-4 py-3 font-semibold">Traffic Share</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {appBreakdown.length === 0 ? (
                        <tr>
                          <td
                            colSpan={5}
                            className="px-4 py-8 text-center text-xs text-slate-500"
                          >
                            Awaiting application classification statistics from the DPI engine.
                          </td>
                        </tr>
                      ) : (
                        appBreakdown.map((item) => {
                          const isSelected = appFilter === item.app;
                          return (
                            <tr
                              key={item.app}
                              onClick={() =>
                                setAppFilter((prev) =>
                                  prev === item.app ? "ALL" : item.app
                                )
                              }
                              className={`cursor-pointer transition-colors hover:bg-slate-900/70 ${
                                isSelected ? "bg-cyan-500/10" : ""
                              }`}
                            >
                              <td className="whitespace-nowrap px-4 py-2.5 font-medium text-slate-200">
                                <span
                                  className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] ${
                                    isSelected
                                      ? "border-cyan-400/50 bg-cyan-500/20 text-cyan-200"
                                      : "border-slate-700/80 bg-slate-900 text-slate-200"
                                  }`}
                                >
                                  {item.app}
                                </span>
                              </td>
                              <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-slate-300">
                                {item.flows.toLocaleString()}
                              </td>
                              <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-cyan-300">
                                {item.packets.toLocaleString()}
                              </td>
                              <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-slate-300">
                                {formatBytes(item.bytes)}
                              </td>
                              <td className="min-w-44 px-4 py-2.5">
                                <div className="flex items-center gap-2.5">
                                  <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
                                    <div
                                      className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-teal-400"
                                      style={{
                                        width: `${Math.min(100, Math.max(0, item.share_pct))}%`,
                                      }}
                                    />
                                  </div>
                                  <span className="w-14 text-right font-mono text-[11px] text-slate-300">
                                    {item.share_pct.toFixed(1)}%
                                  </span>
                                </div>
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </section>

              {/* 3b. Unified Network, Protocol & EtherType Coverage */}
              {protocolStats && (
                <section className="space-y-4 rounded-xl border border-slate-800/90 bg-[#0b111a] p-5">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        Unified Protocol & Link-Layer Coverage
                      </h3>
                      <p className="text-xs text-slate-500">
                        Mutually exclusive packet/byte breakdown across IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, ARP, and unsupported EtherTypes
                      </p>
                    </div>
                    <span className="font-mono text-xs text-slate-400">
                      Flows: {protocolStats.flows?.ipv4_flows || 0} IPv4 · {protocolStats.flows?.ipv6_flows || 0} IPv6
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                    <div className="rounded-lg border border-slate-800/80 bg-[#070b12] p-3">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        IPv4 Traffic
                      </p>
                      <p className="mt-1 font-mono text-lg font-semibold text-cyan-300">
                        {(protocolStats.ip_versions?.ipv4?.packets || 0).toLocaleString()}
                      </p>
                      <p className="text-[11px] text-slate-500">
                        {formatBytes(protocolStats.ip_versions?.ipv4?.bytes || 0)} · {protocolStats.flows?.ipv4_flows || 0} flows
                      </p>
                    </div>

                    <div className="rounded-lg border border-slate-800/80 bg-[#070b12] p-3">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        IPv6 Traffic
                      </p>
                      <p className="mt-1 font-mono text-lg font-semibold text-indigo-300">
                        {(protocolStats.ip_versions?.ipv6?.packets || 0).toLocaleString()}
                      </p>
                      <p className="text-[11px] text-slate-500">
                        {formatBytes(protocolStats.ip_versions?.ipv6?.bytes || 0)} · {protocolStats.flows?.ipv6_flows || 0} flows
                      </p>
                    </div>

                    <div className="rounded-lg border border-slate-800/80 bg-[#070b12] p-3">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        TCP / UDP
                      </p>
                      <p className="mt-1 font-mono text-lg font-semibold text-teal-300">
                        {(protocolStats.protocols?.tcp?.packets || 0).toLocaleString()} / {(protocolStats.protocols?.udp?.packets || 0).toLocaleString()}
                      </p>
                      <p className="text-[11px] text-slate-500">
                        {formatBytes(protocolStats.protocols?.tcp?.bytes || 0)} · {formatBytes(protocolStats.protocols?.udp?.bytes || 0)}
                      </p>
                    </div>

                    <div className="rounded-lg border border-slate-800/80 bg-[#070b12] p-3">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        ICMP / ICMPv6
                      </p>
                      <p className="mt-1 font-mono text-lg font-semibold text-sky-300">
                        {(protocolStats.protocols?.icmp?.packets || 0).toLocaleString()} / {(protocolStats.protocols?.icmpv6?.packets || 0).toLocaleString()}
                      </p>
                      <p className="text-[11px] text-slate-500">
                        {formatBytes((protocolStats.protocols?.icmp?.bytes || 0) + (protocolStats.protocols?.icmpv6?.bytes || 0))} total
                      </p>
                    </div>

                    <div className="rounded-lg border border-slate-800/80 bg-[#070b12] p-3">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        ARP (Req / Reply)
                      </p>
                      <p className="mt-1 font-mono text-lg font-semibold text-slate-100">
                        {protocolStats.protocols?.arp?.requests || 0} / {protocolStats.protocols?.arp?.replies || 0}
                      </p>
                      <p className="text-[11px] text-slate-500">
                        {(protocolStats.protocols?.arp?.packets || 0).toLocaleString()} pkts · {formatBytes(protocolStats.protocols?.arp?.bytes || 0)}
                      </p>
                    </div>

                    <div className="rounded-lg border border-slate-800/80 bg-[#070b12] p-3">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        Unsupported
                      </p>
                      <p
                        className={`mt-1 font-mono text-lg font-semibold ${
                          (protocolStats.protocols?.unsupported?.packets || 0) > 0
                            ? "text-amber-300"
                            : "text-slate-400"
                        }`}
                      >
                        {(protocolStats.protocols?.unsupported?.packets || 0).toLocaleString()}
                      </p>
                      <p className="text-[11px] text-slate-500">
                        {formatBytes(protocolStats.protocols?.unsupported?.bytes || 0)} non-IP/other proto
                      </p>
                    </div>
                  </div>

                  {(protocolStats.ethertypes?.length > 0 || protocolStats.unsupported_breakdown?.length > 0) && (
                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                      <div className="overflow-x-auto rounded-lg border border-slate-800/80 bg-[#070b12]">
                        <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                          <thead className="text-[10px] uppercase tracking-wider text-slate-400">
                            <tr>
                              <th className="px-3 py-2 font-semibold">EtherType</th>
                              <th className="px-3 py-2 font-semibold text-right">Packets</th>
                              <th className="px-3 py-2 font-semibold text-right">Bytes</th>
                              <th className="px-3 py-2 font-semibold text-right">Parser Status</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/60">
                            {(protocolStats.ethertypes || []).map((et) => (
                              <tr key={`${et.ether_type}-${et.name}`}>
                                <td className="px-3 py-2 font-mono text-[11px] text-slate-200">
                                  {et.ether_type} ({et.name})
                                </td>
                                <td className="px-3 py-2 text-right font-mono text-slate-300">
                                  {et.packets.toLocaleString()}
                                </td>
                                <td className="px-3 py-2 text-right font-mono text-slate-400">
                                  {formatBytes(et.bytes)}
                                </td>
                                <td className="px-3 py-2 text-right">
                                  <span
                                    className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                                      et.supported
                                        ? "border-teal-500/35 bg-teal-500/10 text-teal-300"
                                        : "border-amber-500/35 bg-amber-500/10 text-amber-300"
                                    }`}
                                  >
                                    {et.supported ? "SUPPORTED" : "UNSUPPORTED"}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      <div className="overflow-x-auto rounded-lg border border-slate-800/80 bg-[#070b12]">
                        <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                          <thead className="text-[10px] uppercase tracking-wider text-slate-400">
                            <tr>
                              <th className="px-3 py-2 font-semibold">Unsupported Protocol / EtherType</th>
                              <th className="px-3 py-2 font-semibold text-right">Packets</th>
                              <th className="px-3 py-2 font-semibold text-right">Bytes</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/60">
                            {(protocolStats.unsupported_breakdown || []).length === 0 ? (
                              <tr>
                                <td colSpan={3} className="px-3 py-6 text-center text-xs text-slate-500">
                                  No unsupported protocols or EtherTypes observed.
                                </td>
                              </tr>
                            ) : (
                              protocolStats.unsupported_breakdown.map((u) => (
                                <tr key={u.label}>
                                  <td className="px-3 py-2 font-mono text-[11px] text-amber-300">
                                    {u.label}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono text-slate-300">
                                    {u.packets.toLocaleString()}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono text-slate-400">
                                    {formatBytes(u.bytes)}
                                  </td>
                                </tr>
                              ))
                            )}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </section>
              )}

              {/* 4. DNS & TLS SNI / HTTP Host Inspection Split Grid */}
              <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
                {/* DNS Inspection */}
                <section className="flex flex-col rounded-xl border border-slate-800/90 bg-[#0b111a]">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-4">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        DNS Inspection
                      </h3>
                      <p className="text-xs text-slate-500">
                        Extracted DNS queries & responses (deduplicated per flow)
                      </p>
                    </div>
                    <span className="font-mono text-xs text-sky-300">
                      {dnsQueries.length} shown
                    </span>
                  </div>

                  <div className="max-h-96 overflow-auto">
                    <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                      <thead className="sticky top-0 bg-[#070b12] text-[11px] uppercase tracking-wider text-slate-400">
                        <tr>
                          <th className="px-3.5 py-2.5 font-semibold">Domain</th>
                          <th className="px-3.5 py-2.5 font-semibold">Source</th>
                          <th className="px-3.5 py-2.5 font-semibold">Destination</th>
                          <th className="px-3.5 py-2.5 font-semibold text-right">Packet</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {dnsQueries.length === 0 ? (
                          <tr>
                            <td
                              colSpan={4}
                              className="px-4 py-10 text-center text-xs text-slate-500"
                            >
                              No matching DNS query records in current window.
                            </td>
                          </tr>
                        ) : (
                          dnsQueries.map((rec, idx) => (
                            <tr
                              key={`${rec.packet_id}-${rec.domain}-${idx}`}
                              className="hover:bg-slate-900/70"
                            >
                              <td className="max-w-44 truncate px-3.5 py-2.5 font-mono text-sky-300" title={rec.domain}>
                                {rec.domain}
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] text-slate-300">
                                {rec.src_ip}:{rec.src_port}
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] text-slate-400">
                                {rec.dst_ip}:{rec.dst_port}
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2.5 text-right font-mono text-[11px] text-slate-400">
                                <div>#{rec.packet_id} · {formatBytes(rec.size)}</div>
                                <div className="text-[10px] text-slate-500">
                                  {formatIsoTime(rec.timestamp)} · payload {rec.payload_len} B
                                </div>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </section>

                {/* TLS SNI & HTTP Host Inspection */}
                <section className="flex flex-col rounded-xl border border-slate-800/90 bg-[#0b111a]">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-4">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        TLS SNI & HTTP Host Inspection
                      </h3>
                      <p className="text-xs text-slate-500">
                        Server names and HTTP hosts from handshake/header metadata
                      </p>
                    </div>
                    <span className="font-mono text-xs text-cyan-300">
                      {hostRecords.length} shown
                    </span>
                  </div>

                  <div className="max-h-96 overflow-auto">
                    <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                      <thead className="sticky top-0 bg-[#070b12] text-[11px] uppercase tracking-wider text-slate-400">
                        <tr>
                          <th className="px-3.5 py-2.5 font-semibold">Hostname / App</th>
                          <th className="px-3.5 py-2.5 font-semibold">Source</th>
                          <th className="px-3.5 py-2.5 font-semibold">Endpoints</th>
                          <th className="px-3.5 py-2.5 font-semibold text-right">Metadata</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {hostRecords.length === 0 ? (
                          <tr>
                            <td
                              colSpan={4}
                              className="px-4 py-10 text-center text-xs text-slate-500"
                            >
                              No matching TLS SNI or HTTP Host records in current window.
                            </td>
                          </tr>
                        ) : (
                          hostRecords.map((rec, idx) => (
                            <tr
                              key={`${rec.packet_id}-${rec.host}-${idx}`}
                              className="hover:bg-slate-900/70"
                            >
                              <td className="px-3.5 py-2.5">
                                <div className="max-w-44 truncate font-mono text-slate-200" title={rec.host}>
                                  {rec.host}
                                </div>
                                <div className="mt-0.5 text-[11px] text-teal-300">
                                  {rec.app}
                                </div>
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2.5">
                                <span
                                  className={`inline-flex rounded border px-2 py-0.5 font-mono text-[10px] font-medium ${
                                    SOURCE_BADGE[rec.inspection_source] ?? SOURCE_BADGE.NONE
                                  }`}
                                >
                                  {rec.inspection_source}
                                </span>
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] text-slate-300">
                                <div>{rec.src_ip}:{rec.src_port}</div>
                                <div className="text-slate-500">→ {rec.dst_ip}:{rec.dst_port}</div>
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2.5 text-right font-mono text-[11px] text-slate-400">
                                <div>
                                  #{rec.packet_id} · {rec.tcp_flags || rec.protocol}
                                </div>
                                <div className="text-[10px] text-slate-500">
                                  {formatBytes(rec.size)} (payload {rec.payload_len} B)
                                </div>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </section>
              </div>

              {/* 5. Flow Explorer */}
              <section className="rounded-xl border border-slate-800/90 bg-[#0b111a]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-4">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">
                      Bidirectional Flow Explorer
                    </h3>
                    <p className="text-xs text-slate-500">
                      Showing {flows.length} of {flowsData.total_retained} retained canonical IPv4 & IPv6 TCP/UDP flows (ICMP & ARP tracked separately)
                    </p>
                  </div>
                  <span className="font-mono text-xs text-slate-400">
                    Retained Cap: {bufferLimits?.max_flows || 1000}
                  </span>
                </div>

                <div className="max-h-[30rem] overflow-auto">
                  <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                    <thead className="sticky top-0 bg-[#070b12] text-[11px] uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-3.5 py-2.5 font-semibold">Endpoints (Src ↔ Dst)</th>
                        <th className="px-3.5 py-2.5 font-semibold">Protocol</th>
                        <th className="px-3.5 py-2.5 font-semibold">App / SNI</th>
                        <th className="px-3.5 py-2.5 font-semibold">Traffic (Total & Direction)</th>
                        <th className="px-3.5 py-2.5 font-semibold">TCP Flags</th>
                        <th className="px-3.5 py-2.5 font-semibold">State</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {flows.length === 0 ? (
                        <tr>
                          <td
                            colSpan={6}
                            className="px-4 py-10 text-center text-xs text-slate-500"
                          >
                            No flows match the active filters.
                          </td>
                        </tr>
                      ) : (
                        flows.map((flow) => {
                          const v6 = isIPv6Flow(flow);
                          const flagsList = flow.tcp_flags_seen || [];
                          return (
                            <tr key={flow.flow_id} className="hover:bg-slate-900/70">
                              <td className="px-3.5 py-2.5 font-mono text-[11px] text-slate-200">
                                <div className="max-w-xs truncate" title={`${flow.src_ip}:${flow.src_port}`}>
                                  {flow.src_ip}:{flow.src_port}
                                </div>
                                <div className="max-w-xs truncate text-slate-400" title={`${flow.dst_ip}:${flow.dst_port}`}>
                                  ↔ {flow.dst_ip}:{flow.dst_port}
                                </div>
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2.5">
                                <div className="flex items-center gap-1.5">
                                  <IpFamilyBadge isV6={v6} />
                                  <span className="font-mono text-[11px] text-slate-300">
                                    {flow.protocol}
                                  </span>
                                </div>
                              </td>
                              <td className="px-3.5 py-2.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-medium text-teal-300">
                                    {flow.app}
                                  </span>
                                  <span
                                    className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                                      SOURCE_BADGE[flow.inspection_source] ?? SOURCE_BADGE.NONE
                                    }`}
                                  >
                                    {flow.inspection_source}
                                  </span>
                                </div>
                                <div
                                  className="mt-0.5 max-w-48 truncate font-mono text-[11px] text-slate-400"
                                  title={flow.sni || ""}
                                >
                                  {flow.sni || "—"}
                                </div>
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px]">
                                <div className="text-slate-200">
                                  {flow.packets} pkts · {formatBytes(flow.bytes)}
                                </div>
                                <div className="mt-0.5 text-[10px] text-slate-500">
                                  Out {flow.packets_out} ({formatBytes(flow.bytes_out)}) · In{" "}
                                  {flow.packets_in} ({formatBytes(flow.bytes_in)})
                                </div>
                              </td>
                              <td className="max-w-48 px-3.5 py-2.5">
                                {flagsList.length === 0 ? (
                                  <span className="font-mono text-[11px] text-slate-500">
                                    —
                                  </span>
                                ) : (
                                  <div className="flex flex-wrap gap-1">
                                    {flagsList.slice(0, 6).map((flg) => (
                                      <span
                                        key={flg}
                                        className="rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                                      >
                                        {flg}
                                      </span>
                                    ))}
                                    {flagsList.length > 6 && (
                                      <span className="font-mono text-[10px] text-slate-500">
                                        +{flagsList.length - 6}
                                      </span>
                                    )}
                                  </div>
                                )}
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2.5">
                                <span
                                  className={`inline-flex rounded border px-2 py-0.5 font-mono text-[10px] font-medium uppercase ${
                                    FLOW_STATE_BADGE[flow.state] ?? FLOW_STATE_BADGE.active
                                  }`}
                                >
                                  {flow.state}
                                </span>
                                <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                                  {formatIsoTime(flow.last_seen)}
                                </div>
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </section>

              {/* 6. ICMP/ICMPv6, ARP & Unsupported Activity */}
              <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
                <section className="flex flex-col rounded-xl border border-slate-800/90 bg-[#0b111a]">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-4">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        ICMP & ICMPv6 Control Events
                      </h3>
                      <p className="text-xs text-slate-500">
                        Recent ICMP / ICMPv6 packets (type, code, identifier/sequence)
                      </p>
                    </div>
                    <span className="font-mono text-xs text-sky-300">
                      {icmpRecords.length} shown
                    </span>
                  </div>

                  <div className="max-h-72 overflow-auto">
                    <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                      <thead className="sticky top-0 bg-[#070b12] text-[10px] uppercase tracking-wider text-slate-400">
                        <tr>
                          <th className="px-3.5 py-2.5 font-semibold">Proto</th>
                          <th className="px-3.5 py-2.5 font-semibold">Endpoints</th>
                          <th className="px-3.5 py-2.5 font-semibold">Type / Code</th>
                          <th className="px-3.5 py-2.5 font-semibold text-right">Details</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {icmpRecords.length === 0 ? (
                          <tr>
                            <td colSpan={4} className="px-4 py-8 text-center text-xs text-slate-500">
                              No ICMP or ICMPv6 packets observed in current window.
                            </td>
                          </tr>
                        ) : (
                          icmpRecords.map((rec, idx) => (
                            <tr key={`${rec.packet_id}-icmp-${idx}`} className="hover:bg-slate-900/70">
                              <td className="whitespace-nowrap px-3.5 py-2 font-mono text-[11px] text-sky-300">
                                {rec.protocol}
                              </td>
                              <td className="px-3.5 py-2 font-mono text-[11px] text-slate-300">
                                <div className="max-w-48 truncate">{rec.src_ip}</div>
                                <div className="max-w-48 truncate text-slate-500">→ {rec.dst_ip}</div>
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2 font-mono text-[11px] text-slate-200">
                                Type {rec.icmp_type} / Code {rec.icmp_code}
                              </td>
                              <td className="whitespace-nowrap px-3.5 py-2 text-right font-mono text-[10px] text-slate-400">
                                {rec.icmp_id != null ? `ID ${rec.icmp_id} Seq ${rec.icmp_seq}` : `${formatBytes(rec.size)}`}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </section>

                <section className="flex flex-col rounded-xl border border-slate-800/90 bg-[#0b111a]">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-4">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        ARP & Unsupported Link-Layer Events
                      </h3>
                      <p className="text-xs text-slate-500">
                        ARP requests/replies and non-IP / unsupported protocol frames
                      </p>
                    </div>
                    <span className="font-mono text-xs text-slate-400">
                      {arpRecords.length} ARP · {unsupportedRecords.length} unsupported
                    </span>
                  </div>

                  <div className="max-h-72 overflow-auto">
                    <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                      <thead className="sticky top-0 bg-[#070b12] text-[10px] uppercase tracking-wider text-slate-400">
                        <tr>
                          <th className="px-3.5 py-2.5 font-semibold">Kind</th>
                          <th className="px-3.5 py-2.5 font-semibold">Sender / Source</th>
                          <th className="px-3.5 py-2.5 font-semibold">Target / Dest</th>
                          <th className="px-3.5 py-2.5 font-semibold text-right">Size</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {arpRecords.length === 0 && unsupportedRecords.length === 0 ? (
                          <tr>
                            <td colSpan={4} className="px-4 py-8 text-center text-xs text-slate-500">
                              No ARP or unsupported EtherType packets observed in current window.
                            </td>
                          </tr>
                        ) : (
                          <>
                            {arpRecords.map((rec, idx) => (
                              <tr key={`${rec.packet_id}-arp-${idx}`} className="hover:bg-slate-900/70">
                                <td className="whitespace-nowrap px-3.5 py-2 font-mono text-[11px] text-teal-300">
                                  ARP {rec.arp_op.toUpperCase()}
                                </td>
                                <td className="px-3.5 py-2 font-mono text-[11px] text-slate-300">
                                  <div>{rec.sender_ip || "—"}</div>
                                  <div className="text-[10px] text-slate-500">{rec.sender_mac}</div>
                                </td>
                                <td className="px-3.5 py-2 font-mono text-[11px] text-slate-300">
                                  <div>{rec.target_ip || "—"}</div>
                                  <div className="text-[10px] text-slate-500">{rec.target_mac}</div>
                                </td>
                                <td className="whitespace-nowrap px-3.5 py-2 text-right font-mono text-[11px] text-slate-400">
                                  {formatBytes(rec.size)}
                                </td>
                              </tr>
                            ))}
                            {unsupportedRecords.map((rec, idx) => (
                              <tr key={`${rec.packet_id}-unsup-${idx}`} className="hover:bg-slate-900/70">
                                <td className="whitespace-nowrap px-3.5 py-2 font-mono text-[11px] text-amber-300">
                                  {rec.ether_type_name || rec.protocol}
                                </td>
                                <td className="max-w-44 truncate px-3.5 py-2 font-mono text-[11px] text-slate-300">
                                  {rec.src_ip}
                                </td>
                                <td className="max-w-44 truncate px-3.5 py-2 font-mono text-[11px] text-slate-400">
                                  {rec.dst_ip}
                                </td>
                                <td className="whitespace-nowrap px-3.5 py-2 text-right font-mono text-[11px] text-slate-400">
                                  {formatBytes(rec.size)}
                                </td>
                              </tr>
                            ))}
                          </>
                        )}
                      </tbody>
                    </table>
                  </div>
                </section>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
