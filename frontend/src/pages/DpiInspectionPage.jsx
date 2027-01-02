import { useCallback, useEffect, useMemo, useState } from "react";
import { CloseIcon, RefreshIcon } from "../components/Icons.jsx";
import {
  fetchDpiDomains,
  fetchDpiFlows,
  fetchDpiProtocols,
  fetchDpiSummary,
} from "../services/api.js";

const FLOW_STATES = ["ALL", "active", "closed", "blocked"];
const PROTOCOL_OPTIONS = ["ALL", "TCP", "UDP", "IPv6-TCP", "IPv6-UDP", "OTHER"];
const IP_VERSION_OPTIONS = [
  { value: "ALL", label: "IPv4 + IPv6" },
  { value: "4", label: "IPv4 Only" },
  { value: "6", label: "IPv6 Only" },
];

const SEGMENT_COLORS = [
  "bg-dark-primary-container",
  "bg-dark-secondary",
  "bg-warning",
  "bg-success",
  "bg-dark-outline",
];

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
  return d.toLocaleTimeString([], { hour12: false });
}

function isIPv6Flow(flow) {
  return (
    (flow?.protocol || "").startsWith("IPv6") ||
    flow?.protocol === "ICMPv6" ||
    String(flow?.src_ip || "").includes(":") ||
    String(flow?.dst_ip || "").includes(":")
  );
}

function FlowStatusBadge({ flow }) {
  if (flow.state === "blocked" || flow.action === "DROP") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-dark-error-container px-2.5 py-1 font-label text-[12px] font-medium text-dark-on-error-container">
        <span className="h-1.5 w-1.5 rounded-full bg-dark-error" aria-hidden="true" />
        Blocked
      </span>
    );
  }
  if (flow.inspection_source && flow.inspection_source !== "NONE" && flow.inspection_source !== "PORT_FALLBACK") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-success-container px-2.5 py-1 font-label text-[12px] font-medium text-on-success-container">
        <span className="h-1.5 w-1.5 rounded-full bg-success" aria-hidden="true" />
        {flow.inspection_source}
      </span>
    );
  }
  if (flow.inspection_source === "PORT_FALLBACK") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-warning-container px-2.5 py-1 font-label text-[12px] font-medium text-on-warning-container">
        <span className="h-1.5 w-1.5 rounded-full bg-warning" aria-hidden="true" />
        Port Fallback
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-full bg-dark-surface-container-high px-2.5 py-1 font-label text-[12px] font-medium text-dark-on-surface-variant">
      {flow.state === "closed" ? "Closed" : "Unclassified"}
    </span>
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

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [isBackendReachable, setIsBackendReachable] = useState(true);

  const [activeTab, setActiveTab] = useState("flows");
  const [selectedFlow, setSelectedFlow] = useState(null);
  const [detailOpen, setDetailOpen] = useState(false);

  const [appFilter, setAppFilter] = useState("ALL");
  const [protocolFilter, setProtocolFilter] = useState("ALL");
  const [ipVersionFilter, setIpVersionFilter] = useState("ALL");
  const [stateFilter, setStateFilter] = useState("ALL");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchInput.trim()), 220);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const loadDpiData = useCallback(
    async ({ silent = false } = {}) => {
      if (silent && document.hidden) return;
      if (!silent) setRefreshing(true);
      setErrorMessage("");
      try {
        const [summaryResp, flowsResp, domainsResp] = await Promise.all([
          fetchDpiSummary({ topN: 20 }),
          fetchDpiFlows({
            limit: 100,
            app: appFilter,
            protocol: protocolFilter,
            ipVersion: ipVersionFilter,
            state: stateFilter,
            search: debouncedSearch,
          }),
          fetchDpiDomains({
            limit: 100,
            source: "all",
            app: appFilter,
            search: debouncedSearch,
          }),
        ]);
        setSummary(summaryResp);
        const nextFlows = flowsResp?.flows || [];
        setFlowsData(flowsResp || { count: 0, total_retained: 0, flows: [] });
        setDomainsData(domainsResp || { summary: null, top_domains: [], dns_queries: [], host_records: [] });
        setIsBackendReachable(true);
        if (nextFlows.length > 0 && !selectedFlow) {
          setSelectedFlow(nextFlows[0]);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Failed to load DPI telemetry.";
        setErrorMessage(msg);
        if (msg.toLowerCase().includes("unable to reach backend")) {
          setIsBackendReachable(false);
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [appFilter, protocolFilter, ipVersionFilter, stateFilter, debouncedSearch, selectedFlow]
  );

  useEffect(() => {
    loadDpiData();
  }, [loadDpiData]);

  const isCaptureActive = Boolean(summary?.status?.is_active);

  useEffect(() => {
    if (!isCaptureActive) return undefined;
    const intervalId = setInterval(() => loadDpiData({ silent: true }), 2000);
    return () => clearInterval(intervalId);
  }, [isCaptureActive, loadDpiData]);

  const appBreakdown = useMemo(() => summary?.app_breakdown || [], [summary]);
  const availableApps = useMemo(
    () => ["ALL", ...Array.from(new Set(appBreakdown.map((i) => i.app).filter(Boolean)))],
    [appBreakdown]
  );

  // Build top-4 + Other bar segments matching design3.html
  const distributionSegments = useMemo(() => {
    if (appBreakdown.length === 0) return [];
    const top4 = appBreakdown.slice(0, 4);
    const restPct = appBreakdown.slice(4).reduce((acc, i) => acc + (i.share_pct || 0), 0);
    const segments = top4.map((item, idx) => ({
      label: item.app,
      pct: item.share_pct || 0,
      color: SEGMENT_COLORS[idx],
    }));
    if (restPct > 0.1) {
      segments.push({ label: "Other", pct: restPct, color: SEGMENT_COLORS[4] });
    }
    return segments;
  }, [appBreakdown]);

  const resetFilters = () => {
    setAppFilter("ALL");
    setProtocolFilter("ALL");
    setIpVersionFilter("ALL");
    setStateFilter("ALL");
    setSearchInput("");
    setDebouncedSearch("");
  };

  const traffic = summary?.traffic;
  const classification = summary?.classification;
  const flows = flowsData?.flows || [];
  const dnsQueries = domainsData?.dns_queries || [];
  const hostRecords = domainsData?.host_records || [];

  const captureStatus = summary?.status?.capture_status || "idle";
  const hasSession =
    Boolean(summary) &&
    (isCaptureActive ||
      captureStatus === "stopped" ||
      (traffic?.total_packets || 0) > 0 ||
      flows.length > 0 ||
      dnsQueries.length > 0);

  const hasActiveFilters =
    appFilter !== "ALL" ||
    protocolFilter !== "ALL" ||
    ipVersionFilter !== "ALL" ||
    stateFilter !== "ALL" ||
    Boolean(searchInput.trim());

  const disconnected = backendStatus === "disconnected" || !isBackendReachable;

  return (
    <main className="flex min-w-0 flex-1 flex-col gap-6 p-4 sm:p-8">
      {/* Top Breakdown Summary matching design3.html */}
      <section
        aria-label="Traffic Breakdown"
        className="dt-surface-card flex flex-col gap-4 rounded-md border border-dark-outline-variant/50 p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-col gap-1">
            <h1 className="font-title text-[15px] font-semibold text-dark-on-surface">
              Detected Applications &amp; Protocols
            </h1>
            <span className="font-body text-[14px] text-dark-on-surface-variant">
              {hasSession
                ? `${traffic.active_connections} active connections · ${flowsData.total_retained} retained bidirectional flows classified across ${appBreakdown.length} applications (${classification.classification_rate}% classified)`
                : "No inspection telemetry loaded yet (HTTPS payloads remain encrypted; metadata extraction only)"}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-5">
            {distributionSegments.map((seg) => (
              <div key={seg.label} className="flex items-center gap-1.5">
                <span className={`h-2.5 w-2.5 rounded-sm ${seg.color}`} aria-hidden="true" />
                <span className="font-label text-[12px] font-medium text-dark-on-surface">
                  {seg.label}
                </span>
                <span className="font-mono text-[12px] text-dark-outline tabular-nums">
                  {seg.pct.toFixed(0)}%
                </span>
              </div>
            ))}
            <button
              type="button"
              onClick={() => loadDpiData()}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 rounded border border-dark-outline-variant/60 bg-dark-surface-container px-2.5 py-1 font-label text-[12px] text-dark-on-surface-variant hover:text-dark-on-surface"
            >
              <RefreshIcon className={`h-3.5 w-3.5 ${refreshing ? "animate-spin text-dark-primary" : ""}`} />
              Refresh
            </button>
          </div>
        </div>

        <div
          className="flex h-2 w-full gap-0.5 overflow-hidden rounded-full bg-dark-surface-container-highest"
          aria-hidden="true"
        >
          {distributionSegments.map((seg) => (
            <div
              key={seg.label}
              className={`h-full ${seg.color}`}
              style={{ width: `${Math.max(2, seg.pct)}%` }}
            />
          ))}
        </div>

        {disconnected && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-2 rounded border border-dark-error/40 bg-dark-error-container/85 px-3 py-2 text-xs text-dark-on-error-container"
          >
            <span>{errorMessage || "Backend disconnected."}</span>
            {onRetryConnection && (
              <button
                type="button"
                onClick={() => {
                  onRetryConnection();
                  loadDpiData();
                }}
                className="rounded bg-dark-error px-2.5 py-1 font-label font-medium text-dark-on-error"
              >
                Retry
              </button>
            )}
          </div>
        )}
      </section>

      {loading && !summary ? (
        <div className="dt-surface-card flex flex-col items-center justify-center rounded-md border border-dark-outline-variant/50 px-6 py-16 text-center">
          <RefreshIcon className="h-6 w-6 animate-spin text-dark-primary" />
          <p className="mt-3 text-sm text-dark-on-surface">Loading DPI Inspection telemetry...</p>
        </div>
      ) : !hasSession ? (
        <div className="dt-surface-card flex flex-col items-center justify-center rounded-md border border-dashed border-dark-outline-variant/60 px-6 py-16 text-center">
          <p className="text-sm font-medium text-dark-on-surface">No inspection data available</p>
          <p className="mt-1 max-w-md text-xs text-dark-on-surface-variant">
            Start a capture session in Live Monitor to populate bidirectional flows, DNS lookups, TLS SNI hostnames, and multi-protocol counters.
          </p>
          {onOpenLiveMonitor && (
            <button
              type="button"
              onClick={onOpenLiveMonitor}
              className="mt-4 rounded bg-dark-primary-container px-4 py-2 font-label text-[13px] font-medium text-dark-on-primary-container hover:bg-dark-primary hover:text-dark-on-primary"
            >
              Open Live Monitor
            </button>
          )}
        </div>
      ) : (
        /* Horizontal Tabs + Filters matching design3.html */
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-dark-outline-variant/60">
            <div role="tablist" aria-label="DPI Inspection Views" className="flex flex-wrap items-center gap-6">
              {[
                { id: "flows", label: "Flows" },
                { id: "applications", label: "Applications" },
                { id: "dns", label: "DNS / Domains" },
              ].map((tab) => {
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setActiveTab(tab.id)}
                    className={`border-b-2 pb-2 font-label text-[13px] font-medium transition-colors duration-120 ${
                      active
                        ? "border-dark-primary text-dark-on-surface"
                        : "border-transparent text-dark-on-surface-variant hover:text-dark-on-surface"
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-2 pb-2">
              <input
                type="search"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search IP, port, app, or domain..."
                aria-label="Search DPI telemetry"
                className="w-56 rounded border border-dark-outline-variant/70 bg-dark-surface-container-low px-3 py-1.5 font-body text-[13px] text-dark-on-surface placeholder:text-dark-outline focus:border-dark-primary focus:outline-none"
              />

              <select
                aria-label="Filter by protocol"
                value={protocolFilter}
                onChange={(e) => setProtocolFilter(e.target.value)}
                className="rounded border border-dark-outline-variant/70 bg-dark-surface-container-low px-2.5 py-1.5 font-label text-[12px] text-dark-on-surface focus:outline-none"
              >
                {PROTOCOL_OPTIONS.map((p) => (
                  <option key={p} value={p}>
                    {p === "ALL" ? "All Protocols" : p}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter by IP version"
                value={ipVersionFilter}
                onChange={(e) => setIpVersionFilter(e.target.value)}
                className="rounded border border-dark-outline-variant/70 bg-dark-surface-container-low px-2.5 py-1.5 font-label text-[12px] text-dark-on-surface focus:outline-none"
              >
                {IP_VERSION_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter by flow state"
                value={stateFilter}
                onChange={(e) => setStateFilter(e.target.value)}
                className="rounded border border-dark-outline-variant/70 bg-dark-surface-container-low px-2.5 py-1.5 font-label text-[12px] text-dark-on-surface focus:outline-none"
              >
                {FLOW_STATES.map((st) => (
                  <option key={st} value={st}>
                    {st === "ALL" ? "All States" : st.toUpperCase()}
                  </option>
                ))}
              </select>

              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={resetFilters}
                  className="rounded border border-dark-outline-variant/60 px-2.5 py-1.5 font-label text-[12px] text-dark-primary hover:underline"
                >
                  Reset
                </button>
              )}
            </div>
          </div>

          {/* Panel 1: Flows (8/4 Split matching design3.html) */}
          {activeTab === "flows" && (
            <div className="grid grid-cols-12 items-start gap-6">
              <div className={detailOpen && selectedFlow ? "col-span-12 min-w-0 lg:col-span-8" : "col-span-12 min-w-0"}>
                <div className="dt-surface-card w-full overflow-x-auto rounded-md border border-dark-outline-variant/60">
                  <div className="max-h-[36rem] overflow-auto">
                    <table className="w-full border-collapse text-left">
                      <thead className="sticky top-0 z-10 bg-dark-surface-container">
                        <tr className="border-b border-dark-outline-variant/60">
                          <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Source (IP:Port)</th>
                          <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Destination (IP:Port)</th>
                          <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Protocol</th>
                          <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Application / SNI</th>
                          <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Classification</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-dark-outline-variant/40">
                        {flows.length === 0 ? (
                          <tr>
                            <td colSpan={5} className="px-4 py-12 text-center font-body text-[13px] text-dark-on-surface-variant">
                              No canonical flows match the current filters.
                            </td>
                          </tr>
                        ) : (
                          flows.map((flow) => {
                            const isSelected = detailOpen && selectedFlow?.flow_id === flow.flow_id;
                            return (
                              <tr
                                key={flow.flow_id}
                                aria-selected={isSelected ? "true" : "false"}
                                onClick={() => {
                                  setSelectedFlow(flow);
                                  setDetailOpen(true);
                                }}
                                className="cursor-pointer transition-colors duration-120 hover:bg-dark-surface-container-high aria-selected:bg-dark-secondary-container/40"
                              >
                                <td className="px-4 py-3 font-mono text-[12px] text-dark-on-surface tabular-nums">
                                  {flow.src_ip}:{flow.src_port}
                                </td>
                                <td className="px-4 py-3 font-mono text-[12px] text-dark-on-surface tabular-nums">
                                  {flow.dst_ip}:{flow.dst_port}
                                </td>
                                <td className="px-4 py-3 font-body text-[13px] text-dark-primary">
                                  {flow.protocol}
                                </td>
                                <td className="px-4 py-3">
                                  <div className="font-body text-[13px] text-dark-on-surface">{flow.app}</div>
                                  {flow.sni && (
                                    <div className="max-w-44 truncate font-mono text-[11px] text-dark-outline">
                                      {flow.sni}
                                    </div>
                                  )}
                                </td>
                                <td className="px-4 py-3">
                                  <FlowStatusBadge flow={flow} />
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>

              {detailOpen && selectedFlow && (
                <aside
                  aria-label="Flow Inspection Details"
                  className="dt-surface-panel col-span-12 flex flex-col gap-5 rounded-lg border border-dark-outline-variant/60 p-6 lg:col-span-4"
                >
                  <div className="flex items-center justify-between border-b border-dark-outline-variant/40 pb-2">
                    <div className="flex flex-col gap-1">
                      <span className="font-label text-[12px] text-dark-outline">
                        Flow Inspection
                      </span>
                      <h2 className="font-title text-[15px] font-semibold text-dark-on-surface">
                        {selectedFlow.app} · {selectedFlow.state.toUpperCase()}
                      </h2>
                    </div>
                    <button
                      type="button"
                      onClick={() => setDetailOpen(false)}
                      aria-label="Close flow details"
                      className="inline-flex h-8 w-8 items-center justify-center rounded text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface"
                    >
                      <CloseIcon className="h-4 w-4" />
                    </button>
                  </div>

                  <dl className="grid grid-cols-2 gap-x-3 gap-y-4">
                    <div className="col-span-2 flex flex-col gap-1">
                      <dt className="font-label text-[12px] text-dark-outline">Bidirectional Tuple</dt>
                      <dd className="break-all font-mono text-[12px] text-dark-on-surface tabular-nums">
                        {selectedFlow.src_ip}:{selectedFlow.src_port} ↔ {selectedFlow.dst_ip}:{selectedFlow.dst_port}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1">
                      <dt className="font-label text-[12px] text-dark-outline">DPI Source</dt>
                      <dd className="font-mono text-[12px] text-dark-on-surface">
                        {selectedFlow.inspection_source}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1">
                      <dt className="font-label text-[12px] text-dark-outline">IP Family</dt>
                      <dd className="font-mono text-[12px] text-dark-on-surface-variant">
                        {isIPv6Flow(selectedFlow) ? "IPv6" : "IPv4"} · {selectedFlow.protocol}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1">
                      <dt className="font-label text-[12px] text-dark-outline">Outbound</dt>
                      <dd className="font-mono text-[12px] text-dark-on-surface-variant tabular-nums">
                        {selectedFlow.packets_out} pkts · {formatBytes(selectedFlow.bytes_out)}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1">
                      <dt className="font-label text-[12px] text-dark-outline">Inbound</dt>
                      <dd className="font-mono text-[12px] text-dark-on-surface-variant tabular-nums">
                        {selectedFlow.packets_in} pkts · {formatBytes(selectedFlow.bytes_in)}
                      </dd>
                    </div>
                    <div className="col-span-2 flex flex-col gap-1">
                      <dt className="font-label text-[12px] text-dark-outline">Server Name / Host</dt>
                      <dd className="break-all font-mono text-[12px] text-dark-primary">
                        {selectedFlow.sni || "—"}
                      </dd>
                    </div>
                    <div className="col-span-2 flex flex-col gap-1">
                      <dt className="font-label text-[12px] text-dark-outline">TCP Flags Seen</dt>
                      <dd className="font-mono text-[12px] text-dark-on-surface-variant">
                        {(selectedFlow.tcp_flags_seen || []).join(", ") || "—"}
                      </dd>
                    </div>
                  </dl>

                  <div className="flex flex-col gap-1 border-t border-dark-outline-variant/40 pt-3">
                    <span className="font-label text-[12px] text-dark-outline">Timestamps</span>
                    <p className="font-mono text-[12px] text-dark-on-surface-variant">
                      First {formatIsoTime(selectedFlow.first_seen)} · Last {formatIsoTime(selectedFlow.last_seen)}
                    </p>
                  </div>
                </aside>
              )}
            </div>
          )}

          {/* Panel 2: Applications matching design3.html */}
          {activeTab === "applications" && (
            <div className="dt-surface-card w-full overflow-x-auto rounded-md border border-dark-outline-variant/60">
              <div className="flex items-center justify-between border-b border-dark-outline-variant/50 px-4 py-3">
                <span className="font-label text-[12px] text-dark-on-surface-variant">
                  Click any application row to filter flows and domains ({appFilter === "ALL" ? "All Apps" : `Filtered: ${appFilter}`})
                </span>
                <select
                  aria-label="Application selector"
                  value={appFilter}
                  onChange={(e) => setAppFilter(e.target.value)}
                  className="rounded border border-dark-outline-variant/70 bg-dark-surface-container px-2.5 py-1 font-label text-[12px] text-dark-on-surface"
                >
                  {availableApps.map((a) => (
                    <option key={a} value={a}>
                      {a === "ALL" ? "All Applications" : a}
                    </option>
                  ))}
                </select>
              </div>
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-dark-outline-variant/60 bg-dark-surface-container">
                    <th className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Application</th>
                    <th className="px-4 py-2.5 text-right font-label text-[12px] font-medium text-dark-on-surface-variant">Active Flows</th>
                    <th className="px-4 py-2.5 text-right font-label text-[12px] font-medium text-dark-on-surface-variant">Packets</th>
                    <th className="px-4 py-2.5 text-right font-label text-[12px] font-medium text-dark-on-surface-variant">Total Volume</th>
                    <th className="px-4 py-2.5 text-right font-label text-[12px] font-medium text-dark-on-surface-variant">Share</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/40">
                  {appBreakdown.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-4 py-10 text-center text-xs text-dark-on-surface-variant">
                        No application statistics observed yet.
                      </td>
                    </tr>
                  ) : (
                    appBreakdown.map((item) => (
                      <tr
                        key={item.app}
                        onClick={() => setAppFilter((p) => (p === item.app ? "ALL" : item.app))}
                        className={`cursor-pointer transition-colors hover:bg-dark-surface-container-high ${
                          appFilter === item.app ? "bg-dark-secondary-container/40" : ""
                        }`}
                      >
                        <td className="px-4 py-3 font-body text-[14px] text-dark-on-surface">{item.app}</td>
                        <td className="px-4 py-3 text-right font-mono text-[12px] text-dark-on-surface tabular-nums">{item.flows.toLocaleString()}</td>
                        <td className="px-4 py-3 text-right font-mono text-[12px] text-dark-primary tabular-nums">{item.packets.toLocaleString()}</td>
                        <td className="px-4 py-3 text-right font-mono text-[12px] text-dark-on-surface-variant tabular-nums">{formatBytes(item.bytes)}</td>
                        <td className="px-4 py-3 text-right font-mono text-[12px] text-dark-on-surface-variant tabular-nums">{item.share_pct.toFixed(1)}%</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}

          {/* Panel 3: DNS & TLS SNI / HTTP Hosts */}
          {activeTab === "dns" && (
            <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
              <div className="dt-surface-card overflow-x-auto rounded-md border border-dark-outline-variant/60">
                <div className="border-b border-dark-outline-variant/60 bg-dark-surface-container px-4 py-2.5 font-title text-[13px] font-semibold text-dark-on-surface">
                  DNS Queries &amp; Responses ({dnsQueries.length})
                </div>
                <div className="max-h-96 overflow-auto">
                  <table className="w-full border-collapse text-left">
                    <thead className="sticky top-0 bg-dark-surface-container">
                      <tr className="border-b border-dark-outline-variant/60">
                        <th className="px-4 py-2 font-label text-[12px] text-dark-on-surface-variant">Time</th>
                        <th className="px-4 py-2 font-label text-[12px] text-dark-on-surface-variant">Queried Domain</th>
                        <th className="px-4 py-2 font-label text-[12px] text-dark-on-surface-variant">Endpoints</th>
                        <th className="px-4 py-2 font-label text-[12px] text-dark-on-surface-variant">QR / Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-dark-outline-variant/40">
                      {dnsQueries.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="px-4 py-8 text-center text-xs text-dark-on-surface-variant">
                            No DNS records matching filters.
                          </td>
                        </tr>
                      ) : (
                        dnsQueries.map((rec, idx) => (
                          <tr key={`${rec.packet_id}-${idx}`}>
                            <td className="px-4 py-2.5 font-mono text-[12px] text-dark-on-surface-variant tabular-nums">{formatIsoTime(rec.timestamp)}</td>
                            <td className="max-w-44 truncate px-4 py-2.5 font-mono text-[12px] text-dark-on-surface">{rec.domain}</td>
                            <td className="px-4 py-2.5 font-mono text-[11px] text-dark-on-surface-variant">{rec.src_ip} → {rec.dst_ip}</td>
                            <td className="px-4 py-2.5 font-mono text-[11px] text-dark-primary">
                              {rec.dns_qr === 1 ? "RESP" : "QUERY"}
                              {rec.dns_rcode != null ? ` · RC=${rec.dns_rcode}` : ""}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="dt-surface-card overflow-x-auto rounded-md border border-dark-outline-variant/60">
                <div className="border-b border-dark-outline-variant/60 bg-dark-surface-container px-4 py-2.5 font-title text-[13px] font-semibold text-dark-on-surface">
                  TLS SNI / HTTP Host / QUIC ({hostRecords.length})
                </div>
                <div className="max-h-96 overflow-auto">
                  <table className="w-full border-collapse text-left">
                    <thead className="sticky top-0 bg-dark-surface-container">
                      <tr className="border-b border-dark-outline-variant/60">
                        <th className="px-4 py-2 font-label text-[12px] text-dark-on-surface-variant">Hostname</th>
                        <th className="px-4 py-2 font-label text-[12px] text-dark-on-surface-variant">App</th>
                        <th className="px-4 py-2 font-label text-[12px] text-dark-on-surface-variant">Source</th>
                        <th className="px-4 py-2 text-right font-label text-[12px] text-dark-on-surface-variant">Endpoints</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-dark-outline-variant/40">
                      {hostRecords.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="px-4 py-8 text-center text-xs text-dark-on-surface-variant">
                            No SNI or HTTP Host records matching filters.
                          </td>
                        </tr>
                      ) : (
                        hostRecords.map((rec, idx) => (
                          <tr key={`${rec.packet_id}-${idx}`}>
                            <td className="max-w-44 truncate px-4 py-2.5 font-mono text-[12px] text-dark-on-surface">{rec.host}</td>
                            <td className="px-4 py-2.5 font-body text-[13px] text-dark-primary">{rec.app}</td>
                            <td className="px-4 py-2.5 font-mono text-[11px] text-dark-on-surface-variant">{rec.inspection_source}</td>
                            <td className="px-4 py-2.5 text-right font-mono text-[11px] text-dark-outline">{rec.src_ip} → {rec.dst_ip}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </main>
  );
}
