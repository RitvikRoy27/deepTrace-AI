import { Fragment, useCallback, useEffect, useState } from "react";
import AlertInvestigationView from "../components/AlertInvestigationView.jsx";
import { MonitorIcon, RefreshIcon, ThreatIcon } from "../components/Icons.jsx";
import {
  fetchThreatAlerts,
  fetchThreatRules,
  fetchThreatSummary,
} from "../services/api.js";

const ALERT_STATUSES = [
  { value: "all", label: "All States" },
  { value: "active", label: "Active Only" },
  { value: "resolved", label: "Resolved Only" },
];

const SEVERITIES = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"];
const CATEGORIES = [
  "ALL",
  "PORT_SCAN",
  "EXCESSIVE_CONNECTIONS",
  "SUSPICIOUS_DNS",
  "NETWORK_RECON",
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

const SEVERITY_BADGE = {
  CRITICAL: "border-rose-500/50 bg-rose-500/20 text-rose-200",
  HIGH: "border-orange-500/45 bg-orange-500/15 text-orange-300",
  MEDIUM: "border-amber-500/45 bg-amber-500/15 text-amber-300",
  LOW: "border-sky-500/40 bg-sky-500/15 text-sky-300",
};

const ALERT_STATE_BADGE = {
  active: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  resolved: "border-teal-500/35 bg-teal-500/10 text-teal-300",
};

const DISPOSITION_BADGE = {
  Unreviewed: "border-slate-700/80 bg-slate-900 text-slate-400",
  "Under Investigation": "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
  "Benign Activity": "border-teal-500/40 bg-teal-500/15 text-teal-300",
  "Suspicious Activity": "border-amber-500/45 bg-amber-500/15 text-amber-300",
  Escalated: "border-rose-500/50 bg-rose-500/20 text-rose-200",
};

function formatIsoTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${d.toLocaleTimeString([], { hour12: false })}.${ms}`;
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

function EvidenceDetails({ evidence }) {
  if (!evidence) return null;
  const entries = [
    evidence.target_ip != null && ["Target IP", evidence.target_ip],
    evidence.transport != null && ["Transport", evidence.transport],
    evidence.sweep_type != null && ["Sweep Type", evidence.sweep_type],
    evidence.distinct_ports != null && ["Distinct Ports", evidence.distinct_ports],
    evidence.unique_targets != null && ["Distinct Targets", evidence.unique_targets],
    evidence.distinct_targets != null && ["Distinct Targets", evidence.distinct_targets],
    evidence.connection_attempts != null && ["SYN Attempts", evidence.connection_attempts],
    evidence.syn_count != null && ["SYN Count", evidence.syn_count],
    evidence.syn_ack_count != null && ["SYN-ACK Count", evidence.syn_ack_count],
    evidence.rst_count != null && ["RST Count", evidence.rst_count],
    evidence.unanswered_ratio != null && [
      "Unanswered Ratio",
      `${(Number(evidence.unanswered_ratio) * 100).toFixed(1)}%`,
    ],
    evidence.udp_probes != null && ["UDP Probes", evidence.udp_probes],
    evidence.echo_requests != null && ["Echo Requests", evidence.echo_requests],
    evidence.arp_requests != null && ["ARP Requests", evidence.arp_requests],
    evidence.dns_queries != null && ["DNS Queries", evidence.dns_queries],
    evidence.deduplicated_lookups != null && [
      "Deduped Lookups",
      evidence.deduplicated_lookups,
    ],
    evidence.unique_domains != null && ["Unique Domains", evidence.unique_domains],
    evidence.nxdomain_count != null && ["NXDOMAIN Count", evidence.nxdomain_count],
    evidence.servfail_count != null && ["SERVFAIL Count", evidence.servfail_count],
    evidence.window_seconds != null && ["Window", `${evidence.window_seconds}s`],
  ].filter(Boolean);

  return (
    <div className="space-y-3 rounded-lg border border-slate-800/80 bg-[#070b12] p-3.5 text-xs">
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
        {entries.map(([k, v]) => (
          <div key={k} className="rounded border border-slate-800/80 bg-[#0b111a] px-2.5 py-1.5">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">{k}</p>
            <p className="mt-0.5 font-mono text-xs text-slate-200">{String(v)}</p>
          </div>
        ))}
      </div>

      {Array.isArray(evidence.sample_ports) && evidence.sample_ports.length > 0 && (
        <div>
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Sample Ports:{" "}
          </span>
          <span className="font-mono text-[11px] text-cyan-300">
            {evidence.sample_ports.join(", ")}
          </span>
        </div>
      )}

      {Array.isArray(evidence.probed_ports) && evidence.probed_ports.length > 0 && (
        <div>
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Probed Ports:{" "}
          </span>
          <span className="font-mono text-[11px] text-cyan-300">
            {evidence.probed_ports.join(", ")}
          </span>
        </div>
      )}

      {Array.isArray(evidence.sample_targets) && evidence.sample_targets.length > 0 && (
        <div>
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Sample Targets:{" "}
          </span>
          <span className="font-mono text-[11px] text-slate-300">
            {evidence.sample_targets.join(", ")}
          </span>
        </div>
      )}

      {Array.isArray(evidence.sample_domains) && evidence.sample_domains.length > 0 && (
        <div>
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Sample Domains:{" "}
          </span>
          <span className="font-mono text-[11px] text-sky-300">
            {evidence.sample_domains.join(", ")}
          </span>
        </div>
      )}

      {Array.isArray(evidence.resolver_ips) && evidence.resolver_ips.length > 0 && (
        <div>
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Resolver IPs:{" "}
          </span>
          <span className="font-mono text-[11px] text-slate-300">
            {evidence.resolver_ips.join(", ")}
          </span>
        </div>
      )}
    </div>
  );
}

export default function ThreatDetectionPage({
  backendStatus,
  onOpenLiveMonitor,
  onRetryConnection,
}) {
  const [summary, setSummary] = useState(null);
  const [alertsData, setAlertsData] = useState({ count: 0, total_retained: 0, alerts: [] });
  const [rulesData, setRulesData] = useState(null);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [isBackendReachable, setIsBackendReachable] = useState(true);

  const [statusFilter, setStatusFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [expandedIds, setExpandedIds] = useState(() => new Set());
  const [selectedAlertId, setSelectedAlertId] = useState(null);

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
    }, 220);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const loadThreatData = useCallback(
    async ({ silent = false } = {}) => {
      if (!silent) {
        setRefreshing(true);
      }
      setErrorMessage("");

      try {
        const [sumResp, alertsResp, rulesResp] = await Promise.all([
          fetchThreatSummary(),
          fetchThreatAlerts({
            limit: 100,
            status: statusFilter,
            severity: severityFilter,
            category: categoryFilter,
            search: debouncedSearch,
          }),
          fetchThreatRules(),
        ]);

        setSummary(sumResp);
        setAlertsData(alertsResp || { count: 0, total_retained: 0, alerts: [] });
        setRulesData(rulesResp);
        setIsBackendReachable(true);
      } catch (err) {
        const msg =
          err instanceof Error ? err.message : "Failed to load threat telemetry.";
        setErrorMessage(msg);
        if (msg.toLowerCase().includes("unable to reach backend")) {
          setIsBackendReachable(false);
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [statusFilter, severityFilter, categoryFilter, debouncedSearch]
  );

  useEffect(() => {
    loadThreatData();
  }, [loadThreatData]);

  const isCaptureActive = Boolean(summary?.status?.is_active);

  useEffect(() => {
    if (!isCaptureActive) return undefined;
    const intervalId = setInterval(() => {
      loadThreatData({ silent: true });
    }, 2000);
    return () => clearInterval(intervalId);
  }, [isCaptureActive, loadThreatData]);

  const toggleExpand = (id) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const resetFilters = () => {
    setStatusFilter("all");
    setSeverityFilter("ALL");
    setCategoryFilter("ALL");
    setSearchInput("");
    setDebouncedSearch("");
  };

  const captureStatus = summary?.status?.capture_status || "idle";
  const processingStatus = summary?.status?.processing_status || "idle";
  const hasSession =
    Boolean(summary) &&
    (isCaptureActive ||
      captureStatus === "stopped" ||
      (summary?.tracked_sources || 0) > 0 ||
      (summary?.total_retained_alerts || 0) > 0);

  const bySev = summary?.by_severity || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const critHigh = (bySev.CRITICAL || 0) + (bySev.HIGH || 0);
  const medLow = (bySev.MEDIUM || 0) + (bySev.LOW || 0);
  const alerts = alertsData?.alerts || [];
  const disconnected = backendStatus === "disconnected" || !isBackendReachable;

  const hasActiveFilters =
    statusFilter !== "all" ||
    severityFilter !== "ALL" ||
    categoryFilter !== "ALL" ||
    Boolean(searchInput.trim());

  const thresholds = rulesData?.thresholds || summary?.thresholds;

  if (selectedAlertId) {
    return (
      <AlertInvestigationView
        alertId={selectedAlertId}
        onBack={() => {
          setSelectedAlertId(null);
          loadThreatData({ silent: true });
        }}
        onWorkspaceUpdated={() => loadThreatData({ silent: true })}
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* Header & Passive Disclaimer */}
      <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
              <ThreatIcon className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-slate-100">
                Threat Detection
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Real-time passive sliding-window anomaly heuristics over captured IPv4 & IPv6 network telemetry
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <StatusPill label="Capture" value={captureStatus} />
                <StatusPill label="DPI Engine" value={processingStatus} />
                <span className="rounded-full border border-teal-500/30 bg-teal-500/10 px-2.5 py-1 text-[11px] font-medium text-teal-300">
                  Mode: Passive (No Auto-Block)
                </span>
                <span className="rounded-full border border-slate-800 bg-[#070b12] px-2.5 py-1 text-[11px] text-slate-400">
                  DNS Response Telemetry:{" "}
                  <span className="font-mono text-slate-200">
                    {summary?.dns_response_telemetry_available ? "Active (QR/RCODE)" : "Pending DNS packet"}
                  </span>
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => loadThreatData()}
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
          <span className="font-semibold text-slate-300">Passive Detection Notice:</span>{" "}
          Heuristic alerts highlight elevated probing, connection rates, or DNS anomalies based on configured sliding-window thresholds. Alerts are non-authoritative indicators rather than confirmed attacks, and traffic is never blocked automatically.
        </div>

        {disconnected && (
          <div
            className="mt-4 flex flex-col gap-3 rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200 sm:flex-row sm:items-center sm:justify-between"
            role="alert"
          >
            <div>
              <p className="font-semibold text-rose-300">Backend Disconnected</p>
              <p className="mt-0.5 text-rose-200/90">
                {errorMessage || "Unable to connect to the FastAPI backend at http://127.0.0.1:8000."}
              </p>
            </div>
            {onRetryConnection && (
              <button
                type="button"
                onClick={() => {
                  onRetryConnection();
                  loadThreatData();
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
            Loading threat detection state...
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Fetching passive detector summary, alerts, and configured thresholds
          </p>
        </section>
      ) : (
        <>
          {/* KPI Cards */}
          <section
            className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5"
            aria-label="Threat Detection Summary"
          >
            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Active Alerts
              </p>
              <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-100">
                {hasSession ? summary.active_alerts : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasSession
                  ? `${summary.total_retained_alerts} / ${summary.max_retained_alerts} retained`
                  : "Telemetry unavailable"}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Critical / High
              </p>
              <p
                className={`mt-1.5 font-mono text-2xl font-semibold ${
                  hasSession && critHigh > 0 ? "text-rose-300" : "text-slate-200"
                }`}
              >
                {hasSession ? critHigh : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasSession
                  ? `Critical ${bySev.CRITICAL || 0} · High ${bySev.HIGH || 0}`
                  : "No severity counts"}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Medium / Low
              </p>
              <p
                className={`mt-1.5 font-mono text-2xl font-semibold ${
                  hasSession && medLow > 0 ? "text-amber-300" : "text-slate-200"
                }`}
              >
                {hasSession ? medLow : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasSession
                  ? `Medium ${bySev.MEDIUM || 0} · Low ${bySev.LOW || 0}`
                  : "No severity counts"}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Resolved Alerts
              </p>
              <p className="mt-1.5 font-mono text-2xl font-semibold text-teal-300">
                {hasSession ? summary.resolved_alerts : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Auto-resolved after 90s quiet
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Tracked Sources
              </p>
              <p className="mt-1.5 font-mono text-2xl font-semibold text-cyan-300">
                {hasSession ? summary.tracked_sources : "—"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {hasSession
                  ? `Cap ${summary.max_tracked_sources} hosts`
                  : "No capture session"}
              </p>
            </div>
          </section>

          {!hasSession ? (
            <section className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-[#070b12] px-6 py-14 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-full border border-slate-800 bg-slate-900/90 text-slate-400">
                <ThreatIcon className="h-5 w-5" />
              </div>
              <p className="mt-4 text-sm font-semibold text-slate-200">
                No security events recorded
              </p>
              <p className="mt-1.5 max-w-lg text-xs leading-relaxed text-slate-500">
                No packet capture session is currently attached. Start live monitoring in Live Network Monitor to evaluate real-time traffic against threat detection rules without launching a second capture process.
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
              {/* Filters */}
              <section
                className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4"
                aria-label="Threat Alert Filters"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Alert Filters
                    </h3>
                    <p className="text-[11px] text-slate-500">
                      Filter passive heuristic alerts by lifecycle state, severity, category, or host/domain
                    </p>
                  </div>
                  {hasActiveFilters && (
                    <button
                      type="button"
                      onClick={resetFilters}
                      className="rounded-lg border border-slate-700/80 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-cyan-500/40 hover:text-cyan-300"
                    >
                      Reset Filters
                    </button>
                  )}
                </div>

                <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Search IP / Target / Domain
                    </label>
                    <input
                      type="text"
                      value={searchInput}
                      onChange={(e) => setSearchInput(e.target.value)}
                      placeholder="Source IP, target IP, domain..."
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Lifecycle State
                    </label>
                    <select
                      aria-label="Filter by status"
                      value={statusFilter}
                      onChange={(e) => setStatusFilter(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                    >
                      {ALERT_STATUSES.map((st) => (
                        <option key={st.value} value={st.value}>
                          {st.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Severity
                    </label>
                    <select
                      aria-label="Filter by severity"
                      value={severityFilter}
                      onChange={(e) => setSeverityFilter(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                    >
                      {SEVERITIES.map((sev) => (
                        <option key={sev} value={sev}>
                          {sev === "ALL" ? "All Severities" : sev}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Detection Category
                    </label>
                    <select
                      aria-label="Filter by category"
                      value={categoryFilter}
                      onChange={(e) => setCategoryFilter(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                    >
                      {CATEGORIES.map((cat) => (
                        <option key={cat} value={cat}>
                          {cat === "ALL" ? "All Categories" : cat}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              </section>

              {/* Alert Feed */}
              <section className="rounded-xl border border-slate-800/90 bg-[#0b111a]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-4">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">
                      Heuristic Alert Feed
                    </h3>
                    <p className="text-xs text-slate-500">
                      Deduplicated ongoing alerts ordered by active state and latest observation
                    </p>
                  </div>
                  <span className="font-mono text-xs text-slate-400">
                    {alerts.length} shown ({alertsData.total_retained} total)
                  </span>
                </div>

                {alerts.length === 0 ? (
                  <div className="px-6 py-12 text-center">
                    <p className="text-sm font-semibold text-slate-200">
                      {hasActiveFilters
                        ? "No alerts match the current filters"
                        : "No suspicious activity detected under active thresholds"}
                    </p>
                    <p className="mt-1 text-xs text-slate-500">
                      {hasActiveFilters
                        ? "Adjust or reset filters to inspect all recorded detections."
                        : "Traffic is actively evaluated across Port Scanning, Excessive Connections, Suspicious DNS, and Network Reconnaissance rules."}
                    </p>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                      <thead className="bg-[#070b12] text-[11px] uppercase tracking-wider text-slate-400">
                        <tr>
                          <th className="px-4 py-3 font-semibold">Severity / State</th>
                          <th className="px-4 py-3 font-semibold">Category & Indicator</th>
                          <th className="px-4 py-3 font-semibold">Source & Scope</th>
                          <th className="px-4 py-3 font-semibold text-right">Confidence / Hits</th>
                          <th className="px-4 py-3 font-semibold text-right">Timestamps</th>
                          <th className="px-4 py-3 font-semibold text-right">Evidence</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {alerts.map((alert) => {
                          const isExpanded = expandedIds.has(alert.id);
                          return (
                            <Fragment key={alert.id}>
                              <tr className="hover:bg-slate-900/70">
                                <td className="whitespace-nowrap px-4 py-3">
                                  <div className="flex flex-col gap-1.5">
                                    <span
                                      className={`inline-flex w-fit rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                                        SEVERITY_BADGE[alert.severity] ?? SEVERITY_BADGE.LOW
                                      }`}
                                    >
                                      {alert.severity}
                                    </span>
                                    <span
                                      className={`inline-flex w-fit rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                                        ALERT_STATE_BADGE[alert.status] ?? ALERT_STATE_BADGE.active
                                      }`}
                                    >
                                      {alert.status}
                                    </span>
                                  </div>
                                </td>
                                <td className="px-4 py-3">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="font-mono text-[11px] font-semibold text-cyan-300">
                                      {alert.category} · {alert.id}
                                    </span>
                                    {alert.disposition && alert.disposition !== "Unreviewed" && (
                                      <span
                                        className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                                          DISPOSITION_BADGE[alert.disposition] ??
                                          DISPOSITION_BADGE.Unreviewed
                                        }`}
                                      >
                                        {alert.disposition}
                                      </span>
                                    )}
                                    {(alert.note_count || 0) > 0 && (
                                      <span className="rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                        {alert.note_count} note{alert.note_count === 1 ? "" : "s"}
                                      </span>
                                    )}
                                  </div>
                                  <div className="mt-0.5 font-medium text-slate-200">
                                    {alert.title}
                                  </div>
                                  <p className="mt-0.5 max-w-md text-[11px] text-slate-400">
                                    {alert.description}
                                  </p>
                                </td>
                                <td className="px-4 py-3 font-mono text-[11px]">
                                  <div className="flex items-center gap-1.5 text-slate-200">
                                    <span className="rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-400">
                                      {alert.ip_version === 6 ? "IPv6" : alert.ip_version === 4 ? "IPv4" : "L2"}
                                    </span>
                                    <span>{alert.src_ip}</span>
                                  </div>
                                  <div className="mt-1 text-[10px] text-slate-500">
                                    Scope: {alert.target_scope}
                                  </div>
                                </td>
                                <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-[11px]">
                                  <div className="text-teal-300">
                                    {Math.round((alert.confidence || 0) * 100)}% confidence
                                  </div>
                                  <div className="mt-0.5 text-[10px] text-slate-400">
                                    {alert.hit_count} hit{alert.hit_count === 1 ? "" : "s"}
                                  </div>
                                </td>
                                <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-[10px] text-slate-400">
                                  <div>First: {formatIsoTime(alert.first_seen)}</div>
                                  <div className="mt-0.5 text-slate-300">
                                    Last: {formatIsoTime(alert.last_seen)}
                                  </div>
                                </td>
                                <td className="whitespace-nowrap px-4 py-3 text-right">
                                  <div className="inline-flex items-center gap-1.5">
                                    <button
                                      type="button"
                                      onClick={() => setSelectedAlertId(alert.id)}
                                      className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25"
                                    >
                                      Investigate
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => toggleExpand(alert.id)}
                                      className="rounded-lg border border-slate-700/80 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:border-cyan-500/40 hover:text-cyan-300"
                                    >
                                      {isExpanded ? "Hide" : "Quick View"}
                                    </button>
                                  </div>
                                </td>
                              </tr>
                              {isExpanded && (
                                <tr className="bg-[#090e16]">
                                  <td colSpan={6} className="px-4 py-3">
                                    <EvidenceDetails evidence={alert.evidence} />
                                  </td>
                                </tr>
                              )}
                            </Fragment>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}

          {/* Detection Rules & Thresholds Panel */}
          {rulesData && (
            <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-5">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">
                    Active Detection Rules & Thresholds
                  </h3>
                  <p className="text-xs text-slate-500">
                    Configurable passive sliding-window parameters (no automatic packet blocking)
                  </p>
                </div>
                <span className="font-mono text-xs text-slate-400">
                  Resolve Timeout: {rulesData.windows?.resolve_timeout_seconds || 90}s
                </span>
              </div>

              <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                {(rulesData.rules || []).map((rule) => {
                  const cfgBlock =
                    rule.category === "PORT_SCAN"
                      ? thresholds?.port_scan
                      : rule.category === "EXCESSIVE_CONNECTIONS"
                        ? thresholds?.excessive_connections
                        : rule.category === "SUSPICIOUS_DNS"
                          ? thresholds?.suspicious_dns
                          : thresholds?.network_recon;

                  return (
                    <div
                      key={rule.category}
                      className="rounded-lg border border-slate-800/80 bg-[#070b12] p-4"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-cyan-300">
                          {rule.category}
                        </span>
                        <div className="flex items-center gap-1.5 text-[10px] font-mono">
                          {rule.supports_ipv4 && (
                            <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-slate-300">
                              IPv4
                            </span>
                          )}
                          {rule.supports_ipv6 && (
                            <span className="rounded border border-indigo-500/35 bg-indigo-500/10 px-1.5 py-0.5 text-indigo-300">
                              IPv6
                            </span>
                          )}
                        </div>
                      </div>
                      <p className="mt-1 text-xs font-medium text-slate-200">{rule.name}</p>
                      <p className="mt-1 text-[11px] text-slate-400">{rule.description}</p>
                      {cfgBlock && (
                        <div className="mt-2.5 flex flex-wrap gap-1.5">
                          {Object.entries(cfgBlock).map(([k, v]) => (
                            <span
                              key={k}
                              className="rounded border border-slate-800 bg-[#0b111a] px-2 py-0.5 font-mono text-[10px] text-slate-400"
                            >
                              {k}: <span className="text-slate-200">{String(v)}</span>
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}
