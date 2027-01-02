import { useCallback, useEffect, useRef, useState } from "react";
import AlertInvestigationView from "../components/AlertInvestigationView.jsx";
import { RefreshIcon } from "../components/Icons.jsx";
import {
  downloadThreatAlertExport,
  fetchThreatAlerts,
  fetchThreatRules,
  fetchThreatSummary,
  isBackendConnectionError,
} from "../services/api.js";

const SEVERITIES = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"];
const CATEGORIES = ["ALL", "PORT_SCAN", "EXCESSIVE_CONNECTIONS", "SUSPICIOUS_DNS", "NETWORK_RECON"];
const ALERT_STATUSES = [
  { value: "all", label: "All States" },
  { value: "active", label: "Active Only" },
  { value: "resolved", label: "Resolved Only" },
];

function formatIsoTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleTimeString([], { hour12: false });
}

function SeverityPill({ severity }) {
  const sev = (severity || "LOW").toUpperCase();
  if (sev === "CRITICAL" || sev === "HIGH") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-dark-error-container px-2 py-1 font-label text-[12px] font-medium text-dark-on-error-container">
        <span className="h-1.5 w-1.5 rounded-full bg-dark-error" aria-hidden="true" />
        <span>{sev === "CRITICAL" ? "Critical" : "High"}</span>
      </span>
    );
  }
  if (sev === "MEDIUM") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-warning-container px-2 py-1 font-label text-[12px] font-medium text-on-warning-container">
        <span className="h-1.5 w-1.5 rounded-full bg-warning" aria-hidden="true" />
        <span>Medium</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-full bg-dark-surface-container-high px-2 py-1 font-label text-[12px] font-medium text-dark-on-surface-variant">
      <span>Low</span>
    </span>
  );
}

export default function ThreatDetectionPage({
  backendStatus,
  captureActive = false,
  initialSelectedAlertId = null,
  onClearInitialAlert,
  onOpenLiveMonitor,
  onRetryConnection,
}) {
  const [summary, setSummary] = useState(null);
  const [alertsData, setAlertsData] = useState({ count: 0, total_retained: 0, alerts: [] });
  const [rulesData, setRulesData] = useState(null);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [isBackendReachable, setIsBackendReachable] = useState(
    backendStatus !== "disconnected"
  );

  const [viewMode, setViewMode] = useState("feed");
  const [statusFilter, setStatusFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [selectedAlertId, setSelectedAlertId] = useState(initialSelectedAlertId);
  const [exportMsg, setExportMsg] = useState("");

  const selectedAlertIdRef = useRef(selectedAlertId);
  selectedAlertIdRef.current = selectedAlertId;
  const initialSelectedAlertIdRef = useRef(initialSelectedAlertId);
  initialSelectedAlertIdRef.current = initialSelectedAlertId;

  const requestSeqRef = useRef(0);
  const loadInFlightRef = useRef(false);
  const prevConnectedRef = useRef(null);
  const prevCaptureActiveRef = useRef(captureActive);

  useEffect(() => {
    if (initialSelectedAlertId) {
      setSelectedAlertId(initialSelectedAlertId);
    }
  }, [initialSelectedAlertId]);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchInput.trim()), 220);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const clearStaleState = useCallback(() => {
    setSummary(null);
    setAlertsData({ count: 0, total_retained: 0, alerts: [] });
    setRulesData(null);
    setSelectedAlertId(null);
  }, []);

  const loadRules = useCallback(async () => {
    try {
      const res = await fetchThreatRules();
      setRulesData(res);
      setIsBackendReachable(true);
    } catch (err) {
      if (isBackendConnectionError(err)) {
        setIsBackendReachable(false);
        setRulesData(null);
      }
    }
  }, []);

  const loadThreatData = useCallback(
    async ({ silent = false } = {}) => {
      if (silent && (document.hidden || loadInFlightRef.current)) return;
      if (backendStatus === "disconnected") {
        setIsBackendReachable(false);
        clearStaleState();
        setLoading(false);
        setRefreshing(false);
        return;
      }

      loadInFlightRef.current = true;
      const reqSeq = ++requestSeqRef.current;
      if (!silent) setRefreshing(true);
      setErrorMessage("");
      try {
        const [sumResp, alertsResp] = await Promise.all([
          fetchThreatSummary(),
          fetchThreatAlerts({
            limit: 100,
            status: statusFilter,
            severity: severityFilter,
            category: categoryFilter,
            search: debouncedSearch,
          }),
        ]);
        if (reqSeq !== requestSeqRef.current) return;

        setSummary(sumResp);
        const list = alertsResp?.alerts || [];
        setAlertsData(alertsResp || { count: 0, total_retained: 0, alerts: [] });
        setIsBackendReachable(true);
        if (
          list.length > 0 &&
          !selectedAlertIdRef.current &&
          !initialSelectedAlertIdRef.current
        ) {
          setSelectedAlertId(list[0].id);
        }
      } catch (err) {
        if (reqSeq !== requestSeqRef.current) return;
        const msg =
          err instanceof Error ? err.message : "Failed to load threat telemetry.";
        setErrorMessage(msg);
        if (isBackendConnectionError(err)) {
          setIsBackendReachable(false);
          clearStaleState();
        }
      } finally {
        loadInFlightRef.current = false;
        if (reqSeq === requestSeqRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [
      backendStatus,
      statusFilter,
      severityFilter,
      categoryFilter,
      debouncedSearch,
      clearStaleState,
    ]
  );

  // Sync on initial mount and when backend transitions between disconnected and connected
  useEffect(() => {
    const isNowConnected = backendStatus === "connected";
    if (backendStatus === "disconnected") {
      setIsBackendReachable(false);
      clearStaleState();
      setLoading(false);
    } else if (isNowConnected && prevConnectedRef.current !== true) {
      setIsBackendReachable(true);
      loadRules();
      loadThreatData();
    } else if (prevConnectedRef.current === null && backendStatus === "checking") {
      loadRules();
      loadThreatData();
    }
    prevConnectedRef.current = isNowConnected;
  }, [backendStatus, clearStaleState, loadRules, loadThreatData]);

  // Reload alert list whenever filter parameters change while connected
  useEffect(() => {
    if (backendStatus !== "disconnected") {
      loadThreatData();
    }
  }, [backendStatus, statusFilter, severityFilter, categoryFilter, debouncedSearch, loadThreatData]);

  // Trigger immediate refresh if capture starts/stops externally while page is mounted
  useEffect(() => {
    if (prevCaptureActiveRef.current !== captureActive) {
      prevCaptureActiveRef.current = captureActive;
      if (backendStatus === "connected") {
        loadThreatData({ silent: true });
      }
    }
  }, [captureActive, backendStatus, loadThreatData]);

  const disconnected = backendStatus === "disconnected" || !isBackendReachable;
  const isCaptureActive =
    !disconnected && (Boolean(summary?.status?.is_active) || Boolean(captureActive));

  useEffect(() => {
    if (!isCaptureActive || disconnected) return undefined;
    const intervalId = setInterval(() => loadThreatData({ silent: true }), 2000);
    return () => clearInterval(intervalId);
  }, [isCaptureActive, disconnected, loadThreatData]);

  const handleHeaderExport = async (fmt) => {
    if (!selectedAlertId) return;
    setExportMsg("");
    try {
      const filename = await downloadThreatAlertExport(selectedAlertId, fmt);
      setExportMsg(`Exported ${filename}`);
    } catch (err) {
      setExportMsg(err instanceof Error ? err.message : "Export failed");
    }
  };

  const resetFilters = () => {
    setStatusFilter("all");
    setSeverityFilter("ALL");
    setCategoryFilter("ALL");
    setSearchInput("");
    setDebouncedSearch("");
  };

  const captureStatus = summary?.status?.capture_status || "idle";
  const hasSession =
    !disconnected &&
    Boolean(summary) &&
    (isCaptureActive ||
      captureStatus === "stopped" ||
      (summary?.tracked_sources || 0) > 0 ||
      (summary?.total_retained_alerts || 0) > 0);

  const bySev = summary?.by_severity || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const sevSummary = [
    bySev.CRITICAL > 0 && `${bySev.CRITICAL} Critical`,
    bySev.HIGH > 0 && `${bySev.HIGH} High`,
    bySev.MEDIUM > 0 && `${bySev.MEDIUM} Medium`,
    bySev.LOW > 0 && `${bySev.LOW} Low`,
  ]
    .filter(Boolean)
    .join(" · ");

  const alerts = alertsData?.alerts || [];
  const thresholds = rulesData?.thresholds || summary?.thresholds;

  const handleRetryAll = () => {
    if (onRetryConnection) onRetryConnection();
    loadRules();
    loadThreatData();
  };

  return (
    <main className="flex min-w-0 flex-1 flex-col gap-6 p-4 sm:p-8">
      {/* Top Alert Controls Row matching design4.html */}
      <section aria-label="Alert Controls" className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-baseline gap-4">
          <div className="flex items-baseline gap-2.5">
            <h1 className="font-headline text-[26px] leading-8 text-dark-on-surface tabular-nums">
              {disconnected
                ? "Threat Detection"
                : hasSession
                  ? `${summary.active_alerts} Active Threats`
                  : "Threat Detection"}
            </h1>
            <span className="font-body text-[14px] text-dark-on-surface-variant">
              {disconnected
                ? "Backend telemetry unavailable"
                : hasSession
                  ? sevSummary || `${summary.resolved_alerts} Resolved · Passive mode`
                  : "Passive sliding-window heuristics"}
            </span>
          </div>

          <div
            className="flex items-center gap-1 rounded border border-dark-outline-variant/50 bg-dark-surface-container-low p-1"
            role="group"
            aria-label="Severity filter"
          >
            {SEVERITIES.map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`rounded px-2.5 py-1 font-label text-[12px] font-medium ${
                  severityFilter === sev
                    ? "bg-dark-surface-container-high text-dark-on-surface"
                    : "text-dark-on-surface-variant hover:text-dark-on-surface"
                }`}
              >
                {sev === "ALL" ? "All" : sev.charAt(0) + sev.slice(1).toLowerCase()}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="search"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search IP or domain..."
            className="w-44 rounded border border-dark-outline-variant/70 bg-dark-surface-container-low px-2.5 py-1.5 font-body text-[13px] text-dark-on-surface placeholder:text-dark-outline focus:border-dark-primary focus:outline-none"
          />

          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded border border-dark-outline-variant/70 bg-dark-surface-container-low px-2.5 py-1.5 font-label text-[12px] text-dark-on-surface"
          >
            {ALERT_STATUSES.map((s) => (
              <option key={s.value} value={s.value}>{s.label}</option>
            ))}
          </select>

          <select
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="rounded border border-dark-outline-variant/70 bg-dark-surface-container-low px-2.5 py-1.5 font-label text-[12px] text-dark-on-surface"
          >
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>{c === "ALL" ? "All Categories" : c}</option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setViewMode((m) => (m === "feed" ? "rules" : "feed"))}
            className={`rounded border px-2.5 py-1.5 font-label text-[12px] font-medium ${
              viewMode === "rules"
                ? "border-dark-primary bg-dark-secondary-container/45 text-dark-primary"
                : "border-dark-outline-variant/60 bg-dark-surface-container-low text-dark-on-surface-variant hover:text-dark-on-surface"
            }`}
          >
            {viewMode === "rules" ? "Alert Queue" : "Rules"}
          </button>

          <button
            type="button"
            onClick={() => handleHeaderExport("json")}
            disabled={!selectedAlertId}
            className="rounded border border-dark-outline-variant/60 bg-dark-surface-container-low px-2.5 py-1.5 font-label text-[12px] text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface disabled:opacity-40"
          >
            Export JSON
          </button>
          <button
            type="button"
            onClick={() => handleHeaderExport("csv")}
            disabled={!selectedAlertId}
            className="rounded border border-dark-outline-variant/60 bg-dark-surface-container-low px-2.5 py-1.5 font-label text-[12px] text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface disabled:opacity-40"
          >
            Export CSV
          </button>

          <button
            type="button"
            onClick={() => {
              loadThreatData();
              if (!rulesData) loadRules();
            }}
            disabled={refreshing}
            aria-label="Refresh alerts"
            className="inline-flex h-8 w-8 items-center justify-center rounded border border-dark-outline-variant/60 bg-dark-surface-container-low text-dark-on-surface-variant hover:text-dark-on-surface"
          >
            <RefreshIcon className={`h-4 w-4 ${refreshing ? "animate-spin text-dark-primary" : ""}`} />
          </button>
        </div>
      </section>

      {exportMsg && (
        <div className="text-xs font-mono text-dark-primary" role="status">
          {exportMsg}
        </div>
      )}

      {!disconnected && errorMessage && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded border border-dark-error/40 bg-dark-error-container/85 px-4 py-2.5 text-xs text-dark-on-error-container"
        >
          <span>{errorMessage}</span>
          <button
            type="button"
            onClick={handleRetryAll}
            className="rounded bg-dark-error px-2.5 py-1 font-label font-medium text-dark-on-error"
          >
            Retry
          </button>
        </div>
      )}

      {disconnected ? (
        <div
          role="alert"
          className="dt-surface-card flex flex-col items-center justify-center rounded-md border border-dark-error/40 px-6 py-16 text-center"
        >
          <p className="text-sm font-semibold text-dark-error">Backend Disconnected</p>
          <p className="mt-1 max-w-md text-xs text-dark-on-surface-variant">
            {errorMessage || "Unable to reach backend at http://127.0.0.1:8000. Live threat telemetry and rules will reload automatically when connectivity recovers."}
          </p>
          <button
            type="button"
            onClick={handleRetryAll}
            className="mt-4 rounded bg-dark-error px-3.5 py-1.5 font-label text-[12px] font-medium text-dark-on-error hover:opacity-90"
          >
            Retry Connection
          </button>
        </div>
      ) : loading && !summary ? (
        <div className="dt-surface-card flex flex-col items-center justify-center rounded-md border border-dark-outline-variant/50 px-6 py-16 text-center">
          <RefreshIcon className="h-6 w-6 animate-spin text-dark-primary" />
          <p className="mt-3 text-sm text-dark-on-surface">Loading threat detection state...</p>
        </div>
      ) : viewMode === "rules" ? (
        rulesData ? (
        <section className="dt-surface-card rounded-md border border-dark-outline-variant/60 p-6">
          <div className="mb-4 flex items-center justify-between border-b border-dark-outline-variant/40 pb-3">
            <div>
              <h2 className="font-title text-[15px] font-semibold text-dark-on-surface">
                Passive Detection Rules &amp; Thresholds
              </h2>
              <p className="text-xs text-dark-on-surface-variant">
                Static rule configuration · Heuristic alerts never auto-block traffic · Auto-resolve timeout {rulesData.windows?.resolve_timeout_seconds || 90}s
              </p>
            </div>
          </div>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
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
                <div key={rule.category} className="rounded border border-dark-outline-variant/50 bg-dark-surface-container-lowest p-4">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-semibold text-dark-primary">{rule.category}</span>
                    <span className="font-mono text-[11px] text-dark-outline">IPv4 + IPv6</span>
                  </div>
                  <p className="mt-1 text-sm font-medium text-dark-on-surface">{rule.name}</p>
                  <p className="mt-1 text-xs text-dark-on-surface-variant">{rule.description}</p>
                  {cfgBlock && (
                    <div className="mt-2.5 flex flex-wrap gap-1.5">
                      {Object.entries(cfgBlock).map(([k, v]) => (
                        <span key={k} className="rounded border border-dark-outline-variant/40 bg-dark-surface-container px-2 py-0.5 font-mono text-[10px] text-dark-on-surface-variant">
                          {k}: <span className="text-dark-on-surface">{String(v)}</span>
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
        ) : (
          <div className="dt-surface-card flex flex-col items-center justify-center rounded-md border border-dashed border-dark-outline-variant/60 px-6 py-12 text-center">
            <p className="text-sm font-medium text-dark-on-surface">Detection rules unavailable</p>
            <button
              type="button"
              onClick={loadRules}
              className="mt-3 rounded bg-dark-primary-container px-3 py-1.5 font-label text-xs font-medium text-dark-on-primary-container"
            >
              Load Rules
            </button>
          </div>
        )
      ) : !hasSession ? (
        <div className="dt-surface-card flex flex-col items-center justify-center rounded-md border border-dashed border-dark-outline-variant/60 px-6 py-16 text-center">
          <p className="text-sm font-medium text-dark-on-surface">No security events recorded</p>
          <p className="mt-1 max-w-md text-xs text-dark-on-surface-variant">
            No packet capture session is currently attached. Start live capture in Live Monitor to evaluate traffic passively.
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
        /* 7/5 Alerts Table + Investigation Details Panel matching design4.html */
        <div className="grid flex-1 grid-cols-12 items-start gap-6 min-w-0">
          <div className={selectedAlertId ? "col-span-12 min-w-0 xl:col-span-7" : "col-span-12 min-w-0"}>
            <div className="dt-surface-card w-full overflow-x-auto rounded-md border border-dark-outline-variant/60">
              {alerts.length === 0 ? (
                <div className="px-6 py-12 text-center">
                  <p className="text-sm font-medium text-dark-on-surface">
                    No suspicious activity matching active filters
                  </p>
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="mt-2 font-label text-xs text-dark-primary hover:underline"
                  >
                    Reset Filters
                  </button>
                </div>
              ) : (
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-dark-outline-variant/60 bg-dark-surface-container">
                      <th className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Severity</th>
                      <th className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Detection Type</th>
                      <th className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Source IP</th>
                      <th className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Timestamp</th>
                      <th className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-dark-outline-variant/40">
                    {alerts.map((alert) => {
                      const isSelected = selectedAlertId === alert.id;
                      return (
                        <tr
                          key={alert.id}
                          aria-selected={isSelected ? "true" : "false"}
                          onClick={() => setSelectedAlertId(alert.id)}
                          className="cursor-pointer transition-colors duration-120 hover:bg-dark-surface-container-high aria-selected:bg-dark-secondary-container/40"
                        >
                          <td className="px-4 py-3.5">
                            <SeverityPill severity={alert.severity} />
                          </td>
                          <td className="px-4 py-3.5">
                            <div className="font-body text-[14px] text-dark-on-surface">{alert.title}</div>
                            <div className="font-mono text-[11px] text-dark-outline">
                              {alert.category} · {alert.id}
                            </div>
                          </td>
                          <td className="px-4 py-3.5 font-mono text-[12px] text-dark-on-surface tabular-nums">
                            {alert.src_ip}
                          </td>
                          <td className="px-4 py-3.5 font-mono text-[12px] text-dark-on-surface-variant tabular-nums">
                            {formatIsoTime(alert.last_seen)}
                          </td>
                          <td className="px-4 py-3.5 font-body text-[13px] text-dark-on-surface-variant">
                            {alert.disposition && alert.disposition !== "Unreviewed"
                              ? alert.disposition
                              : alert.status === "resolved"
                                ? "Resolved"
                                : "Open"}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>

          {selectedAlertId && (
            <div className="col-span-12 xl:col-span-5">
              <AlertInvestigationView
                alertId={selectedAlertId}
                onBack={() => {
                  setSelectedAlertId(null);
                  if (onClearInitialAlert) onClearInitialAlert();
                }}
                onWorkspaceUpdated={() => loadThreatData({ silent: true })}
              />
            </div>
          )}
        </div>
      )}
    </main>
  );
}
