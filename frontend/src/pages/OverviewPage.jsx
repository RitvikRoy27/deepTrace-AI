import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  fetchDpiFlows,
  fetchDpiSummary,
  fetchMonitorStats,
  fetchMonitorStatus,
  fetchThreatAlerts,
  fetchThreatSummary,
  HEALTH_ENDPOINT,
} from "../services/api.js";

function formatIsoShort(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleTimeString([], { hour12: false });
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n)) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function SeverityPill({ severity }) {
  const sev = (severity || "LOW").toUpperCase();
  if (sev === "CRITICAL" || sev === "HIGH") {
    return (
      <span
        role="status"
        className="inline-flex items-center gap-1 rounded-full bg-dark-error-container px-2 py-1 font-label text-[12px] font-medium text-dark-on-error-container"
      >
        <span className="h-1.5 w-1.5 rounded-full bg-dark-error" aria-hidden="true" />
        <span>{sev === "CRITICAL" ? "Critical" : "High"}</span>
      </span>
    );
  }
  if (sev === "MEDIUM") {
    return (
      <span
        role="status"
        className="inline-flex items-center gap-1 rounded-full bg-warning-container px-2 py-1 font-label text-[12px] font-medium text-on-warning-container"
      >
        <span className="h-1.5 w-1.5 rounded-full bg-warning" aria-hidden="true" />
        <span>Medium</span>
      </span>
    );
  }
  return (
    <span
      role="status"
      className="inline-flex items-center gap-1 rounded-full bg-dark-surface-container-high px-2 py-1 font-label text-[12px] font-medium text-dark-on-surface-variant"
    >
      <span>Low</span>
    </span>
  );
}

export default function OverviewPage({
  status,
  healthData,
  error,
  lastChecked,
  onRetry,
  onOpenLiveMonitor,
  onOpenThreatDetection,
  onInvestigateAlert,
}) {
  const [monitorStatus, setMonitorStatus] = useState(null);
  const [monitorStats, setMonitorStats] = useState(null);
  const [dpiSummary, setDpiSummary] = useState(null);
  const [flows, setFlows] = useState([]);
  const [totalRetainedFlows, setTotalRetainedFlows] = useState(0);
  const [threatSummary, setThreatSummary] = useState(null);
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [trafficSeries, setTrafficSeries] = useState([]);
  const prevTotalsRef = useRef({ bytesIn: null, bytesOut: null, ts: null });

  const loadOverviewData = useCallback(async () => {
    if (status === "disconnected" || document.hidden) return;
    try {
      const [mStatus, mStats, dSum, dFlows, tSum, tAlerts] = await Promise.all([
        fetchMonitorStatus(),
        fetchMonitorStats(),
        fetchDpiSummary({ topN: 10 }),
        fetchDpiFlows({ limit: 80 }),
        fetchThreatSummary(),
        fetchThreatAlerts({ limit: 5 }),
      ]);

      setMonitorStatus(mStatus);
      setMonitorStats(mStats);
      setDpiSummary(dSum);
      const nextFlows = dFlows?.flows || [];
      setFlows(nextFlows);
      setTotalRetainedFlows(dFlows?.total_retained || 0);
      setThreatSummary(tSum);
      setRecentAlerts(tAlerts?.alerts || []);

      // Compute real inbound & outbound KB/s samples from observed flow counters
      const sumIn = nextFlows.reduce((acc, f) => acc + Number(f.bytes_in || 0), 0);
      const sumOut = nextFlows.reduce((acc, f) => acc + Number(f.bytes_out || 0), 0);
      const now = Date.now();
      const prev = prevTotalsRef.current;

      if (prev.ts !== null && now > prev.ts && (mStatus?.is_active || mStats?.total_packets > 0)) {
        const dt = (now - prev.ts) / 1000;
        const inKbps = (Math.max(0, sumIn - prev.bytesIn) * 8) / 1000 / dt;
        const outKbps = (Math.max(0, sumOut - prev.bytesOut) * 8) / 1000 / dt;
        const timeLabel = new Date(now).toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
          hour12: false,
        });
        setTrafficSeries((curr) => [
          ...curr.slice(-14),
          { label: timeLabel, inbound: inKbps, outbound: outKbps },
        ]);
      }
      prevTotalsRef.current = { bytesIn: sumIn, bytesOut: sumOut, ts: now };
    } catch {
      // Handled transparently by status indicator
    }
  }, [status]);

  useEffect(() => {
    loadOverviewData();
  }, [loadOverviewData]);

  const isCaptureActive = Boolean(monitorStatus?.is_active);

  useEffect(() => {
    if (!isCaptureActive) return undefined;
    const id = setInterval(loadOverviewData, 2500);
    return () => clearInterval(id);
  }, [isCaptureActive, loadOverviewData]);

  const hasTelemetry =
    monitorStats !== null &&
    (isCaptureActive ||
      monitorStatus?.capture_status === "stopped" ||
      monitorStats.total_packets > 0 ||
      flows.length > 0);

  const detectedApps = useMemo(() => {
    const apps = dpiSummary?.app_breakdown || [];
    return apps.filter((a) => a.app && a.app !== "Unknown" && a.app !== "Other");
  }, [dpiSummary]);

  const bySev = threatSummary?.by_severity || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const sevParts = [
    bySev.CRITICAL > 0 && `${bySev.CRITICAL} Critical`,
    bySev.HIGH > 0 && `${bySev.HIGH} High`,
    bySev.MEDIUM > 0 && `${bySev.MEDIUM} Medium`,
    bySev.LOW > 0 && `${bySev.LOW} Low`,
  ].filter(Boolean);

  const chartGeometry = useMemo(() => {
    if (trafficSeries.length < 2) return null;
    const maxVal = Math.max(
      10,
      ...trafficSeries.map((p) => Math.max(p.inbound, p.outbound))
    );
    const leftX = 48;
    const rightX = 940;
    const topY = 20;
    const baseY = 170;
    const spanY = baseY - topY;

    const toCoords = (selector) =>
      trafficSeries
        .map((pt, idx) => {
          const x = leftX + (idx * (rightX - leftX)) / (trafficSeries.length - 1);
          const y = baseY - (selector(pt) / maxVal) * spanY;
          return `${x.toFixed(1)},${y.toFixed(1)}`;
        })
        .join(" ");

    const inboundPts = toCoords((p) => p.inbound);
    const outboundPts = toCoords((p) => p.outbound);
    const firstX = leftX;
    const lastX = rightX;
    const areaPath = `M${firstX},${baseY} L${inboundPts.replace(/ /g, " L")} L${lastX},${baseY} Z`;

    return {
      maxVal,
      inboundPts,
      outboundPts,
      areaPath,
      yTicks: [
        { y: 24, label: `${Math.round(maxVal)}` },
        { y: 74, label: `${Math.round((maxVal * 2) / 3)}` },
        { y: 124, label: `${Math.round(maxVal / 3)}` },
        { y: 174, label: "0" },
      ],
      xLabels: [
        { x: leftX, anchor: "start", text: trafficSeries[0].label },
        {
          x: (leftX + rightX) / 2,
          anchor: "middle",
          text: trafficSeries[Math.floor(trafficSeries.length / 2)].label,
        },
        { x: rightX, anchor: "end", text: trafficSeries[trafficSeries.length - 1].label },
      ],
    };
  }, [trafficSeries]);

  const bufferLimits = dpiSummary?.buffer_limits;

  return (
    <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-8 p-4 sm:p-8">
      {/* Welcome / Title Section matching design1.html */}
      <section className="flex flex-wrap items-end justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="font-headline text-[26px] leading-8 tracking-tight text-dark-on-surface">
            Network Overview
          </h1>
          <p className="max-w-prose font-body text-[14px] leading-5 text-dark-on-surface-variant">
            Live traffic summary, detected applications, and recent security alerts across your monitored network interface.
          </p>
        </div>

        {status === "disconnected" && (
          <div
            role="alert"
            className="flex items-center gap-3 rounded-md border border-dark-error/40 bg-dark-error-container/85 px-3.5 py-2 text-xs text-dark-on-error-container"
          >
            <span>{error || "FastAPI backend unreachable."}</span>
            <button
              type="button"
              onClick={onRetry}
              className="rounded bg-dark-error px-2.5 py-1 font-label font-medium text-dark-on-error"
            >
              Retry
            </button>
          </div>
        )}
      </section>

      {/* Summary Metrics: 4 Clean Cards */}
      <section aria-label="Key Metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="dt-surface-card flex flex-col gap-2 rounded-md border border-dark-outline-variant/50 p-6">
          <span className="font-label text-[12px] font-medium tracking-wide text-dark-on-surface-variant">
            Packets Captured
          </span>
          <span className="font-headline text-[26px] leading-8 text-dark-on-surface tabular-nums">
            {hasTelemetry ? monitorStats.total_packets.toLocaleString() : "—"}
          </span>
          <span className="font-mono text-[12px] text-dark-outline tabular-nums">
            {hasTelemetry
              ? `${monitorStats.packets_per_sec} pkt/s · ${formatBytes(monitorStats.total_bytes)}`
              : "No active telemetry"}
          </span>
        </div>

        <div className="dt-surface-card flex flex-col gap-2 rounded-md border border-dark-outline-variant/50 p-6">
          <span className="font-label text-[12px] font-medium tracking-wide text-dark-on-surface-variant">
            Active Connections
          </span>
          <span className="font-headline text-[26px] leading-8 text-dark-on-surface tabular-nums">
            {hasTelemetry ? monitorStats.active_connections.toLocaleString() : "—"}
          </span>
          <span className="font-label text-[12px] text-dark-outline">
            {hasTelemetry
              ? `${totalRetainedFlows} tracked IPv4/IPv6 flows`
              : "TCP, UDP, and QUIC"}
          </span>
        </div>

        <div className="dt-surface-card flex flex-col gap-2 rounded-md border border-dark-outline-variant/50 p-6">
          <span className="font-label text-[12px] font-medium tracking-wide text-dark-on-surface-variant">
            Applications Detected
          </span>
          <span className="font-headline text-[26px] leading-8 text-dark-on-surface tabular-nums">
            {hasTelemetry ? detectedApps.length.toLocaleString() : "—"}
          </span>
          <span className="truncate font-label text-[12px] text-dark-outline">
            {detectedApps.length > 0
              ? detectedApps.slice(0, 4).map((a) => a.app).join(", ")
              : "TLS SNI, DNS, HTTP Host"}
          </span>
        </div>

        <div className="dt-surface-card flex flex-col gap-2 rounded-md border border-dark-outline-variant/50 p-6">
          <span className="font-label text-[12px] font-medium tracking-wide text-dark-on-surface-variant">
            Active Threats
          </span>
          <div className="flex items-center gap-2">
            <span
              className={`font-headline text-[26px] leading-8 tabular-nums ${
                (threatSummary?.active_alerts || 0) > 0
                  ? "text-dark-error"
                  : "text-dark-on-surface"
              }`}
            >
              {threatSummary ? threatSummary.active_alerts : "—"}
            </span>
            <span className="font-label text-[12px] text-dark-on-surface-variant">
              {threatSummary
                ? sevParts.length > 0
                  ? sevParts.join(" · ")
                  : "0 elevated alerts"
                : "Passive heuristics"}
            </span>
          </div>
          {onOpenThreatDetection && (
            <button
              type="button"
              onClick={onOpenThreatDetection}
              className="w-fit font-label text-[12px] font-medium text-dark-primary hover:underline"
            >
              Review alerts
            </button>
          )}
        </div>
      </section>

      {/* Simple Network Traffic Chart */}
      <section
        aria-label="Network Traffic"
        className="dt-surface-card flex flex-col gap-4 rounded-md border border-dark-outline-variant/50 p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-col gap-1">
            <h2 className="font-title text-[15px] font-semibold text-dark-on-surface">
              Network Traffic
            </h2>
            <span className="font-body text-[14px] text-dark-on-surface-variant">
              Sampled inbound and outbound throughput during active capture (kbps)
            </span>
          </div>

          <div className="flex items-center gap-4">
            <span className="inline-flex items-center gap-1.5 font-label text-[12px] text-dark-on-surface-variant">
              <span className="inline-block h-0.5 w-2.5 bg-dark-primary-container" aria-hidden="true" />
              Inbound
            </span>
            <span className="inline-flex items-center gap-1.5 font-label text-[12px] text-dark-on-surface-variant">
              <span className="inline-block h-0.5 w-2.5 bg-dark-outline" aria-hidden="true" />
              Outbound
            </span>
          </div>
        </div>

        {!chartGeometry ? (
          <div className="flex flex-col items-center justify-center rounded border border-dashed border-dark-outline-variant/60 bg-dark-surface-container-lowest/80 px-6 py-12 text-center">
            <p className="text-sm font-medium text-dark-on-surface">
              {isCaptureActive
                ? "Sampling real-time inbound and outbound throughput..."
                : "No live throughput samples recorded"}
            </p>
            <p className="mt-1 max-w-md text-xs text-dark-on-surface-variant">
              {isCaptureActive
                ? "Waiting for a second telemetry interval to plot observed rate deltas."
                : "Start live capture in Live Monitor to plot real-time network throughput."}
            </p>
            {!isCaptureActive && onOpenLiveMonitor && (
              <button
                type="button"
                onClick={onOpenLiveMonitor}
                className="mt-3 rounded bg-dark-primary-container px-3.5 py-1.5 font-label text-[12px] font-medium text-dark-on-primary-container hover:bg-dark-primary hover:text-dark-on-primary"
              >
                Open Live Monitor
              </button>
            )}
          </div>
        ) : (
          <div className="w-full">
            <svg
              viewBox="0 0 960 212"
              className="h-52 w-full overflow-visible"
              role="img"
              aria-label="Line chart showing observed inbound and outbound network throughput"
            >
              <line x1="48" y1="20" x2="940" y2="20" stroke="#424754" strokeOpacity="0.35" strokeWidth="1" />
              <line x1="48" y1="70" x2="940" y2="70" stroke="#424754" strokeOpacity="0.35" strokeWidth="1" />
              <line x1="48" y1="120" x2="940" y2="120" stroke="#424754" strokeOpacity="0.35" strokeWidth="1" />
              <line x1="48" y1="170" x2="940" y2="170" stroke="#424754" strokeOpacity="0.5" strokeWidth="1" />

              {chartGeometry.yTicks.map((t) => (
                <text
                  key={t.y}
                  x="40"
                  y={t.y}
                  textAnchor="end"
                  fill="#8C909F"
                  fontFamily="Spline Sans Mono, monospace"
                  fontSize="11"
                >
                  {t.label}
                </text>
              ))}

              <path d={chartGeometry.areaPath} fill="#4D8EFF" fillOpacity="0.12" />
              <polyline
                fill="none"
                stroke="#8C909F"
                strokeWidth="1.75"
                strokeDasharray="4 4"
                points={chartGeometry.outboundPts}
              />
              <polyline
                fill="none"
                stroke="#4D8EFF"
                strokeWidth="2"
                strokeLinejoin="round"
                strokeLinecap="round"
                points={chartGeometry.inboundPts}
              />

              {chartGeometry.xLabels.map((lbl, i) => (
                <text
                  key={`${lbl.text}-${i}`}
                  x={lbl.x}
                  y="196"
                  textAnchor={lbl.anchor}
                  fill="#8C909F"
                  fontFamily="Spline Sans Mono, monospace"
                  fontSize="11"
                >
                  {lbl.text}
                </text>
              ))}
            </svg>
          </div>
        )}
      </section>

      {/* Recent Security Alerts & System Status */}
      <div className="flex flex-col gap-6">
        <section aria-label="Recent Security Alerts" className="flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <h2 className="font-title text-[15px] font-semibold text-dark-on-surface">
              Recent Security Alerts
            </h2>
            {onOpenThreatDetection && (
              <button
                type="button"
                onClick={onOpenThreatDetection}
                className="font-label text-[12px] font-medium text-dark-primary hover:underline"
              >
                View all alerts
              </button>
            )}
          </div>

          <div className="dt-surface-card w-full overflow-x-auto rounded-md border border-dark-outline-variant/60">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-dark-outline-variant/60 bg-dark-surface-container/90">
                  <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">
                    Severity
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">
                    Detection Type
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">
                    Source IP
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">
                    Timestamp
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-label text-[12px] font-medium text-dark-on-surface-variant">
                    Status
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-variant/40">
                {recentAlerts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center font-body text-[13px] text-dark-on-surface-variant">
                      No security events recorded under active sliding-window thresholds.
                    </td>
                  </tr>
                ) : (
                  recentAlerts.map((alert) => (
                    <tr
                      key={alert.id}
                      onClick={() => onInvestigateAlert && onInvestigateAlert(alert.id)}
                      className="cursor-pointer transition-colors duration-120 hover:bg-dark-surface-container-high/80"
                    >
                      <td className="px-4 py-3.5">
                        <SeverityPill severity={alert.severity} />
                      </td>
                      <td className="px-4 py-3.5 font-body text-[14px] text-dark-on-surface">
                        {alert.title}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-[13px] text-dark-on-surface tabular-nums">
                        {alert.src_ip}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-[12px] text-dark-on-surface-variant tabular-nums">
                        {formatIsoShort(alert.last_seen)}
                      </td>
                      <td className="px-4 py-3.5 font-body text-[14px] text-dark-on-surface-variant">
                        {alert.disposition && alert.disposition !== "Unreviewed"
                          ? alert.disposition
                          : alert.status === "resolved"
                            ? "Resolved"
                            : "Open"}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* System Status Footer matching design1.html */}
        <section
          aria-label="System Status"
          className="flex flex-wrap items-center justify-between gap-4 border-t border-dark-outline-variant/40 pt-4"
        >
          <div className="flex flex-wrap items-center gap-6">
            <div className="flex items-center gap-1.5">
              <span
                className={`h-2 w-2 rounded-full ${
                  status === "connected" ? "bg-success" : "bg-dark-error"
                }`}
                aria-hidden="true"
              />
              <span className="font-label text-[12px] text-dark-on-surface-variant">
                DPI Engine:
              </span>
              <span className="font-body text-[13px] text-dark-on-surface">
                {monitorStatus?.processing_status
                  ? monitorStatus.processing_status.toUpperCase()
                  : "IDLE"}
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              <span className="font-label text-[12px] text-dark-on-surface-variant">
                Flow Buffer:
              </span>
              <span className="font-mono text-[12px] text-dark-on-surface tabular-nums">
                {bufferLimits
                  ? `${bufferLimits.retained_flows}/${bufferLimits.max_flows} flows`
                  : "Unavailable"}
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              <span className="font-label text-[12px] text-dark-on-surface-variant">
                Health Endpoint:
              </span>
              <span className="font-mono text-[12px] text-dark-primary">
                {HEALTH_ENDPOINT}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="font-mono text-[12px] text-dark-outline tabular-nums">
              {healthData?.version ? `v${healthData.version}` : "—"} · Checked {lastChecked || "—"}
            </span>
            <button
              type="button"
              onClick={onRetry}
              disabled={status === "checking"}
              className="rounded border border-dark-outline-variant/60 bg-dark-surface-container-low px-2.5 py-1 font-label text-[12px] text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface"
            >
              Test Connection
            </button>
          </div>
        </section>
      </div>
    </main>
  );
}
