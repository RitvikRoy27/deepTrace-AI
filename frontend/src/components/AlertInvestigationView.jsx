import { useCallback, useEffect, useState } from "react";
import { RefreshIcon, ThreatIcon } from "./Icons.jsx";
import {
  addThreatAlertNote,
  downloadThreatAlertExport,
  fetchThreatInvestigation,
  updateThreatAlertDisposition,
} from "../services/api.js";

const DISPOSITIONS = [
  "Under Investigation",
  "Benign Activity",
  "Suspicious Activity",
  "Escalated",
];

const SEVERITY_BADGE = {
  CRITICAL: "border-rose-500/50 bg-rose-500/20 text-rose-200",
  HIGH: "border-orange-500/45 bg-orange-500/15 text-orange-300",
  MEDIUM: "border-amber-500/45 bg-amber-500/15 text-amber-300",
  LOW: "border-sky-500/40 bg-sky-500/15 text-sky-300",
};

const DISPOSITION_BADGE = {
  Unreviewed: "border-slate-700/80 bg-slate-900 text-slate-400",
  "Under Investigation": "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
  "Benign Activity": "border-teal-500/40 bg-teal-500/15 text-teal-300",
  "Suspicious Activity": "border-amber-500/45 bg-amber-500/15 text-amber-300",
  Escalated: "border-rose-500/50 bg-rose-500/20 text-rose-200",
};

const TIMELINE_SOURCE_BADGE = {
  alert_lifecycle: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  flow: "border-cyan-500/35 bg-cyan-500/10 text-cyan-300",
  dns: "border-sky-500/35 bg-sky-500/10 text-sky-300",
  host_inspection: "border-teal-500/35 bg-teal-500/10 text-teal-300",
  icmp: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  arp: "border-indigo-500/35 bg-indigo-500/10 text-indigo-300",
  analyst_workspace: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
};

function formatIsoTime(iso) {
  if (!iso) return "Unavailable";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "Unavailable";
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${d.toLocaleTimeString([], { hour12: false })}.${ms}`;
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export default function AlertInvestigationView({
  alertId,
  onBack,
  onWorkspaceUpdated,
}) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState("flows");

  const [savingDisposition, setSavingDisposition] = useState(false);
  const [noteInput, setNoteInput] = useState("");
  const [savingNote, setSavingNote] = useState(false);
  const [workspaceFeedback, setWorkspaceFeedback] = useState("");
  const [exportingFmt, setExportingFmt] = useState("");

  const loadInvestigation = useCallback(
    async ({ silent = false } = {}) => {
      if (!silent) setRefreshing(true);
      setError("");
      try {
        const res = await fetchThreatInvestigation(alertId);
        setData(res);
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "Failed to load alert investigation."
        );
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [alertId]
  );

  useEffect(() => {
    setLoading(true);
    setData(null);
    setWorkspaceFeedback("");
    loadInvestigation();
  }, [loadInvestigation]);

  const handleDispositionChange = async (nextDisposition) => {
    setSavingDisposition(true);
    setWorkspaceFeedback("");
    try {
      const updatedWs = await updateThreatAlertDisposition(
        alertId,
        nextDisposition
      );
      setData((prev) =>
        prev ? { ...prev, workspace: updatedWs } : prev
      );
      setWorkspaceFeedback(`Disposition set to "${nextDisposition}".`);
      if (onWorkspaceUpdated) onWorkspaceUpdated();
      loadInvestigation({ silent: true });
    } catch (err) {
      setWorkspaceFeedback(
        err instanceof Error ? err.message : "Failed to update disposition."
      );
    } finally {
      setSavingDisposition(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    const cleaned = noteInput.trim();
    if (!cleaned) {
      setWorkspaceFeedback("Enter a note before submitting.");
      return;
    }
    setSavingNote(true);
    setWorkspaceFeedback("");
    try {
      const res = await addThreatAlertNote(alertId, cleaned);
      setNoteInput("");
      setData((prev) =>
        prev ? { ...prev, workspace: res.workspace } : prev
      );
      setWorkspaceFeedback(`Saved note ${res.note.id}.`);
      if (onWorkspaceUpdated) onWorkspaceUpdated();
      loadInvestigation({ silent: true });
    } catch (err) {
      setWorkspaceFeedback(
        err instanceof Error ? err.message : "Failed to save analyst note."
      );
    } finally {
      setSavingNote(false);
    }
  };

  const handleExport = async (fmt) => {
    setExportingFmt(fmt);
    setWorkspaceFeedback("");
    try {
      const filename = await downloadThreatAlertExport(alertId, fmt);
      setWorkspaceFeedback(`Downloaded ${filename}.`);
    } catch (err) {
      setWorkspaceFeedback(
        err instanceof Error ? err.message : `Failed to export ${fmt.toUpperCase()}.`
      );
    } finally {
      setExportingFmt("");
    }
  };

  if (loading && !data) {
    return (
      <section className="flex flex-col items-center justify-center rounded-xl border border-slate-800/90 bg-[#0b111a] px-6 py-16 text-center">
        <RefreshIcon className="h-7 w-7 animate-spin text-cyan-400" />
        <p className="mt-3 text-sm font-medium text-slate-200">
          Loading investigation workspace for {alertId}...
        </p>
        <p className="mt-1 text-xs text-slate-500">
          Correlating retained TCP/UDP flows, DNS records, protocol telemetry, and timeline events
        </p>
      </section>
    );
  }

  if (error && !data) {
    return (
      <section className="space-y-4 rounded-xl border border-rose-500/35 bg-[#0b111a] p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-rose-300">
              Investigation Unavailable ({alertId})
            </h2>
            <p className="mt-1 text-xs text-slate-300">{error}</p>
          </div>
          <button
            type="button"
            onClick={onBack}
            className="rounded-lg border border-slate-700/80 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 hover:text-cyan-300"
          >
            Back to Alert Feed
          </button>
        </div>
      </section>
    );
  }

  if (!data) return null;

  const { alert, targets, explanation, workspace, correlation, timeline } = data;
  const flows = correlation?.flows || [];
  const dnsRecords = correlation?.dns_records || [];
  const hostRecords = correlation?.host_records || [];
  const icmpRecords = correlation?.icmp_records || [];
  const arpRecords = correlation?.arp_records || [];
  const gaps = correlation?.telemetry_gaps || [];
  const timelineEvents = timeline?.events || [];

  return (
    <div className="space-y-6">
      {/* Investigation Top Header */}
      <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-500/35 bg-cyan-500/10 text-cyan-400">
              <ThreatIcon className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-semibold text-cyan-300">
                  {alert.id}
                </span>
                <span className="font-mono text-xs text-slate-400">
                  {alert.category}
                </span>
                <span
                  className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                    SEVERITY_BADGE[alert.severity] ?? SEVERITY_BADGE.LOW
                  }`}
                >
                  {alert.severity}
                </span>
                <span
                  className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                    alert.status === "resolved"
                      ? "border-teal-500/35 bg-teal-500/10 text-teal-300"
                      : "border-rose-500/40 bg-rose-500/10 text-rose-300"
                  }`}
                >
                  {alert.status}
                </span>
                <span
                  className={`rounded border px-2 py-0.5 text-[10px] font-medium ${
                    DISPOSITION_BADGE[workspace.disposition] ??
                    DISPOSITION_BADGE.Unreviewed
                  }`}
                >
                  {workspace.disposition}
                </span>
              </div>
              <h2 className="mt-1.5 text-lg font-semibold text-slate-100">
                {alert.title}
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                {alert.description}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onBack}
              className="rounded-lg border border-slate-700/80 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 hover:text-cyan-300"
            >
              Back to Alerts
            </button>
            <button
              type="button"
              onClick={() => loadInvestigation()}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 hover:text-cyan-300 disabled:opacity-60"
            >
              <RefreshIcon
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin text-cyan-400" : ""}`}
              />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => handleExport("json")}
              disabled={Boolean(exportingFmt)}
              className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-60"
            >
              {exportingFmt === "json" ? "Exporting..." : "Export JSON"}
            </button>
            <button
              type="button"
              onClick={() => handleExport("csv")}
              disabled={Boolean(exportingFmt)}
              className="rounded-lg border border-teal-500/40 bg-teal-500/15 px-3 py-1.5 text-xs font-medium text-teal-200 hover:bg-teal-500/25 disabled:opacity-60"
            >
              {exportingFmt === "csv" ? "Exporting..." : "Export CSV"}
            </button>
          </div>
        </div>

        {/* Summary Metadata Strip */}
        <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
          <div className="rounded-lg border border-slate-800/80 bg-[#070b12] px-3 py-2">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">
              Source Host
            </p>
            <p className="mt-0.5 truncate font-mono text-xs text-slate-100">
              {alert.src_ip}
            </p>
            <p className="text-[10px] text-slate-500">
              {alert.ip_version === 6 ? "IPv6" : alert.ip_version === 4 ? "IPv4" : "L2"}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800/80 bg-[#070b12] px-3 py-2">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">
              Confidence / Hits
            </p>
            <p className="mt-0.5 font-mono text-xs text-teal-300">
              {Math.round((alert.confidence || 0) * 100)}% confidence
            </p>
            <p className="text-[10px] text-slate-500">
              {alert.hit_count} detector hit{alert.hit_count === 1 ? "" : "s"}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800/80 bg-[#070b12] px-3 py-2">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">
              First Seen
            </p>
            <p className="mt-0.5 font-mono text-xs text-slate-200">
              {formatIsoTime(alert.first_seen)}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800/80 bg-[#070b12] px-3 py-2">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">
              Last Seen
            </p>
            <p className="mt-0.5 font-mono text-xs text-slate-200">
              {formatIsoTime(alert.last_seen)}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800/80 bg-[#070b12] px-3 py-2">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">
              Rule Triggered
            </p>
            <p className="mt-0.5 font-mono text-xs text-cyan-300">
              {explanation.rule_id}
            </p>
            <p className="text-[10px] text-slate-500">
              Window {explanation.window_seconds}s
            </p>
          </div>
          <div className="rounded-lg border border-slate-800/80 bg-[#070b12] px-3 py-2">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">
              Target Scope
            </p>
            <p className="mt-0.5 truncate font-mono text-xs text-slate-200">
              {alert.target_scope}
            </p>
            <p className="text-[10px] text-slate-500">
              {flows.length} correlated flow(s)
            </p>
          </div>
        </div>
      </section>

      {/* Why Triggered + Rule Threshold + Original Evidence */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="space-y-4 rounded-xl border border-slate-800/90 bg-[#0b111a] p-5 lg:col-span-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Detection Rationale & Triggered Threshold
            </h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-300">
              {explanation.why_triggered}
            </p>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-slate-800/80 bg-[#070b12] p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Triggered Rule & Threshold
              </p>
              <p className="mt-1 text-xs text-cyan-300">
                {explanation.triggered_threshold}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800/80 bg-[#070b12] p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Observed Metric vs Passive Caveat
              </p>
              <p className="mt-1 font-mono text-xs text-slate-200">
                {explanation.observed_metric}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">
                {explanation.non_authoritative_note}
              </p>
            </div>
          </div>

          {/* Extracted Target IPs / Ports / Domains */}
          <div className="space-y-2 rounded-lg border border-slate-800/80 bg-[#070b12] p-3.5 text-xs">
            <div className="flex flex-wrap gap-2">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Target IPs ({targets.target_ips.length}):
              </span>
              <span className="font-mono text-[11px] text-slate-300">
                {targets.target_ips.length > 0
                  ? targets.target_ips.join(", ")
                  : "None recorded in alert evidence"}
              </span>
            </div>
            {targets.ports.length > 0 && (
              <div className="flex flex-wrap gap-2">
                <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Sample Ports ({targets.ports.length}):
                </span>
                <span className="font-mono text-[11px] text-cyan-300">
                  {targets.ports.join(", ")}
                </span>
              </div>
            )}
            {targets.domains.length > 0 && (
              <div className="flex flex-wrap gap-2">
                <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Domains ({targets.domains.length}):
                </span>
                <span className="font-mono text-[11px] text-sky-300">
                  {targets.domains.join(", ")}
                </span>
              </div>
            )}
          </div>

          {/* Raw Detector Evidence Snapshot */}
          <div>
            <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Original Detector Evidence Fields
            </p>
            <div className="flex flex-wrap gap-2">
              {Object.entries(alert.evidence || {}).map(([key, val]) => (
                <div
                  key={key}
                  className="rounded border border-slate-800/90 bg-[#070b12] px-2.5 py-1 text-[11px]"
                >
                  <span className="text-slate-500">{key}: </span>
                  <span className="font-mono text-slate-200">
                    {Array.isArray(val) ? val.join(", ") || "[]" : String(val)}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Analyst Investigation Workspace */}
        <div className="flex flex-col justify-between space-y-4 rounded-xl border border-slate-800/90 bg-[#0b111a] p-5">
          <div className="space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Analyst Investigation Workspace
              </h3>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Record triage disposition and analyst notes without mutating detector severity.
              </p>
            </div>

            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
              {workspace.persistence_notice}
            </div>

            <div>
              <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Manual Disposition
              </label>
              <div className="mt-1.5 grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-1">
                {DISPOSITIONS.map((disp) => {
                  const active = workspace.disposition === disp;
                  return (
                    <button
                      key={disp}
                      type="button"
                      disabled={savingDisposition}
                      onClick={() => handleDispositionChange(disp)}
                      className={`rounded-lg border px-3 py-1.5 text-left text-xs font-medium transition-colors ${
                        active
                          ? "border-cyan-500/55 bg-cyan-500/20 text-cyan-200"
                          : "border-slate-800 bg-[#070b12] text-slate-300 hover:border-slate-700 hover:text-slate-100"
                      }`}
                    >
                      {disp}
                    </button>
                  );
                })}
              </div>
              {workspace.disposition_updated_at && (
                <p className="mt-1.5 font-mono text-[10px] text-slate-500">
                  Updated: {formatIsoTime(workspace.disposition_updated_at)}
                </p>
              )}
            </div>

            <form onSubmit={handleAddNote} className="space-y-2">
              <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Add Analyst Note ({workspace.note_count}/{workspace.max_notes})
              </label>
              <textarea
                rows={3}
                maxLength={workspace.max_note_length || 1000}
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder="Document observed host context, benign explanation, or escalation rationale..."
                className="w-full rounded-lg border border-slate-700/80 bg-[#070b12] px-3 py-2 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
              />
              <button
                type="submit"
                disabled={savingNote || !noteInput.trim()}
                className="w-full rounded-lg border border-teal-500/40 bg-teal-500/15 px-3 py-1.5 text-xs font-semibold text-teal-200 hover:bg-teal-500/25 disabled:opacity-50"
              >
                {savingNote ? "Saving Note..." : "Save Analyst Note"}
              </button>
            </form>

            {workspaceFeedback && (
              <p className="text-[11px] text-cyan-300" role="status">
                {workspaceFeedback}
              </p>
            )}
          </div>

          <div className="space-y-2 border-t border-slate-800/80 pt-3">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Recorded Notes ({workspace.notes.length})
            </p>
            {workspace.notes.length === 0 ? (
              <p className="text-xs text-slate-500">
                No analyst notes recorded yet for this alert.
              </p>
            ) : (
              <div className="max-h-48 space-y-2 overflow-y-auto pr-1">
                {workspace.notes.map((note) => (
                  <div
                    key={note.id}
                    className="rounded-lg border border-slate-800/80 bg-[#070b12] p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between font-mono text-[10px] text-slate-500">
                      <span className="text-cyan-400">{note.id}</span>
                      <span>{formatIsoTime(note.created_at)}</span>
                    </div>
                    <p className="mt-1 whitespace-pre-wrap text-slate-200">
                      {note.text}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Retention Gaps & Correlation Disclaimer */}
      <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4 text-xs">
        <p className="font-semibold text-slate-200">
          Correlation & Telemetry Retention Notice
        </p>
        <p className="mt-1 text-slate-400">
          {correlation.correlation_disclaimer}
        </p>
        {gaps.length > 0 && (
          <ul className="mt-2 list-disc space-y-1 pl-5 text-[11px] text-amber-300/90">
            {gaps.map((gap) => (
              <li key={gap}>{gap}</li>
            ))}
          </ul>
        )}
      </section>

      {/* Correlated Telemetry Tabs */}
      <section className="rounded-xl border border-slate-800/90 bg-[#0b111a]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-3.5">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Correlated Network Activity
            </h3>
            <p className="text-xs text-slate-500">
              Matched against retained bounded telemetry by source IP, target IP, resolver, or domain
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {[
              { id: "flows", label: `Flows (${flows.length})` },
              { id: "dns", label: `DNS (${dnsRecords.length})` },
              { id: "hosts", label: `SNI / Host (${hostRecords.length})` },
              {
                id: "control",
                label: `ICMP / ARP (${icmpRecords.length + arpRecords.length})`,
              },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-lg border px-2.5 py-1 text-xs font-medium ${
                  activeTab === tab.id
                    ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                    : "border-slate-800 bg-[#070b12] text-slate-400 hover:text-slate-200"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {activeTab === "flows" && (
          <div className="overflow-x-auto">
            {flows.length === 0 ? (
              <p className="px-5 py-10 text-center text-xs text-slate-500">
                No retained TCP/UDP flows matched this alert in bounded memory (flows may have rolled out or traffic used non-flow control protocols).
              </p>
            ) : (
              <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                <thead className="bg-[#070b12] text-[10px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Endpoints (Src → Dst)</th>
                    <th className="px-4 py-2.5">Protocol / App</th>
                    <th className="px-4 py-2.5">Domain / SNI</th>
                    <th className="px-4 py-2.5 text-right">Traffic</th>
                    <th className="px-4 py-2.5">State & Basis</th>
                    <th className="px-4 py-2.5 text-right">Timestamps</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {flows.map((flow) => (
                    <tr key={flow.flow_id} className="hover:bg-slate-900/60">
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-200">
                        <div>
                          <span className="mr-1.5 rounded border border-slate-700 bg-slate-900 px-1 py-0.5 text-[9px] text-slate-400">
                            v{flow.ip_version}
                          </span>
                          {flow.src_ip}:{flow.src_port}
                        </div>
                        <div className="mt-0.5 text-slate-400">
                          → {flow.dst_ip}:{flow.dst_port}
                        </div>
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="font-mono text-[11px] text-cyan-300">
                          {flow.protocol}
                        </div>
                        <div className="text-[11px] text-slate-300">{flow.app}</div>
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="font-mono text-[11px] text-sky-300">
                          {flow.sni || "—"}
                        </div>
                        <div className="text-[10px] text-slate-500">
                          {flow.inspection_source}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-[11px]">
                        <div className="text-slate-200">{flow.packets} pkts</div>
                        <div className="text-slate-400">{formatBytes(flow.bytes)}</div>
                      </td>
                      <td className="px-4 py-2.5 text-[11px]">
                        <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                          {flow.state}
                        </span>
                        <div className="mt-1 font-mono text-[10px] text-slate-500">
                          {flow.correlation_basis}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-[10px] text-slate-400">
                        <div>First: {formatIsoTime(flow.first_seen)}</div>
                        <div>Last: {formatIsoTime(flow.last_seen)}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {activeTab === "dns" && (
          <div className="overflow-x-auto">
            {dnsRecords.length === 0 ? (
              <p className="px-5 py-10 text-center text-xs text-slate-500">
                No retained DNS query or failure response records matched this alert.
              </p>
            ) : (
              <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                <thead className="bg-[#070b12] text-[10px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Domain</th>
                    <th className="px-4 py-2.5">Role / Status</th>
                    <th className="px-4 py-2.5">Client ↔ Resolver</th>
                    <th className="px-4 py-2.5">Basis</th>
                    <th className="px-4 py-2.5 text-right">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {dnsRecords.map((rec, idx) => (
                    <tr key={`${rec.packet_id}-${idx}`} className="hover:bg-slate-900/60">
                      <td className="px-4 py-2.5 font-mono text-[11px] text-sky-300">
                        {rec.domain}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px]">
                        <span className="uppercase text-slate-200">{rec.dns_role}</span>
                        {rec.dns_rcode_name && (
                          <span className="ml-1.5 rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-amber-300">
                            {rec.dns_rcode_name}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300">
                        {rec.src_ip}:{rec.src_port} → {rec.dst_ip}:{rec.dst_port}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[10px] text-slate-400">
                        {rec.correlation_basis}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-[10px] text-slate-400">
                        {formatIsoTime(rec.timestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {activeTab === "hosts" && (
          <div className="overflow-x-auto">
            {hostRecords.length === 0 ? (
              <p className="px-5 py-10 text-center text-xs text-slate-500">
                No retained TLS SNI or HTTP Host records matched this alert.
              </p>
            ) : (
              <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                <thead className="bg-[#070b12] text-[10px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Hostname</th>
                    <th className="px-4 py-2.5">App / Source</th>
                    <th className="px-4 py-2.5">Endpoints</th>
                    <th className="px-4 py-2.5 text-right">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {hostRecords.map((rec, idx) => (
                    <tr key={`${rec.packet_id}-${idx}`} className="hover:bg-slate-900/60">
                      <td className="px-4 py-2.5 font-mono text-[11px] text-cyan-300">
                        {rec.host}
                      </td>
                      <td className="px-4 py-2.5 text-[11px] text-slate-200">
                        {rec.app} ·{" "}
                        <span className="font-mono text-[10px] text-slate-400">
                          {rec.inspection_source}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300">
                        {rec.src_ip}:{rec.src_port} → {rec.dst_ip}:{rec.dst_port}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-[10px] text-slate-400">
                        {formatIsoTime(rec.timestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {activeTab === "control" && (
          <div className="space-y-4 p-4">
            {icmpRecords.length === 0 && arpRecords.length === 0 ? (
              <p className="py-6 text-center text-xs text-slate-500">
                No retained ICMP, ICMPv6, or ARP records matched this alert.
              </p>
            ) : (
              <>
                {icmpRecords.length > 0 && (
                  <div className="overflow-x-auto rounded-lg border border-slate-800/80">
                    <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                      <thead className="bg-[#070b12] text-[10px] uppercase tracking-wider text-slate-400">
                        <tr>
                          <th className="px-3 py-2">Protocol</th>
                          <th className="px-3 py-2">Src → Dst</th>
                          <th className="px-3 py-2">Type / Code</th>
                          <th className="px-3 py-2 text-right">Timestamp</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {icmpRecords.map((r, idx) => (
                          <tr key={`icmp-${r.packet_id}-${idx}`}>
                            <td className="px-3 py-2 font-mono text-cyan-300">{r.protocol}</td>
                            <td className="px-3 py-2 font-mono text-slate-300">
                              {r.src_ip} → {r.dst_ip}
                            </td>
                            <td className="px-3 py-2 font-mono text-slate-400">
                              Type {r.icmp_type} / Code {r.icmp_code}
                            </td>
                            <td className="px-3 py-2 text-right font-mono text-[10px] text-slate-400">
                              {formatIsoTime(r.timestamp)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                {arpRecords.length > 0 && (
                  <div className="overflow-x-auto rounded-lg border border-slate-800/80">
                    <table className="min-w-full divide-y divide-slate-800/80 text-left text-xs">
                      <thead className="bg-[#070b12] text-[10px] uppercase tracking-wider text-slate-400">
                        <tr>
                          <th className="px-3 py-2">Op</th>
                          <th className="px-3 py-2">Sender</th>
                          <th className="px-3 py-2">Target</th>
                          <th className="px-3 py-2 text-right">Timestamp</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {arpRecords.map((r, idx) => (
                          <tr key={`arp-${r.packet_id}-${idx}`}>
                            <td className="px-3 py-2 font-mono uppercase text-indigo-300">
                              {r.arp_op}
                            </td>
                            <td className="px-3 py-2 font-mono text-slate-300">
                              {r.sender_ip} ({r.sender_mac})
                            </td>
                            <td className="px-3 py-2 font-mono text-slate-400">
                              {r.target_ip} ({r.target_mac})
                            </td>
                            <td className="px-3 py-2 text-right font-mono text-[10px] text-slate-400">
                              {formatIsoTime(r.timestamp)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </section>

      {/* Chronological Activity Timeline */}
      <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Chronological Activity Timeline
            </h3>
            <p className="text-xs text-slate-500">
              Recorded detector milestones, correlated network events, and analyst actions
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400">
            {timelineEvents.length} of {timeline?.total_events || timelineEvents.length} events
          </span>
        </div>

        {timeline?.timeline_notes?.length > 0 && (
          <div className="mt-3 space-y-1 rounded-lg border border-slate-800/80 bg-[#070b12] px-3 py-2 text-[11px] text-slate-400">
            {timeline.timeline_notes.map((n) => (
              <p key={n}>{n}</p>
            ))}
          </div>
        )}

        {timelineEvents.length === 0 ? (
          <p className="py-8 text-center text-xs text-slate-500">
            No timeline events are currently available for this alert.
          </p>
        ) : (
          <div className="mt-4 max-h-96 space-y-2.5 overflow-y-auto pr-1">
            {timelineEvents.map((evt) => (
              <div
                key={evt.event_id}
                className="flex flex-col gap-1.5 rounded-lg border border-slate-800/80 bg-[#070b12] px-3.5 py-2.5 text-xs sm:flex-row sm:items-start sm:justify-between"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                        TIMELINE_SOURCE_BADGE[evt.source_type] ??
                        "border-slate-700 bg-slate-900 text-slate-300"
                      }`}
                    >
                      {evt.source_type}
                    </span>
                    <span className="font-semibold text-slate-200">
                      {evt.title}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">{evt.summary}</p>
                </div>

                <div className="shrink-0 text-left font-mono text-[10px] sm:text-right">
                  <div className="text-slate-300">
                    {evt.timestamp_status === "recorded"
                      ? formatIsoTime(evt.timestamp)
                      : "Timestamp unavailable"}
                  </div>
                  <div className="text-slate-500">
                    {evt.timestamp_status === "recorded"
                      ? "recorded"
                      : "inferred order"}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
