import { useCallback, useEffect, useState } from "react";
import { CloseIcon, RefreshIcon } from "./Icons.jsx";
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

function formatIsoTime(iso) {
  if (!iso) return "Unavailable";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "Unavailable";
  return d.toLocaleTimeString([], { hour12: false });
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
  const [error, setError] = useState("");
  const [panelTab, setPanelTab] = useState("overview");

  const [savingDisposition, setSavingDisposition] = useState(false);
  const [noteInput, setNoteInput] = useState("");
  const [savingNote, setSavingNote] = useState(false);
  const [workspaceFeedback, setWorkspaceFeedback] = useState("");
  const [exportingFmt, setExportingFmt] = useState("");

  const loadInvestigation = useCallback(
    async ({ silent = false } = {}) => {
      if (!silent) setLoading(true);
      setError("");
      try {
        const res = await fetchThreatInvestigation(alertId);
        setData(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load investigation.");
      } finally {
        setLoading(false);
      }
    },
    [alertId]
  );

  useEffect(() => {
    setPanelTab("overview");
    setWorkspaceFeedback("");
    loadInvestigation();
  }, [loadInvestigation]);

  const handleDispositionChange = async (nextDisposition) => {
    setSavingDisposition(true);
    setWorkspaceFeedback("");
    try {
      const updatedWs = await updateThreatAlertDisposition(alertId, nextDisposition);
      setData((prev) => (prev ? { ...prev, workspace: updatedWs } : prev));
      setWorkspaceFeedback(`Disposition recorded: ${nextDisposition}.`);
      if (onWorkspaceUpdated) onWorkspaceUpdated();
      loadInvestigation({ silent: true });
    } catch (err) {
      setWorkspaceFeedback(err instanceof Error ? err.message : "Failed to update disposition.");
    } finally {
      setSavingDisposition(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    const cleaned = noteInput.trim();
    if (!cleaned) {
      setWorkspaceFeedback("Enter an analyst note before saving.");
      return;
    }
    setSavingNote(true);
    setWorkspaceFeedback("");
    try {
      const res = await addThreatAlertNote(alertId, cleaned);
      setNoteInput("");
      setData((prev) => (prev ? { ...prev, workspace: res.workspace } : prev));
      setWorkspaceFeedback(`Saved ${res.note.id}.`);
      if (onWorkspaceUpdated) onWorkspaceUpdated();
      loadInvestigation({ silent: true });
    } catch (err) {
      setWorkspaceFeedback(err instanceof Error ? err.message : "Failed to save note.");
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
      setWorkspaceFeedback(err instanceof Error ? err.message : `Failed to export ${fmt.toUpperCase()}.`);
    } finally {
      setExportingFmt("");
    }
  };

  if (loading && !data) {
    return (
      <aside className="dt-surface-panel flex flex-col items-center justify-center rounded-lg border border-dark-outline-variant/60 p-10 text-center">
        <RefreshIcon className="h-6 w-6 animate-spin text-dark-primary" />
        <p className="mt-3 text-sm text-dark-on-surface">
          Correlating investigation telemetry for {alertId}...
        </p>
      </aside>
    );
  }

  if (error && !data) {
    return (
      <aside className="dt-surface-panel flex flex-col gap-3 rounded-lg border border-dark-error/40 p-6">
        <div className="flex items-center justify-between">
          <h2 className="font-title text-[15px] font-semibold text-dark-error">
            Investigation Unavailable ({alertId})
          </h2>
          <button
            type="button"
            onClick={onBack}
            aria-label="Close investigation"
            className="inline-flex h-8 w-8 items-center justify-center rounded text-dark-on-surface-variant hover:bg-dark-surface-container-high"
          >
            <CloseIcon className="h-4 w-4" />
          </button>
        </div>
        <p className="text-xs text-dark-on-surface-variant">{error}</p>
      </aside>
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
    <aside
      aria-label="Investigation Details"
      className="dt-surface-panel flex flex-col gap-5 rounded-lg border border-dark-outline-variant/60 p-6"
    >
      {/* Header matching design4.html */}
      <div className="flex items-start justify-between gap-2 border-b border-dark-outline-variant/40 pb-3">
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[12px] text-dark-outline">
              Investigation · {alert.id}
            </span>
            <span className="rounded bg-dark-surface-container-high px-2 py-0.5 font-label text-[11px] text-dark-primary">
              {workspace.disposition}
            </span>
          </div>
          <h2 className="font-title text-[15px] font-semibold text-dark-on-surface">
            {alert.title}
          </h2>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => handleExport("json")}
            disabled={Boolean(exportingFmt)}
            className="rounded border border-dark-outline-variant/60 bg-dark-surface-container-low px-2 py-1 font-label text-[11px] text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface disabled:opacity-50"
          >
            JSON
          </button>
          <button
            type="button"
            onClick={() => handleExport("csv")}
            disabled={Boolean(exportingFmt)}
            className="rounded border border-dark-outline-variant/60 bg-dark-surface-container-low px-2 py-1 font-label text-[11px] text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface disabled:opacity-50"
          >
            CSV
          </button>
          <button
            type="button"
            onClick={onBack}
            aria-label="Close investigation"
            className="inline-flex h-8 w-8 items-center justify-center rounded text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface"
          >
            <CloseIcon className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Sub-navigation inside Investigation Panel */}
      <div className="flex flex-wrap gap-3 border-b border-dark-outline-variant/50 pb-2">
        {[
          { id: "overview", label: "Overview & Notes" },
          { id: "flows", label: `Flows (${flows.length})` },
          { id: "dns", label: `DNS / Ctrl (${dnsRecords.length + hostRecords.length + icmpRecords.length + arpRecords.length})` },
          { id: "timeline", label: `Timeline (${timelineEvents.length})` },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setPanelTab(t.id)}
            className={`font-label text-[12px] font-medium transition-colors ${
              panelTab === t.id
                ? "text-dark-primary underline underline-offset-8"
                : "text-dark-on-surface-variant hover:text-dark-on-surface"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {panelTab === "overview" && (
        <div className="flex flex-col gap-5">
          {/* Detection Reason */}
          <div className="flex flex-col gap-1">
            <span className="font-label text-[12px] text-dark-outline">Detection Reason</span>
            <p className="font-body text-[14px] leading-5 text-dark-on-surface">
              {explanation.why_triggered}
            </p>
            <p className="font-mono text-[11px] text-dark-primary">
              {explanation.triggered_threshold}
            </p>
          </div>

          {/* Relevant Evidence */}
          <div className="flex flex-col gap-1.5">
            <span className="font-label text-[12px] text-dark-outline">Relevant Evidence</span>
            <div className="flex flex-col gap-1 rounded border border-dark-outline-variant/40 bg-dark-surface-container-lowest p-3 font-mono text-[12px] text-dark-on-surface-variant tabular-nums">
              <span>
                Source: {alert.src_ip} ({alert.ip_version === 6 ? "IPv6" : alert.ip_version === 4 ? "IPv4" : "L2"}) → Target IPs:{" "}
                {targets.target_ips.length > 0 ? targets.target_ips.slice(0, 4).join(", ") : alert.target_scope}
              </span>
              <span>
                Rule: {explanation.rule_id} · Hits: {alert.hit_count} · Confidence: {Math.round((alert.confidence || 0) * 100)}%
              </span>
              {targets.ports.length > 0 && (
                <span>Ports: {targets.ports.slice(0, 12).join(", ")}</span>
              )}
              {targets.domains.length > 0 && (
                <span>Domains: {targets.domains.slice(0, 6).join(", ")}</span>
              )}
            </div>
          </div>

          {/* Retention / Non-Causality Note */}
          {gaps.length > 0 && (
            <div className="rounded border border-dark-outline-variant/40 bg-dark-surface-container-lowest p-2.5 text-[11px] text-dark-on-surface-variant">
              <p className="font-medium text-warning">Retention &amp; Correlation Boundaries</p>
              <p className="mt-0.5 text-dark-outline">{correlation.correlation_disclaimer}</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-4">
                {gaps.slice(0, 3).map((g) => (
                  <li key={g}>{g}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Analyst Notes */}
          <form onSubmit={handleAddNote} className="flex flex-col gap-2">
            <div className="flex items-center justify-between">
              <label htmlFor="inv-notes" className="font-label text-[12px] text-dark-outline">
                Analyst Notes ({workspace.note_count}/{workspace.max_notes})
              </label>
              <span className="font-mono text-[10px] text-warning">Volatile memory</span>
            </div>
            <textarea
              id="inv-notes"
              rows={2}
              maxLength={workspace.max_note_length || 1000}
              value={noteInput}
              onChange={(e) => setNoteInput(e.target.value)}
              placeholder="Add investigation notes..."
              className="w-full rounded border border-dark-outline-variant/70 bg-dark-surface-container-low p-2.5 font-body text-[13px] text-dark-on-surface placeholder:text-dark-outline focus:border-dark-primary focus:outline-none"
            />
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] text-dark-outline">
                Notes &amp; dispositions reset on restart or new capture.
              </span>
              <button
                type="submit"
                disabled={savingNote || !noteInput.trim()}
                className="shrink-0 rounded bg-dark-surface-container-high px-3 py-1.5 font-label text-[12px] font-medium text-dark-on-surface hover:bg-dark-surface-container-highest disabled:opacity-45"
              >
                {savingNote ? "Saving..." : "Add Note"}
              </button>
            </div>
          </form>

          {workspace.notes.length > 0 && (
            <div className="max-h-32 space-y-1.5 overflow-y-auto pr-1">
              {workspace.notes.map((n) => (
                <div key={n.id} className="rounded border border-dark-outline-variant/40 bg-dark-surface-container-lowest p-2 text-xs">
                  <div className="flex justify-between font-mono text-[10px] text-dark-outline">
                    <span className="text-dark-primary">{n.id}</span>
                    <span>{formatIsoTime(n.created_at)}</span>
                  </div>
                  <p className="mt-0.5 text-dark-on-surface">{n.text}</p>
                </div>
              ))}
            </div>
          )}

          {/* Manual Disposition */}
          <div className="flex flex-col gap-2 border-t border-dark-outline-variant/40 pt-3">
            <span className="font-label text-[12px] text-dark-outline">
              Disposition (preserves detector severity)
            </span>
            <div className="flex flex-wrap gap-2">
              {DISPOSITIONS.map((disp) => {
                const active = workspace.disposition === disp;
                return (
                  <button
                    key={disp}
                    type="button"
                    disabled={savingDisposition}
                    onClick={() => handleDispositionChange(disp)}
                    className={`rounded px-3 py-1.5 font-label text-[12px] font-medium transition-colors duration-120 ${
                      active
                        ? "bg-dark-primary-container text-dark-on-primary-container"
                        : "border border-dark-outline-variant bg-dark-surface-container-high text-dark-on-surface hover:bg-dark-surface-container-highest"
                    }`}
                  >
                    {disp}
                  </button>
                );
              })}
            </div>
            {workspaceFeedback && (
              <p className="text-[11px] text-dark-primary" role="status">
                {workspaceFeedback}
              </p>
            )}
          </div>
        </div>
      )}

      {panelTab === "flows" && (
        <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
          {flows.length === 0 ? (
            <p className="py-8 text-center text-xs text-dark-on-surface-variant">
              No retained TCP/UDP flows matched this alert in bounded memory.
            </p>
          ) : (
            flows.map((f) => (
              <div
                key={f.flow_id}
                className="rounded border border-dark-outline-variant/40 bg-dark-surface-container-lowest p-3 font-mono text-[11px]"
              >
                <div className="flex items-center justify-between text-dark-on-surface">
                  <span>
                    {f.src_ip}:{f.src_port} → {f.dst_ip}:{f.dst_port}
                  </span>
                  <span className="text-dark-primary">{f.app}</span>
                </div>
                <div className="mt-1 flex flex-wrap justify-between text-[10px] text-dark-outline">
                  <span>
                    {f.protocol} · {f.packets} pkts · {formatBytes(f.bytes)} · {f.state}
                  </span>
                  <span>match: {f.correlation_basis}</span>
                </div>
                {f.sni && <div className="mt-0.5 text-[10px] text-dark-secondary">SNI: {f.sni}</div>}
              </div>
            ))
          )}
        </div>
      )}

      {panelTab === "dns" && (
        <div className="max-h-96 space-y-2 overflow-y-auto pr-1 font-mono text-[11px]">
          {dnsRecords.length === 0 && hostRecords.length === 0 && icmpRecords.length === 0 && arpRecords.length === 0 ? (
            <p className="py-8 text-center font-body text-xs text-dark-on-surface-variant">
              No correlated DNS, SNI, ICMP, or ARP records retained.
            </p>
          ) : (
            <>
              {dnsRecords.map((r, i) => (
                <div key={`dns-${r.packet_id}-${i}`} className="rounded border border-dark-outline-variant/40 bg-dark-surface-container-lowest p-2.5">
                  <div className="flex justify-between text-dark-on-surface">
                    <span>DNS {r.dns_role?.toUpperCase()}: {r.domain}</span>
                    {r.dns_rcode_name && <span className="text-warning">{r.dns_rcode_name}</span>}
                  </div>
                  <div className="text-[10px] text-dark-outline">
                    {r.src_ip} → {r.dst_ip} · {formatIsoTime(r.timestamp)}
                  </div>
                </div>
              ))}
              {hostRecords.map((r, i) => (
                <div key={`host-${r.packet_id}-${i}`} className="rounded border border-dark-outline-variant/40 bg-dark-surface-container-lowest p-2.5">
                  <div className="text-dark-primary">{r.inspection_source}: {r.host} ({r.app})</div>
                  <div className="text-[10px] text-dark-outline">{r.src_ip} → {r.dst_ip}</div>
                </div>
              ))}
              {icmpRecords.map((r, i) => (
                <div key={`icmp-${r.packet_id}-${i}`} className="rounded border border-dark-outline-variant/40 bg-dark-surface-container-lowest p-2.5">
                  <div className="text-warning">{r.protocol} T{r.icmp_type}/C{r.icmp_code}</div>
                  <div className="text-[10px] text-dark-outline">{r.src_ip} → {r.dst_ip}</div>
                </div>
              ))}
              {arpRecords.map((r, i) => (
                <div key={`arp-${r.packet_id}-${i}`} className="rounded border border-dark-outline-variant/40 bg-dark-surface-container-lowest p-2.5">
                  <div className="text-success">ARP {r.arp_op.toUpperCase()}</div>
                  <div className="text-[10px] text-dark-outline">{r.sender_ip} → {r.target_ip}</div>
                </div>
              ))}
            </>
          )}
        </div>
      )}

      {panelTab === "timeline" && (
        <div className="max-h-96 overflow-y-auto pr-1">
          {timelineEvents.length === 0 ? (
            <p className="py-8 text-center text-xs text-dark-on-surface-variant">
              No timeline events available.
            </p>
          ) : (
            <ol className="flex flex-col gap-3 border-l border-dark-outline-variant/60 pl-4">
              {timelineEvents.map((evt) => (
                <li key={evt.event_id} className="flex flex-col gap-0.5">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="font-body text-[13px] font-medium text-dark-on-surface">
                      {evt.title}
                    </span>
                    <span className="shrink-0 font-mono text-[11px] text-dark-outline tabular-nums">
                      {evt.timestamp_status === "recorded"
                        ? formatIsoTime(evt.timestamp)
                        : "unavailable"}
                    </span>
                  </div>
                  <span className="text-[11px] text-dark-on-surface-variant">{evt.summary}</span>
                </li>
              ))}
            </ol>
          )}
        </div>
      )}
    </aside>
  );
}
