import { InspectionIcon, MonitorIcon, ThreatIcon } from "../components/Icons.jsx";

const MODULE_CONFIG = {
  "live-monitor": {
    title: "Live Network Monitor",
    icon: MonitorIcon,
    subtitle:
      "Real-time packet throughput, interface statistics, and active 5-tuple session monitoring.",
    statusLabel: "Sensor Inactive",
    metrics: [
      { label: "Packet Rate", value: "—", note: "Unavailable" },
      { label: "Active Flows", value: "—", note: "Unavailable" },
      { label: "Throughput", value: "—", note: "Unavailable" },
      { label: "Capture Source", value: "None", note: "Not attached" },
    ],
    panelTitle: "Live Packet & Flow Stream",
    emptyTitle: "No network telemetry available",
    emptyDescription:
      "No active packet capture or streaming sensor is connected. Unavailable telemetry is shown as \"—\" so it is distinct from zero network traffic.",
  },
  "dpi-inspection": {
    title: "DPI Inspection",
    icon: InspectionIcon,
    subtitle:
      "Layer-7 protocol identification, TLS SNI extraction, HTTP host parsing, and rule enforcement.",
    statusLabel: "No Capture Loaded",
    metrics: [
      { label: "Inspected Packets", value: "—", note: "Unavailable" },
      { label: "Identified Apps", value: "—", note: "Unavailable" },
      { label: "Extracted SNIs", value: "—", note: "Unavailable" },
      { label: "Dropped Packets", value: "—", note: "Unavailable" },
    ],
    panelTitle: "Application Classification & SNI Feed",
    emptyTitle: "No inspection data available",
    emptyDescription:
      "No PCAP capture or DPI inspection dataset has been processed. Classification breakdowns and SNI entries remain unavailable until inspection data is supplied.",
  },
  "threat-detection": {
    title: "Threat Detection",
    icon: ThreatIcon,
    subtitle:
      "Behavioral anomaly scoring, suspicious domain indicators, and network security alert triage.",
    statusLabel: "Feed Unavailable",
    metrics: [
      { label: "Recorded Events", value: "—", note: "Unavailable" },
      { label: "Critical Alerts", value: "—", note: "Unavailable" },
      { label: "Flagged Hosts", value: "—", note: "Unavailable" },
      { label: "Policy Hits", value: "—", note: "Unavailable" },
    ],
    panelTitle: "Security Event & Alert Log",
    emptyTitle: "No security events recorded",
    emptyDescription:
      "No threat analysis feed is currently connected. This empty state indicates unavailable detection data rather than verified clean traffic.",
  },
};

export default function ModulePage({ pageId, onBackToOverview }) {
  const mod = MODULE_CONFIG[pageId] ?? MODULE_CONFIG["live-monitor"];
  const Icon = mod.icon;

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-4 rounded-xl border border-slate-800/90 bg-[#0b111a] p-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3.5">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
            <Icon className="h-5 w-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-lg font-semibold text-slate-100">
                {mod.title}
              </h2>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700/80 bg-slate-900 px-2.5 py-0.5 text-[11px] font-medium text-slate-400">
                <span className="h-1.5 w-1.5 rounded-full bg-slate-500" />
                {mod.statusLabel}
              </span>
            </div>
            <p className="mt-1 text-sm text-slate-400">{mod.subtitle}</p>
          </div>
        </div>

        <button
          type="button"
          onClick={onBackToOverview}
          className="inline-flex shrink-0 items-center justify-center rounded-lg border border-slate-700/80 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-300"
        >
          Back to Overview
        </button>
      </section>

      <section
        className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4"
        aria-label={`${mod.title} Metrics`}
      >
        {mod.metrics.map((metric) => (
          <div
            key={metric.label}
            className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-4"
          >
            <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
              {metric.label}
            </p>
            <p className="mt-2 font-mono text-2xl font-semibold text-slate-300">
              {metric.value}
            </p>
            <p className="mt-1 text-xs text-slate-500">{metric.note}</p>
          </div>
        ))}
      </section>

      <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] p-6">
        <div className="flex items-center justify-between border-b border-slate-800/80 pb-4">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            {mod.panelTitle}
          </h3>
          <span className="font-mono text-xs text-slate-500">
            Telemetry: Unavailable
          </span>
        </div>

        <div className="my-6 flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-[#070b12] px-6 py-12 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-full border border-slate-800 bg-slate-900/90 text-slate-400">
            <Icon className="h-5 w-5" />
          </div>
          <p className="mt-4 text-sm font-semibold text-slate-200">
            {mod.emptyTitle}
          </p>
          <p className="mt-1.5 max-w-lg text-xs leading-relaxed text-slate-500">
            {mod.emptyDescription}
          </p>
        </div>
      </section>
    </div>
  );
}
