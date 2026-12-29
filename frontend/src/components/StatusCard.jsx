import { HEALTH_ENDPOINT } from "../services/api.js";
import { RefreshIcon } from "./Icons.jsx";

const STATE_STYLES = {
  checking: {
    label: "Checking",
    description: "Querying FastAPI health endpoint...",
    ring: "border-cyan-500/30 bg-cyan-500/5",
    badge: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
    dot: "bg-cyan-400 animate-pulse",
  },
  connected: {
    label: "Connected",
    description: "FastAPI backend is online and responding normally.",
    ring: "border-teal-500/30 bg-teal-500/5",
    badge: "border-teal-500/40 bg-teal-500/15 text-teal-300",
    dot: "bg-teal-400",
  },
  disconnected: {
    label: "Disconnected",
    description: "Backend API is currently unreachable or returned an error.",
    ring: "border-rose-500/30 bg-rose-500/5",
    badge: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    dot: "bg-rose-400",
  },
};

export default function StatusCard({ status, healthData, error, lastChecked, onRetry }) {
  const style = STATE_STYLES[status] ?? STATE_STYLES.checking;

  return (
    <section
      className={`rounded-xl border p-5 transition-colors ${style.ring} bg-[#0b111a]`}
      aria-label="Backend Connection Status"
    >
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <div className="flex items-center gap-2.5">
            <span className={`h-2.5 w-2.5 rounded-full ${style.dot}`} />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Backend Connection Status
            </h2>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${style.badge}`}
            >
              {style.label}
            </span>
          </div>
          <p className="mt-1.5 text-sm text-slate-400">{style.description}</p>
        </div>

        <button
          type="button"
          onClick={onRetry}
          disabled={status === "checking"}
          className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-2 text-xs font-medium text-cyan-300 transition-colors hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <RefreshIcon
            className={`h-3.5 w-3.5 ${status === "checking" ? "animate-spin" : ""}`}
          />
          {status === "checking" ? "Checking..." : "Test Connection"}
        </button>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-3 border-t border-slate-800/80 pt-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-800/80 bg-[#080d14] p-3">
          <p className="text-[11px] uppercase tracking-wider text-slate-500">
            Health Endpoint
          </p>
          <p className="mt-1 truncate font-mono text-xs text-cyan-300" title={HEALTH_ENDPOINT}>
            GET {HEALTH_ENDPOINT}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-[#080d14] p-3">
          <p className="text-[11px] uppercase tracking-wider text-slate-500">
            Service Name
          </p>
          <p className="mt-1 text-xs font-medium text-slate-200">
            {status === "connected" && healthData?.service
              ? healthData.service
              : status === "checking"
                ? "Checking..."
                : "Unavailable"}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-[#080d14] p-3">
          <p className="text-[11px] uppercase tracking-wider text-slate-500">
            API Status / Version
          </p>
          <p className="mt-1 text-xs font-medium text-slate-200">
            {status === "connected" && healthData
              ? `${healthData.status} (v${healthData.version || "—"})`
              : status === "checking"
                ? "Checking..."
                : "No response"}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-[#080d14] p-3">
          <p className="text-[11px] uppercase tracking-wider text-slate-500">
            Last Checked
          </p>
          <p className="mt-1 font-mono text-xs text-slate-300">
            {lastChecked || "In progress..."}
          </p>
        </div>
      </div>

      {status === "disconnected" && error && (
        <div
          className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
          role="alert"
        >
          <span className="font-semibold text-rose-300">Connection error: </span>
          {error}. Verify the FastAPI server is running on{" "}
          <code className="font-mono text-rose-100">http://127.0.0.1:8000</code>.
        </div>
      )}
    </section>
  );
}
