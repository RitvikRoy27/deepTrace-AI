import { MenuIcon, RefreshIcon } from "./Icons.jsx";

const STATUS_BADGE = {
  checking: {
    label: "Checking",
    dot: "bg-cyan-400 animate-pulse",
    pill: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
  },
  connected: {
    label: "Connected",
    dot: "bg-teal-400",
    pill: "border-teal-500/30 bg-teal-500/10 text-teal-300",
  },
  disconnected: {
    label: "Disconnected",
    dot: "bg-rose-400",
    pill: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  },
};

export default function Header({ title, status, onRefresh, onOpenSidebar }) {
  const badge = STATUS_BADGE[status] ?? STATUS_BADGE.checking;

  return (
    <header className="flex h-16 items-center justify-between border-b border-slate-800/80 bg-[#0b111a]/90 px-4 backdrop-blur-sm sm:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onOpenSidebar}
          className="rounded-md border border-slate-800 bg-slate-900/80 p-2 text-slate-300 hover:border-cyan-500/40 hover:text-cyan-300 lg:hidden"
          aria-label="Open navigation"
        >
          <MenuIcon className="h-5 w-5" />
        </button>
        <div className="relative flex h-9 w-9 shrink-0 items-center justify-center overflow-hidden rounded-lg border border-cyan-400/40 bg-[#070d16] shadow-[0_0_16px_rgba(34,211,238,0.24)] lg:hidden">
          <img
            src="/deeptrace-logo.webp"
            alt="DeepTrace AI"
            className="deeptrace-logo-badge h-full w-full object-contain"
          />
        </div>
        <div>
          <h1 className="text-base font-semibold text-slate-100 sm:text-lg">
            {title}
          </h1>
          <p className="hidden text-xs text-slate-400 sm:block">
            Intelligent Network Security &amp; Deep Packet Inspection Platform
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2.5">
        <div
          className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${badge.pill}`}
          role="status"
          aria-live="polite"
        >
          <span className={`h-2 w-2 rounded-full ${badge.dot}`} />
          <span>Backend: {badge.label}</span>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          disabled={status === "checking"}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-300 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <RefreshIcon
            className={`h-3.5 w-3.5 ${status === "checking" ? "animate-spin text-cyan-400" : ""}`}
          />
          <span className="hidden sm:inline">Recheck</span>
        </button>
      </div>
    </header>
  );
}
