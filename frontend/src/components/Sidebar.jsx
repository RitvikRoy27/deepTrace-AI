import {
  CloseIcon,
  InspectionIcon,
  MonitorIcon,
  OverviewIcon,
  ThreatIcon,
} from "./Icons.jsx";

export const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: OverviewIcon },
  { id: "live-monitor", label: "Live Network Monitor", icon: MonitorIcon },
  { id: "dpi-inspection", label: "DPI Inspection", icon: InspectionIcon },
  { id: "threat-detection", label: "Threat Detection", icon: ThreatIcon },
];

export default function Sidebar({ activePage, onSelectPage, isOpen, onClose }) {
  return (
    <>
      {isOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/70 backdrop-blur-xs lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-68 flex-col border-r border-slate-800/80 bg-[#0b111a]/88 backdrop-blur-md transition-transform duration-200 lg:static lg:translate-x-0 ${
          isOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-18 items-center justify-between border-b border-slate-800/80 px-4">
          <div className="flex items-center gap-3">
            <div className="relative flex h-11 w-11 shrink-0 items-center justify-center overflow-hidden rounded-xl border border-cyan-400/45 bg-[#070d16] shadow-[0_0_20px_rgba(34,211,238,0.25)]">
              <img
                src="/deeptrace-logo.webp"
                alt="DeepTrace AI Logo"
                className="deeptrace-logo-badge h-full w-full object-contain"
              />
            </div>
            <div>
              <p className="text-sm font-semibold tracking-wide text-slate-100">
                DeepTrace <span className="text-cyan-400">AI</span>
              </p>
              <p className="text-[11px] uppercase tracking-widest text-slate-400">
                SOC Platform
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200 lg:hidden"
            aria-label="Close navigation"
          >
            <CloseIcon className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1.5 px-3 py-5" aria-label="Sidebar Navigation">
          <p className="px-3 pb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Operations
          </p>
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activePage === item.id;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectPage(item.id);
                  onClose();
                }}
                className={`group flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm font-medium transition-colors ${
                  isActive
                    ? "border border-cyan-500/30 bg-cyan-500/10 text-cyan-300 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.08)]"
                    : "border border-transparent text-slate-400 hover:border-slate-800 hover:bg-slate-900/80 hover:text-slate-200"
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    isActive
                      ? "text-cyan-400"
                      : "text-slate-500 group-hover:text-teal-400"
                  }`}
                />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 p-4">
          <div className="rounded-lg border border-slate-800 bg-[#080d14] p-3">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-teal-400">
              Environment
            </p>
            <p className="mt-1 text-xs text-slate-300">
              Local SOC Console
            </p>
            <p className="mt-0.5 font-mono text-[11px] text-slate-500">
              127.0.0.1:8000
            </p>
          </div>
        </div>
      </aside>
    </>
  );
}
