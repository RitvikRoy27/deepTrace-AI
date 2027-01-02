import {
  CloseIcon,
  InspectionIcon,
  MonitorIcon,
  OverviewIcon,
  ThreatIcon,
} from "./Icons.jsx";

export const NAV_ITEMS = [
  {
    id: "overview",
    label: "Command Centre",
    shortLabel: "Overview",
    code: "CMD-01",
    icon: OverviewIcon,
  },
  {
    id: "live-monitor",
    label: "Live Monitor",
    shortLabel: "Live Monitor",
    code: "CAP-02",
    icon: MonitorIcon,
  },
  {
    id: "dpi-inspection",
    label: "DPI Inspection",
    shortLabel: "DPI Workbench",
    code: "DPI-03",
    icon: InspectionIcon,
  },
  {
    id: "threat-detection",
    label: "Threat Operations",
    shortLabel: "Threats",
    code: "SEC-04",
    icon: ThreatIcon,
  },
];

export default function Sidebar({
  activePage,
  onSelectPage,
  isOpen,
  onClose,
  backendStatus,
  activeAlertsCount = 0,
}) {
  return (
    <>
      {isOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/75 backdrop-blur-xs lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-60 flex-col border-r border-slate-800/80 bg-[#0b0f17]/88 backdrop-blur-md transition-transform duration-200 lg:static lg:translate-x-0 ${
          isOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {/* Stationary Brand Block preserving exact uploaded logo */}
        <div className="flex h-14 items-center justify-between border-b border-slate-800/80 px-3.5">
          <div className="flex items-center gap-2.5">
            <div className="relative flex h-9 w-9 shrink-0 items-center justify-center overflow-hidden rounded-lg border border-blue-500/40 bg-[#070b12]">
              <img
                src="/deeptrace-logo.webp"
                alt="DeepTrace AI Logo"
                className="deeptrace-logo-badge h-full w-full object-contain"
              />
            </div>
            <div className="leading-tight">
              <div className="flex items-center gap-1.5">
                <span className="text-sm font-semibold tracking-tight text-slate-100">
                  DeepTrace
                </span>
                <span className="rounded bg-blue-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-blue-400">
                  AI
                </span>
              </div>
              <p className="text-[10px] font-medium uppercase tracking-widest text-slate-500">
                Cyber Workstation
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200 lg:hidden"
            aria-label="Close navigation"
          >
            <CloseIcon className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Rail */}
        <nav className="flex-1 space-y-1 px-2.5 py-4" aria-label="Workstation Navigation">
          <div className="px-2.5 pb-2 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
            Workspaces
          </div>

          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activePage === item.id;
            const showAlertBadge = item.id === "threat-detection" && activeAlertsCount > 0;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectPage(item.id);
                  onClose();
                }}
                className={`group relative flex w-full items-center justify-between rounded-md border px-2.5 py-2 text-left transition-colors ${
                  isActive
                    ? "border-blue-500/35 bg-blue-500/12 text-slate-100"
                    : "border-transparent text-slate-400 hover:border-slate-800/80 hover:bg-slate-900/60 hover:text-slate-200"
                }`}
              >
                {isActive && (
                  <span
                    className="absolute inset-y-1.5 left-0 w-0.5 rounded-r bg-blue-400"
                    aria-hidden="true"
                  />
                )}
                <div className="flex min-w-0 items-center gap-2.5">
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isActive
                        ? "text-blue-400"
                        : "text-slate-500 group-hover:text-violet-400"
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="truncate text-xs font-medium">{item.label}</div>
                    <div className="font-mono text-[9px] uppercase tracking-wider text-slate-500">
                      {item.code}
                    </div>
                  </div>
                </div>

                {showAlertBadge && (
                  <span className="ml-2 shrink-0 rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                    {activeAlertsCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Compact Sensor Stack Telemetry Footer */}
        <div className="border-t border-slate-800/80 p-3">
          <div className="rounded-md border border-slate-800/90 bg-[#080c13]/90 p-2.5 text-[11px]">
            <div className="flex items-center justify-between">
              <span className="font-semibold uppercase tracking-wider text-slate-400">
                Sensor Link
              </span>
              <span
                className={`inline-flex items-center gap-1 font-mono text-[10px] ${
                  backendStatus === "connected"
                    ? "text-emerald-400"
                    : backendStatus === "checking"
                      ? "text-cyan-400"
                      : "text-rose-400"
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    backendStatus === "connected"
                      ? "bg-emerald-400"
                      : backendStatus === "checking"
                        ? "animate-pulse bg-cyan-400"
                        : "bg-rose-400"
                  }`}
                />
                {backendStatus === "connected"
                  ? "ONLINE"
                  : backendStatus === "checking"
                    ? "SYNC"
                    : "OFFLINE"}
              </span>
            </div>
            <p className="mt-1.5 font-mono text-[10px] text-slate-500">
              Npcap → WSL2 DPI → FastAPI
            </p>
            <p className="mt-0.5 font-mono text-[10px] text-slate-400">
              127.0.0.1:8000
            </p>
          </div>
        </div>
      </aside>
    </>
  );
}
