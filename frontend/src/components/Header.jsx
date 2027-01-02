import { useState } from "react";
import {
  CloseIcon,
  InspectionIcon,
  MenuIcon,
  MonitorIcon,
  OverviewIcon,
  RefreshIcon,
  ThreatIcon,
} from "./Icons.jsx";

export const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: OverviewIcon },
  { id: "live-monitor", label: "Live Monitor", icon: MonitorIcon },
  { id: "dpi-inspection", label: "DPI Inspection", icon: InspectionIcon },
  { id: "threat-detection", label: "Threat Detection", icon: ThreatIcon },
];

const BACKEND_STATUS = {
  checking: {
    label: "Checking Backend",
    dot: "bg-warning animate-pulse",
  },
  connected: {
    label: "Backend Connected",
    dot: "bg-success",
  },
  disconnected: {
    label: "Backend Disconnected",
    dot: "bg-dark-error",
  },
};

export default function Header({
  activePage,
  onSelectPage,
  status,
  captureActive,
  activeAlertsCount = 0,
  onRefresh,
}) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const backendBadge = BACKEND_STATUS[status] ?? BACKEND_STATUS.checking;
  const isConnected = status === "connected";
  const effectiveCaptureActive = isConnected && Boolean(captureActive);
  const effectiveAlertCount = isConnected ? Number(activeAlertsCount || 0) : 0;

  return (
    <header className="sticky top-0 z-30 border-b border-dark-outline-variant/50 bg-dark-surface-container-low/90 backdrop-blur-md">
      <div className="flex h-14 items-center justify-between gap-4 px-4 sm:px-8">
        <div className="flex min-w-0 items-center gap-4 sm:gap-6">
          {/* Exact Stationary DeepTrace AI Brand Logo */}
          <button
            type="button"
            onClick={() => onSelectPage("overview")}
            className="flex items-center gap-2 rounded-md text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-dark-primary"
          >
            <div className="relative flex h-8 w-8 shrink-0 items-center justify-center overflow-hidden rounded-md border border-dark-outline-variant/60 bg-dark-surface-container-lowest">
              <img
                src="/deeptrace-logo.webp"
                alt="DeepTrace AI Logo"
                className="deeptrace-logo-badge h-full w-full object-contain"
              />
            </div>
            <span className="font-headline text-[18px] leading-none text-dark-on-surface">
              DeepTrace AI
            </span>
          </button>

          <span
            className="hidden h-5 w-px bg-dark-outline-variant/50 md:block"
            aria-hidden="true"
          />

          {/* Horizontal Primary Navigation (matching reference designs 1-4) */}
          <nav aria-label="Primary" className="hidden items-center gap-1 md:flex">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activePage === item.id;
              const showAlertBadge =
                item.id === "threat-detection" && effectiveAlertCount > 0;

              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={isActive ? "page" : undefined}
                  onClick={() => onSelectPage(item.id)}
                  className={`flex items-center gap-1.5 rounded px-2.5 py-1.5 font-label text-[13px] font-medium transition-colors duration-120 ease-out ${
                    isActive
                      ? "bg-dark-secondary-container/45 text-dark-primary"
                      : "text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface"
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                  {showAlertBadge && (
                    <span
                      role="status"
                      className="inline-flex min-w-5 items-center justify-center rounded-full bg-dark-error-container px-1.5 py-0.5 font-label text-[11px] font-medium tabular-nums text-dark-on-error-container"
                    >
                      {effectiveAlertCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Right Telemetry Indicators & Controls */}
        <div className="flex shrink-0 items-center gap-3 sm:gap-4">
          <div className="hidden items-center gap-1.5 sm:flex" role="status" aria-live="polite">
            <span className={`inline-block h-2 w-2 rounded-full ${backendBadge.dot}`} />
            <span className="font-label text-[12px] font-medium text-dark-on-surface-variant">
              {backendBadge.label}
            </span>
          </div>

          <span
            role="status"
            className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 font-label text-[12px] font-medium ${
              effectiveCaptureActive
                ? "bg-success-container text-on-success-container"
                : "border border-dark-outline-variant/60 bg-dark-surface-container text-dark-on-surface-variant"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                effectiveCaptureActive ? "animate-pulse bg-success" : "bg-dark-outline"
              }`}
              aria-hidden="true"
            />
            <span>
              {!isConnected
                ? "Capture Unavailable"
                : effectiveCaptureActive
                  ? "Capture Active"
                  : "Capture Idle"}
            </span>
          </span>

          <div className="flex items-center gap-2 border-l border-dark-outline-variant/50 pl-2 sm:pl-3">
            <button
              type="button"
              onClick={onRefresh}
              disabled={status === "checking"}
              aria-label="Sync backend health and status"
              title="Recheck backend connectivity"
              className="inline-flex h-8 w-8 items-center justify-center rounded text-dark-on-surface-variant transition-colors duration-120 hover:bg-dark-surface-container-high hover:text-dark-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-dark-primary disabled:opacity-50"
            >
              <RefreshIcon
                className={`h-4 w-4 ${status === "checking" ? "animate-spin text-dark-primary" : ""}`}
              />
            </button>

            <div
              className="hidden h-7 w-7 items-center justify-center rounded-full border border-dark-outline-variant/60 bg-dark-surface-container-high font-label text-[11px] font-medium text-dark-on-surface sm:flex"
              title="Security Analyst"
            >
              SC
            </div>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              className="inline-flex h-8 w-8 items-center justify-center rounded text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface md:hidden"
              aria-label={mobileMenuOpen ? "Close navigation menu" : "Open navigation menu"}
            >
              {mobileMenuOpen ? (
                <CloseIcon className="h-4 w-4" />
              ) : (
                <MenuIcon className="h-4 w-4" />
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Responsive Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <nav
          aria-label="Mobile Navigation"
          className="flex flex-wrap gap-1.5 border-t border-dark-outline-variant/50 bg-dark-surface-container px-4 py-2.5 md:hidden"
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activePage === item.id;
            const showAlertBadge =
              item.id === "threat-detection" && effectiveAlertCount > 0;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectPage(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`flex items-center gap-1.5 rounded px-2.5 py-1.5 font-label text-[13px] font-medium ${
                  isActive
                    ? "bg-dark-secondary-container/45 text-dark-primary"
                    : "text-dark-on-surface-variant hover:bg-dark-surface-container-high"
                }`}
              >
                <Icon className="h-4 w-4" />
                <span>{item.label}</span>
                {showAlertBadge && (
                  <span className="rounded-full bg-dark-error-container px-1.5 py-0.5 text-[11px] text-dark-on-error-container">
                    {effectiveAlertCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      )}
    </header>
  );
}
