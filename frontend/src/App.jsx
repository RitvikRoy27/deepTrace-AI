import { useCallback, useEffect, useState } from "react";
import Header from "./components/Header.jsx";
import Sidebar, { NAV_ITEMS } from "./components/Sidebar.jsx";
import DpiInspectionPage from "./pages/DpiInspectionPage.jsx";
import LiveMonitorPage from "./pages/LiveMonitorPage.jsx";
import ModulePage from "./pages/ModulePage.jsx";
import OverviewPage from "./pages/OverviewPage.jsx";
import ThreatDetectionPage from "./pages/ThreatDetectionPage.jsx";
import { fetchBackendHealth } from "./services/api.js";

export default function App() {
  const [activePage, setActivePage] = useState("overview");
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const [status, setStatus] = useState("checking");
  const [healthData, setHealthData] = useState(null);
  const [error, setError] = useState("");
  const [lastChecked, setLastChecked] = useState("");

  const checkHealth = useCallback(async () => {
    setStatus("checking");
    setError("");

    try {
      const data = await fetchBackendHealth();
      setHealthData(data);
      setStatus("connected");
      setLastChecked(new Date().toLocaleTimeString());
    } catch (err) {
      setHealthData(null);
      setStatus("disconnected");
      setError(err instanceof Error ? err.message : "Backend request failed");
      setLastChecked(new Date().toLocaleTimeString());
    }
  }, []);

  useEffect(() => {
    checkHealth();
  }, [checkHealth]);

  const activeNavItem =
    NAV_ITEMS.find((item) => item.id === activePage) ?? NAV_ITEMS[0];

  return (
    <div className="relative flex min-h-screen bg-[#060a10] text-slate-100">
      {/* Global full-website background layer: glowing & wobbling logo roaming across viewport */}
      <div
        className="pointer-events-none fixed inset-0 z-0 overflow-hidden select-none"
        aria-hidden="true"
      >
        <div className="deeptrace-roam-stage relative h-72 w-72 sm:h-[24rem] sm:w-[24rem] lg:h-[28rem] lg:w-[28rem]">
          <div className="deeptrace-bg-aura absolute inset-4 rounded-full bg-radial from-cyan-400/40 via-sky-500/20 to-transparent blur-3xl" />
          <img
            src="/deeptrace-logo.webp"
            alt=""
            className="deeptrace-bg-logo relative h-full w-full object-contain opacity-70"
          />
        </div>
      </div>

      <Sidebar
        activePage={activePage}
        onSelectPage={setActivePage}
        isOpen={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
      />

      <div className="relative z-10 flex min-w-0 flex-1 flex-col overflow-x-hidden">
        <Header
          title={activeNavItem.label}
          status={status}
          onRefresh={checkHealth}
          onOpenSidebar={() => setSidebarOpen(true)}
        />

        <main className="deeptrace-dashboard-canvas relative mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6">
          <div className="relative z-10">
          {activePage === "overview" ? (
            <OverviewPage
              status={status}
              healthData={healthData}
              error={error}
              lastChecked={lastChecked}
              onRetry={checkHealth}
            />
          ) : activePage === "live-monitor" ? (
            <LiveMonitorPage />
          ) : activePage === "dpi-inspection" ? (
            <DpiInspectionPage
              backendStatus={status}
              onOpenLiveMonitor={() => setActivePage("live-monitor")}
              onRetryConnection={checkHealth}
            />
          ) : activePage === "threat-detection" ? (
            <ThreatDetectionPage
              backendStatus={status}
              onOpenLiveMonitor={() => setActivePage("live-monitor")}
              onRetryConnection={checkHealth}
            />
          ) : (
            <ModulePage
              pageId={activePage}
              onBackToOverview={() => setActivePage("overview")}
            />
          )}
          </div>
        </main>
      </div>
    </div>
  );
}
