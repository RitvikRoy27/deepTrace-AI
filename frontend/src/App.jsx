import { useCallback, useEffect, useState } from "react";
import Header from "./components/Header.jsx";
import Sidebar, { NAV_ITEMS } from "./components/Sidebar.jsx";
import ModulePage from "./pages/ModulePage.jsx";
import OverviewPage from "./pages/OverviewPage.jsx";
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
    <div className="flex min-h-screen bg-[#060a10] text-slate-100">
      <Sidebar
        activePage={activePage}
        onSelectPage={setActivePage}
        isOpen={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Header
          title={activeNavItem.label}
          status={status}
          onRefresh={checkHealth}
          onOpenSidebar={() => setSidebarOpen(true)}
        />

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6">
          {activePage === "overview" ? (
            <OverviewPage
              status={status}
              healthData={healthData}
              error={error}
              lastChecked={lastChecked}
              onRetry={checkHealth}
            />
          ) : (
            <ModulePage
              pageId={activePage}
              onBackToOverview={() => setActivePage("overview")}
            />
          )}
        </main>
      </div>
    </div>
  );
}
