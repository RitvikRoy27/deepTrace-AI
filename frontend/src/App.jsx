import { useCallback, useEffect, useRef, useState } from "react";
import Header from "./components/Header.jsx";
import DpiInspectionPage from "./pages/DpiInspectionPage.jsx";
import LiveMonitorPage from "./pages/LiveMonitorPage.jsx";
import ModulePage from "./pages/ModulePage.jsx";
import OverviewPage from "./pages/OverviewPage.jsx";
import ThreatDetectionPage from "./pages/ThreatDetectionPage.jsx";
import {
  fetchBackendHealth,
  fetchMonitorStatus,
  fetchThreatSummary,
  isBackendConnectionError,
} from "./services/api.js";

const EMPTY_SHELL_TELEMETRY = {
  captureActive: false,
  activeAlertsCount: 0,
};

export default function App() {
  const [activePage, setActivePage] = useState("overview");
  const [investigateAlertId, setInvestigateAlertId] = useState(null);

  const [status, setStatus] = useState("checking");
  const [healthData, setHealthData] = useState(null);
  const [error, setError] = useState("");
  const [lastChecked, setLastChecked] = useState("");

  const [shellTelemetry, setShellTelemetry] = useState(EMPTY_SHELL_TELEMETRY);
  const healthInFlightRef = useRef(false);
  const telemetryInFlightRef = useRef(false);

  const checkHealth = useCallback(async ({ silent = false } = {}) => {
    if (healthInFlightRef.current) return;
    healthInFlightRef.current = true;
    if (!silent) {
      setStatus("checking");
      setError("");
    }

    try {
      const data = await fetchBackendHealth();
      setHealthData(data);
      setStatus("connected");
      setError("");
      setLastChecked(new Date().toLocaleTimeString());
    } catch (err) {
      setHealthData(null);
      setStatus("disconnected");
      setShellTelemetry(EMPTY_SHELL_TELEMETRY);
      setError(err instanceof Error ? err.message : "Backend request failed");
      setLastChecked(new Date().toLocaleTimeString());
    } finally {
      healthInFlightRef.current = false;
    }
  }, []);

  const syncShellTelemetry = useCallback(async () => {
    if (
      status !== "connected" ||
      document.hidden ||
      telemetryInFlightRef.current
    ) {
      return;
    }
    telemetryInFlightRef.current = true;
    try {
      const [mStatus, tSum] = await Promise.all([
        fetchMonitorStatus(),
        fetchThreatSummary(),
      ]);
      setShellTelemetry({
        captureActive: Boolean(mStatus?.is_active),
        activeAlertsCount: Number(tSum?.active_alerts || 0),
      });
    } catch (err) {
      if (isBackendConnectionError(err)) {
        setHealthData(null);
        setStatus("disconnected");
        setShellTelemetry(EMPTY_SHELL_TELEMETRY);
        setError(err instanceof Error ? err.message : "Backend request failed");
        setLastChecked(new Date().toLocaleTimeString());
      }
    } finally {
      telemetryInFlightRef.current = false;
    }
  }, [status]);

  useEffect(() => {
    checkHealth();
  }, [checkHealth]);

  useEffect(() => {
    if (status === "connected") {
      syncShellTelemetry();
      const timer = setInterval(syncShellTelemetry, 4000);
      return () => clearInterval(timer);
    }
    if (status === "disconnected") {
      const retryTimer = setInterval(() => {
        if (!document.hidden) {
          checkHealth({ silent: true });
        }
      }, 4500);
      const handleVisibility = () => {
        if (!document.hidden) {
          checkHealth({ silent: true });
        }
      };
      document.addEventListener("visibilitychange", handleVisibility);
      return () => {
        clearInterval(retryTimer);
        document.removeEventListener("visibilitychange", handleVisibility);
      };
    }
    return undefined;
  }, [status, checkHealth, syncShellTelemetry]);

  const handleSelectPage = (pageId) => {
    if (pageId !== "threat-detection") {
      setInvestigateAlertId(null);
    }
    setActivePage(pageId);
  };

  const handleInvestigateAlert = (alertId) => {
    setInvestigateAlertId(alertId);
    setActivePage("threat-detection");
  };

  return (
    <div className="relative flex min-h-screen flex-col bg-dark-surface text-dark-on-surface">
      {/* Preserved full-website animated DeepTrace AI background logo (subtle behind readable surfaces) */}
      <div
        className="pointer-events-none fixed inset-0 z-0 overflow-hidden select-none"
        aria-hidden="true"
      >
        <div className="deeptrace-roam-stage relative h-72 w-72 sm:h-[22rem] sm:w-[22rem] lg:h-[25rem] lg:w-[25rem]">
          <div className="deeptrace-bg-aura absolute inset-6 rounded-full bg-radial from-cyan-400/20 via-blue-500/10 to-transparent blur-3xl" />
          <img
            src="/deeptrace-logo.webp"
            alt=""
            className="deeptrace-bg-logo relative h-full w-full object-contain opacity-25"
          />
        </div>
      </div>

      <div className="relative z-10 flex min-w-0 flex-1 flex-col">
        <Header
          activePage={activePage}
          onSelectPage={handleSelectPage}
          status={status}
          captureActive={shellTelemetry.captureActive}
          activeAlertsCount={shellTelemetry.activeAlertsCount}
          onRefresh={() => {
            checkHealth();
            syncShellTelemetry();
          }}
        />

        <div className="flex min-w-0 flex-1 flex-col">
          {activePage === "overview" ? (
            <OverviewPage
              status={status}
              healthData={healthData}
              error={error}
              lastChecked={lastChecked}
              onRetry={checkHealth}
              onOpenLiveMonitor={() => handleSelectPage("live-monitor")}
              onOpenDpiInspection={() => handleSelectPage("dpi-inspection")}
              onOpenThreatDetection={() => handleSelectPage("threat-detection")}
              onInvestigateAlert={handleInvestigateAlert}
            />
          ) : activePage === "live-monitor" ? (
            <LiveMonitorPage />
          ) : activePage === "dpi-inspection" ? (
            <DpiInspectionPage
              backendStatus={status}
              onOpenLiveMonitor={() => handleSelectPage("live-monitor")}
              onRetryConnection={checkHealth}
            />
          ) : activePage === "threat-detection" ? (
            <ThreatDetectionPage
              backendStatus={status}
              captureActive={shellTelemetry.captureActive}
              initialSelectedAlertId={investigateAlertId}
              onClearInitialAlert={() => setInvestigateAlertId(null)}
              onOpenLiveMonitor={() => handleSelectPage("live-monitor")}
              onRetryConnection={checkHealth}
            />
          ) : (
            <ModulePage
              pageId={activePage}
              onBackToOverview={() => handleSelectPage("overview")}
            />
          )}
        </div>
      </div>
    </div>
  );
}
