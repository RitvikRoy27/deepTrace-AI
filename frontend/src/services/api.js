const API_BASE_URL =
  import.meta.env?.VITE_API_BASE_URL?.replace(/\/+$/, "") ||
  "http://127.0.0.1:8000";

export const HEALTH_ENDPOINT = `${API_BASE_URL}/api/health`;
export const MONITOR_STREAM_ENDPOINT = `${API_BASE_URL}/api/monitor/stream`;

export class BackendConnectionError extends Error {
  constructor(message, { isTimeout = false } = {}) {
    super(message);
    this.name = "BackendConnectionError";
    this.isTimeout = Boolean(isTimeout);
  }
}

export function isBackendConnectionError(error) {
  if (!error) return false;
  if (error.name === "BackendConnectionError") return true;
  const msg = String(error.message || "").toLowerCase();
  return (
    msg.includes("unable to reach backend") ||
    msg.includes("request timed out")
  );
}

async function requestJson(url, options = {}, timeoutMs = 6000) {
  const controller = new AbortController();
  const timerId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...options,
      headers: {
        Accept: "application/json",
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...(options.headers || {}),
      },
      signal: controller.signal,
    });

    const data = await response.json().catch(() => null);
    if (!response.ok) {
      const detail =
        data?.detail || `HTTP ${response.status} ${response.statusText}`.trim();
      throw new Error(detail);
    }
    return data;
  } catch (error) {
    if (error.name === "AbortError") {
      throw new BackendConnectionError(`Request timed out (${url}).`, {
        isTimeout: true,
      });
    }
    if (error instanceof TypeError) {
      throw new BackendConnectionError(`Unable to reach backend at ${API_BASE_URL}.`);
    }
    throw error;
  } finally {
    clearTimeout(timerId);
  }
}

export async function fetchBackendHealth({ timeoutMs = 4000 } = {}) {
  const data = await requestJson(HEALTH_ENDPOINT, { method: "GET" }, timeoutMs);
  if (!data || typeof data.status !== "string") {
    throw new Error("Unexpected health payload received from backend.");
  }
  return data;
}

export async function fetchMonitorInterfaces() {
  return requestJson(`${API_BASE_URL}/api/monitor/interfaces`, {
    method: "GET",
  });
}

export async function fetchMonitorStatus() {
  return requestJson(`${API_BASE_URL}/api/monitor/status`, {
    method: "GET",
  });
}

export async function fetchMonitorStats() {
  return requestJson(`${API_BASE_URL}/api/monitor/stats`, {
    method: "GET",
  });
}

export async function fetchMonitorPackets({ limit = 150, protocol, ipVersion, search } = {}) {
  const params = new URLSearchParams({ limit: String(limit) });
  if (protocol && protocol !== "ALL") params.set("protocol", protocol);
  if (ipVersion === 4 || ipVersion === 6) params.set("ip_version", String(ipVersion));
  if (search && search.trim()) params.set("search", search.trim());
  return requestJson(`${API_BASE_URL}/api/monitor/packets?${params.toString()}`, {
    method: "GET",
  });
}

export async function startMonitor(interfaceId) {
  return requestJson(
    `${API_BASE_URL}/api/monitor/start`,
    {
      method: "POST",
      body: JSON.stringify({ interface: String(interfaceId) }),
    },
    10000
  );
}

export async function stopMonitor() {
  return requestJson(`${API_BASE_URL}/api/monitor/stop`, { method: "POST" }, 10000);
}

export async function fetchDpiSummary({ topN = 20 } = {}) {
  const clampedTopN = Math.min(100, Math.max(1, Number(topN) || 20));
  const params = new URLSearchParams({ top_n: String(clampedTopN) });
  return requestJson(`${API_BASE_URL}/api/dpi/summary?${params.toString()}`, {
    method: "GET",
  });
}

export async function fetchDpiFlows({
  limit = 100,
  app,
  protocol,
  ipVersion,
  inspectionSource,
  state,
  search,
} = {}) {
  const clampedLimit = Math.min(500, Math.max(1, Number(limit) || 100));
  const params = new URLSearchParams({ limit: String(clampedLimit) });
  if (app && app !== "ALL") params.set("app", app);
  if (protocol && protocol !== "ALL") params.set("protocol", protocol);
  if (ipVersion && ipVersion !== "ALL") params.set("ip_version", String(ipVersion));
  if (inspectionSource && inspectionSource !== "ALL") {
    params.set("inspection_source", inspectionSource);
  }
  if (state && state !== "ALL") params.set("state", state);
  if (search && search.trim()) params.set("search", search.trim());
  return requestJson(`${API_BASE_URL}/api/dpi/flows?${params.toString()}`, {
    method: "GET",
  });
}

export async function fetchDpiDomains({
  limit = 50,
  source = "all",
  app,
  search,
} = {}) {
  const clampedLimit = Math.min(300, Math.max(1, Number(limit) || 50));
  const params = new URLSearchParams({ limit: String(clampedLimit) });
  if (source && source !== "all") params.set("source", source);
  if (app && app !== "ALL") params.set("app", app);
  if (search && search.trim()) params.set("search", search.trim());
  return requestJson(`${API_BASE_URL}/api/dpi/domains?${params.toString()}`, {
    method: "GET",
  });
}

export async function fetchDpiProtocols({
  limit = 50,
  kind = "all",
  search,
} = {}) {
  const clampedLimit = Math.min(200, Math.max(1, Number(limit) || 50));
  const params = new URLSearchParams({ limit: String(clampedLimit) });
  if (kind && kind !== "all") params.set("kind", kind);
  if (search && search.trim()) params.set("search", search.trim());
  return requestJson(`${API_BASE_URL}/api/dpi/protocols?${params.toString()}`, {
    method: "GET",
  });
}

export async function fetchThreatSummary() {
  return requestJson(`${API_BASE_URL}/api/threats/summary`, {
    method: "GET",
  });
}

export async function fetchThreatAlerts({
  limit = 100,
  status = "all",
  severity = "ALL",
  category = "ALL",
  search,
} = {}) {
  const clampedLimit = Math.min(200, Math.max(1, Number(limit) || 100));
  const params = new URLSearchParams({ limit: String(clampedLimit) });
  if (status && status !== "all") params.set("status", status);
  if (severity && severity !== "ALL") params.set("severity", severity);
  if (category && category !== "ALL") params.set("category", category);
  if (search && search.trim()) params.set("search", search.trim());
  return requestJson(`${API_BASE_URL}/api/threats/alerts?${params.toString()}`, {
    method: "GET",
  });
}

export async function fetchThreatRules() {
  return requestJson(`${API_BASE_URL}/api/threats/rules`, {
    method: "GET",
  });
}

export async function fetchThreatInvestigation(alertId) {
  return requestJson(
    `${API_BASE_URL}/api/threats/alerts/${encodeURIComponent(alertId)}/investigation`,
    { method: "GET" }
  );
}

export async function fetchThreatAlertFlows(alertId, { limit = 100 } = {}) {
  const clamped = Math.min(150, Math.max(1, Number(limit) || 100));
  const params = new URLSearchParams({ limit: String(clamped) });
  return requestJson(
    `${API_BASE_URL}/api/threats/alerts/${encodeURIComponent(alertId)}/flows?${params.toString()}`,
    { method: "GET" }
  );
}

export async function fetchThreatAlertTimeline(alertId, { limit = 200 } = {}) {
  const clamped = Math.min(250, Math.max(1, Number(limit) || 200));
  const params = new URLSearchParams({ limit: String(clamped) });
  return requestJson(
    `${API_BASE_URL}/api/threats/alerts/${encodeURIComponent(alertId)}/timeline?${params.toString()}`,
    { method: "GET" }
  );
}

export async function updateThreatAlertDisposition(alertId, disposition) {
  return requestJson(
    `${API_BASE_URL}/api/threats/alerts/${encodeURIComponent(alertId)}/disposition`,
    {
      method: "PUT",
      body: JSON.stringify({ disposition }),
    }
  );
}

export async function addThreatAlertNote(alertId, text) {
  return requestJson(
    `${API_BASE_URL}/api/threats/alerts/${encodeURIComponent(alertId)}/notes`,
    {
      method: "POST",
      body: JSON.stringify({ text }),
    }
  );
}

export async function downloadThreatAlertExport(alertId, format = "json") {
  const normFmt = String(format || "json").toLowerCase();
  const url = `${API_BASE_URL}/api/threats/alerts/${encodeURIComponent(alertId)}/export?format=${encodeURIComponent(normFmt)}`;
  const controller = new AbortController();
  const timerId = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch(url, {
      method: "GET",
      signal: controller.signal,
    });
    if (!response.ok) {
      const errJson = await response.json().catch(() => null);
      throw new Error(
        errJson?.detail || `Export failed (HTTP ${response.status}).`
      );
    }
    const blob = await response.blob();
    const filename = `deeptrace-alert-${alertId}.${normFmt}`;
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1500);
    return filename;
  } catch (error) {
    if (error.name === "AbortError") {
      throw new BackendConnectionError(`Export request timed out (${url}).`, {
        isTimeout: true,
      });
    }
    if (error instanceof TypeError) {
      throw new BackendConnectionError(`Unable to reach backend at ${API_BASE_URL}.`);
    }
    throw error;
  } finally {
    clearTimeout(timerId);
  }
}
