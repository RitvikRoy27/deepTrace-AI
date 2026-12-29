const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.replace(/\/+$/, "") ||
  "http://127.0.0.1:8000";

export const HEALTH_ENDPOINT = `${API_BASE_URL}/api/health`;

export async function fetchBackendHealth({ timeoutMs = 4000 } = {}) {
  const controller = new AbortController();
  const timerId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(HEALTH_ENDPOINT, {
      method: "GET",
      headers: {
        Accept: "application/json",
      },
      signal: controller.signal,
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status} ${response.statusText}`.trim());
    }

    const data = await response.json();
    if (!data || typeof data.status !== "string") {
      throw new Error("Unexpected health payload received from backend.");
    }

    return data;
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error("Health check timed out after 4 seconds.");
    }
    if (error instanceof TypeError) {
      throw new Error(`Unable to reach backend at ${HEALTH_ENDPOINT}`);
    }
    throw error;
  } finally {
    clearTimeout(timerId);
  }
}
