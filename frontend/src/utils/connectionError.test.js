import assert from "node:assert/strict";
import test from "node:test";
import { BackendConnectionError, isBackendConnectionError } from "../services/api.js";

test("isBackendConnectionError identifies network failures and request timeouts consistently", () => {
  assert.equal(
    isBackendConnectionError(new BackendConnectionError("Unable to reach backend at http://127.0.0.1:8000.")),
    true
  );
  assert.equal(
    isBackendConnectionError(
      new BackendConnectionError("Request timed out (http://127.0.0.1:8000/api/threats/summary).", {
        isTimeout: true,
      })
    ),
    true
  );
  assert.equal(
    isBackendConnectionError(new Error("Request timed out (http://127.0.0.1:8000/api/health).")),
    true
  );
  assert.equal(
    isBackendConnectionError(new Error("Unable to reach backend at http://127.0.0.1:8000")),
    true
  );
});

test("isBackendConnectionError does not misclassify HTTP validation or 500 errors", () => {
  assert.equal(isBackendConnectionError(new Error("Invalid alert status 'open'.")), false);
  assert.equal(isBackendConnectionError(new Error("HTTP 500 Internal Server Error")), false);
  assert.equal(isBackendConnectionError(null), false);
});
