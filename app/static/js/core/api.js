/**
 * api.js - the ONLY place the frontend talks to the backend.
 *
 * Every page calls `api("/api/...", { method, body })` instead of using fetch() directly.
 * That guarantees every request:
 *   - sends and receives JSON,
 *   - carries the CSRF token header on POST/PUT/PATCH/DELETE (see app/security/csrf.py),
 *   - turns server errors into one readable message.
 */

export class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

export function getCookie(name) {
  const match = document.cookie.split("; ").find((part) => part.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.split("=").slice(1).join("=")) : "";
}

export async function api(path, { method = "GET", body, raw, background = false } = {}) {
  const headers = { Accept: "application/json" };
  // Automatic refreshes (live dashboards) are not "activity": they must not keep an idle session alive.
  if (background) headers["X-CG-Background"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  // `raw` sends a file exactly as it is (used to upload a backup file).
  if (raw !== undefined) headers["Content-Type"] = "application/octet-stream";
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) headers["X-CSRF-Token"] = getCookie("cg_csrf");

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: raw !== undefined ? raw : body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError("Cannot reach the CyberGuard server. Is it running?", 0, null);
  }

  let data = null;
  try {
    data = await response.json();
  } catch {
    /* some responses have no body */
  }

  if (!response.ok) {
    // A logged-in page whose session expired: send the user to the login page.
    if (response.status === 401 && !path.startsWith("/api/auth/")) {
      window.location.href = "/login";
    }
    // An administrator switched on maintenance mode: reload to show the maintenance page.
    if (response.status === 503 && data && data.maintenance) {
      window.location.reload();
    }
    const message = (data && data.detail) || `Request failed (${response.status}).`;
    throw new ApiError(message, response.status, data);
  }
  return data;
}
