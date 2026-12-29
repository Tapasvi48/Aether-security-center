/**
 * Where this console is served: "/vuln" behind the one-port gateway (http://<vm>:8080/vuln/), "" at the root.
 * Vite's `base` (vite.config.ts, VITE_BASE_PATH) decides it at build time; the API is on the same prefix
 * (/vuln/api/...), and the backend still answers without it (direct access on port 8080).
 */
export const APP_BASE: string = (() => {
  let b = "/";
  try { b = String((import.meta as { env?: Record<string, string | undefined> }).env?.BASE_URL ?? "/"); } catch { /* not built by Vite */ }
  // A relative build ("./") has no fixed prefix: the API is at the root of the page's origin, as before.
  if (!b.startsWith("/")) return "";
  return b.replace(/\/+$/, "");
})();
