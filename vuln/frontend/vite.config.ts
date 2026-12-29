import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

/**
 * The path the console is served under (one-port gateway: http://<vm>:8080/vuln/). VITE_BASE_PATH, default "/vuln/";
 * "/" builds it for the root, as before the gateway. vuln/Dockerfile passes its build arg VULN_BASE_PATH here, and
 * the backend's VULN_BASE_PATH (app/base_path.py) must match. The dev server uses it too: http://localhost:5173/vuln/.
 */
function basePath(): string {
  const raw = (process.env.VITE_BASE_PATH ?? "/vuln/").trim().replace(/^\/+|\/+$/g, "");
  return raw ? `/${raw}/` : "/";
}

export default defineConfig({
  base: basePath(),
  plugins: [react()],
  server: {
    host: true,
    port: 5173,
    watch: {
      usePolling: true,
      interval: 300,
    },
  },
});
