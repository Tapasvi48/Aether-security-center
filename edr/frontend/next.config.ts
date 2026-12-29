import type { NextConfig } from "next";

const isDev = process.env.NODE_ENV === "development";
const API = process.env.API_ORIGIN || "http://127.0.0.1:8765";

// Base path (Aether Security Center gateway: the console lives under /edr on the one shared port). Build-time:
// EDR_BASE_PATH, default "/edr"; "" or "/" builds a console served at the root. The server (app/main.py) must run with
// the same EDR_BASE_PATH; it also answers without the prefix (direct port access).
const raw = (process.env.EDR_BASE_PATH ?? "/edr").trim();
const basePath = raw === "" || raw === "/" ? "" : "/" + raw.replace(/^\/+|\/+$/g, "");
if (basePath && !/^\/[A-Za-z0-9._~-]+(\/[A-Za-z0-9._~-]+)*$/.test(basePath)) throw new Error(`EDR_BASE_PATH: not a plain path: ${raw}`);

const common: NextConfig = {
  basePath,
  env: { NEXT_PUBLIC_BASE_PATH: basePath },
};

// Production: static export (frontend/out) served by FastAPI on one port.
// Development: `npm run dev` on :3000 proxies <basePath>/api to the FastAPI backend.
const nextConfig: NextConfig = isDev
  ? {
      ...common,
      async rewrites() {
        return [{ source: "/api/:path*", destination: `${API}/api/:path*` }];
      },
    }
  : {
      ...common,
      output: "export",
      trailingSlash: true,
      images: { unoptimized: true },
      typescript: { ignoreBuildErrors: true },
    };

export default nextConfig;
