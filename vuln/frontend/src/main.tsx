// First: namespace this console's localStorage / sessionStorage keys ("vuln:"), before any module reads them.
import "./storageNamespace";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
// Self-hosted fonts: no request leaves the console's own origin (docs/offline-vm.md).
import "./assets/fonts/fonts.css";

/**
 * Two front ends live in this folder:
 *  - the console (src/app): the redesigned UI, runs on in-browser demo data. Default.
 *  - the classic app (src/App.tsx): wired to the FastAPI backend. Build with VITE_CLASSIC=1.
 */
const root = createRoot(document.getElementById("root")!);

if (import.meta.env.VITE_CLASSIC === "1") {
  void import("./classic").then(({ renderClassic }) => renderClassic(root));
} else {
  void import("./app/App").then(({ ConsoleApp }) =>
    root.render(
      <StrictMode>
        <ConsoleApp />
      </StrictMode>
    )
  );
}
