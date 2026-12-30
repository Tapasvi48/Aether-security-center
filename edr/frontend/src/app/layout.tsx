import type { Metadata } from "next";
import "./globals.css";
import { Providers } from "@/components/providers";
import { Shell } from "@/components/shell";
import { STORAGE_MIGRATE_SCRIPT, withBase } from "@/lib/base";

export const metadata: Metadata = {
  title: "Aether Security Center",
  description: "Aether Security Center: EDR fleet, asset inventory, coverage and vulnerabilities",
  icons: { icon: withBase("/favicon.svg") },
};

// namespaced storage keys ("edr:"): copy the old keys once, then apply the theme before the first paint
const themeScript = STORAGE_MIGRATE_SCRIPT;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body className="font-sans antialiased">
        <Providers>
          <Shell>{children}</Shell>
        </Providers>
      </body>
    </html>
  );
}
