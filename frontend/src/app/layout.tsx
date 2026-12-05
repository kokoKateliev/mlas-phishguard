import type { Metadata } from "next";
import { Nav } from "@/components/Nav";
import "./globals.css";

export const metadata: Metadata = {
  title: "PhishGuard",
  description: "Lexical phishing URL scanner with model analytics and an offline robustness lab.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col">
        <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:m-2 focus:rounded focus:bg-cyan-500 focus:px-3 focus:py-1 focus:text-slate-950">
          Skip to content
        </a>
        <header className="border-b border-slate-800 bg-slate-900/80">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3">
            <span className="text-lg font-semibold tracking-tight">
              <span aria-hidden="true" className="mr-1 text-cyan-400">◆</span>PhishGuard
            </span>
            <Nav />
          </div>
        </header>
        <main id="main" className="mx-auto w-full max-w-6xl flex-1 px-4 py-8">
          {children}
        </main>
        <footer className="border-t border-slate-800 px-4 py-4 text-center text-xs text-slate-400">
          Academic project. URLs are analysed as text only: never opened, resolved or followed.
        </footer>
      </body>
    </html>
  );
}
