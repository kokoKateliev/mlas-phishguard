import type { Metadata } from "next";
import Link from "next/link";
import { GuardHelmet } from "@/components/GuardHelmet";
import { FloatingGuard } from "@/components/GuardPanel";
import { Nav } from "@/components/Nav";
import "./globals.css";

export const metadata: Metadata = {
  title: "PhishGuard",
  description: "Check web addresses and email links for signs of phishing.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col">
        <a href="#main" className="skip-link">Skip to content</a>
        <header className="site-header">
          <div className="site-bar">
            <Link href="/" className="wordmark"><GuardHelmet />PhishGuard</Link>
            <Nav />
          </div>
        </header>
        <main id="main" className="mx-auto w-full max-w-6xl flex-1 px-4 sm:px-7">
          {children}
        </main>
        <footer className="site-footer">PhishGuard · An academic project</footer>
        <FloatingGuard />
      </body>
    </html>
  );
}
