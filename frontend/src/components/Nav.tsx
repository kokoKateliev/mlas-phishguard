"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

export function Nav() {
  const pathname = usePathname();
  const link = (href: string, label: string) => <Link href={href} aria-current={pathname === href ? "page" : undefined}>{label}</Link>;

  return (
    <nav className="site-nav" aria-label="Main">
      {link("/", "Scanner")}
      {link("/inbox", "Inbox")}
      <details key={pathname} className="nav-more">
        <summary className={pathname === "/analytics" || pathname === "/lab" ? "more-active" : undefined}>More</summary>
        <div>{link("/analytics", "Analytics")}{link("/lab", "Offline Lab")}</div>
      </details>
    </nav>
  );
}
