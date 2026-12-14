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
      {link("/extension", "Extension")}
    </nav>
  );
}
