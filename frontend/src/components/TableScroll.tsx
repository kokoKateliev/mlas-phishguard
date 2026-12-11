import type { ReactNode } from "react";

export function TableScroll({ label, children, className = "" }: {
  label: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div role="region" aria-label={label} tabIndex={0} className={`relative min-w-0 max-w-full overflow-x-auto ${className}`}>
      {children}
    </div>
  );
}
