import Link from "next/link";
import { GuardScene } from "@/components/GuardScene";
import { GuardPanel } from "@/components/GuardPanel";
import { Inbox } from "@/components/Inbox";

export const metadata = { title: "Inbox · PhishGuard" };

export default function InboxPage() {
  return (
    <>
      <GuardScene inbox />
      <section id="mailbox" className="editorial-section inbox-page" aria-labelledby="mailbox-heading">
        <h2 id="mailbox-heading">Your mailbox</h2>
        <p className="section-intro">Connect your email to check for suspicious links. You can check existing messages or have PhishGuard watch for new ones. To get desktop alerts for new mail, add the <Link href="/extension" className="underline underline-offset-4">Chrome extension</Link>.</p>
        <GuardPanel inline />
        <section className="inbox-page-tools" aria-labelledby="inbox-tools-heading">
          <h3 id="inbox-tools-heading">Email files and saved labels</h3>
          <p className="text-sm text-slate-400">Scan exported emails, manage your labels, or review the domains you trust.</p>
          <Inbox />
        </section>
      </section>
    </>
  );
}
