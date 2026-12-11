import { GuardScene } from "@/components/GuardScene";
import { Inbox } from "@/components/Inbox";

export const metadata = { title: "Inbox · PhishGuard" };

export default function InboxPage() {
  return (
    <>
      <GuardScene inbox />
      <section id="mailbox" className="editorial-section">
        <h2>Connect your mailbox</h2>
        <p className="section-intro">Scan your email for suspicious links, review what was flagged, and save your own labels. Mailbox access is read-only.</p>
        <Inbox />
      </section>
    </>
  );
}
