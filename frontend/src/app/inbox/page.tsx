import { GuardScene } from "@/components/GuardScene";
import { OpenGuardButton } from "@/components/GuardPanel";
import { Inbox } from "@/components/Inbox";

export const metadata = { title: "Inbox · PhishGuard" };

export default function InboxPage() {
  return (
    <>
      <GuardScene inbox />
      <section id="mailbox" className="editorial-section">
        <h2>Connect your mailbox</h2>
        <p className="section-intro">Open the Guard to connect your account, turn on automatic checks, and review suspicious links. You can also upload individual emails here.</p>
        <div className="mb-6"><OpenGuardButton /></div>
        <Inbox />
      </section>
    </>
  );
}
