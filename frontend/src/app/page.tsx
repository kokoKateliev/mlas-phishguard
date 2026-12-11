import { GuardScene } from "@/components/GuardScene";
import { Scanner } from "@/components/Scanner";

export default function ScannerPage() {
  return (
    <>
      <GuardScene />
      <section id="check-link" className="editorial-section">
        <h2>Check a link</h2>
        <p className="section-intro">PhishGuard looks for signs of phishing in a web address. Paste a link to see how each model rates it, without opening the page.</p>
        <Scanner />
      </section>
    </>
  );
}
