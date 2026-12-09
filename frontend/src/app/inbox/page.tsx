import { Inbox } from "@/components/Inbox";

export const metadata = { title: "Inbox · PhishGuard" };

export default function InboxPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Inbox scan</h1>
        <p className="mt-1 text-sm text-slate-400">
          Connect your mailbox to scan all of your emails or to be alerted when a new one has a phishing link, or upload single emails as .eml
          files. PhishGuard pulls out every link and scores it as text with the chosen model. No link is ever opened.
        </p>
      </div>
      <Inbox />
    </div>
  );
}
