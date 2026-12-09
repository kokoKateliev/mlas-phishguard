import { Inbox } from "@/components/Inbox";

export const metadata = { title: "Inbox · PhishGuard" };

export default function InboxPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Inbox scan</h1>
        <p className="mt-1 text-sm text-slate-400">
          Upload emails saved as .eml files. PhishGuard pulls out every link and scores it with the chosen model. Emails are read in memory only:
          they are not stored, and no link is opened.
        </p>
      </div>
      <Inbox />
    </div>
  );
}
