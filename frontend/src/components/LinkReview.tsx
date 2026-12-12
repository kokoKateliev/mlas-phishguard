import { LabelButtons } from "@/components/Labels";
import { type Reason, Reasons } from "@/components/Reasons";

type ReviewableLink = {
  url: string;
  host?: string | null;
  anchor_text?: string | null;
  anchor_mismatch?: boolean;
  positive_score?: number | null;
  policy_note?: string | null;
  destination?: string | null;
  reasons?: Reason[] | null;
};


function hostOf(url: string) {
  try {
    return new URL(url).hostname || "Unknown host";
  } catch {
    return "Unknown host";
  }
}

export function LinkReview({ link, verdict, flagged = false, canLabel = true, warnings, note }: {
  link: ReviewableLink;
  warnings?: Reason[];
  note?: string | null;
  verdict: string;
  flagged?: boolean;
  canLabel?: boolean;
}) {
  return (
    <li className="link-review">
      <details>
        <summary>
          <strong>{link.host || hostOf(link.url)}</strong>
          <span className={flagged ? "text-red-200" : "text-slate-400"}>{verdict}</span>
          <span className="inspect-label">Inspect <span aria-hidden="true">⌄</span></span>
        </summary>
        <dl className="my-3 grid gap-2 text-sm">
          <div><dt>Link address</dt><dd className="break-all font-mono text-xs">{link.url}</dd></div>
          {link.anchor_text && <div><dt>Displayed text{link.anchor_mismatch ? " (different host)" : ""}</dt><dd className="break-words">{link.anchor_text}</dd></div>}
          {link.destination && <div><dt>Destination</dt><dd className="break-all font-mono text-xs">{link.destination}</dd></div>}
          {link.positive_score != null && <div><dt>Phishing score</dt><dd>{link.positive_score.toFixed(3)}</dd></div>}
        </dl>
        {link.policy_note && <p className="mb-3 text-sm text-slate-400">{link.policy_note}</p>}
        {flagged && <div className="mb-3"><Reasons reasons={link.reasons} warnings={warnings} note={note} /></div>}
        {canLabel && <LabelButtons url={link.url} />}
      </details>
    </li>
  );
}
