"use client";

import { useState } from "react";

function Knight() {
  return (
    <svg viewBox="0 0 170 150" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round">
      <path d="M92 37C92 16 117 8 139 19c-14 0-19 10-31 13" fill="currentColor" />
      <path d="M67 39c5-12 21-16 32-9 12 8 16 27 9 44H70L59 63z" fill="var(--paper)" />
      <path d="M67 44h36M60 62l35-5v12H68m6-8v6m9-7v6M92 34l9 7" />
      <path d="M106 78c19 7 22 22 27 45l-25-10-12-30" fill="var(--paper)" />
      <path d="M75 73h27l9 27-16 13-27-13zM84 108l-7 21H61m41-21 7 21h16" fill="var(--paper)" />
      <path d="M74 81l-14 11-13-8M47 85 25 58 11 48l6 17 26 24m-4 4 14-13" />
      <path d="M63 80q14 6 29 0v19q-4 14-15 20-11-7-14-20z" fill="var(--paper)" />
      <path d="m71 98 5 5 9-11M64 135l-17 1m78-4 18 2m-5-53h17m-14 7h20" />
    </svg>
  );
}

function Bug() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round">
      <circle cx="12" cy="12" r="5.5" />
      <path d="M12 3v3m0 12v3M3 12h3m12 0h3M5.5 5.5l2 2m9 9 2 2m0-13-2 2m-9 9-2 2" />
      <path d="M10 11h.01m4 2h.01" strokeWidth="2.5" />
    </svg>
  );
}

export function GuardScene({ inbox = false }: { inbox?: boolean }) {
  const [paused, setPaused] = useState(false);
  return (
    <section className={inbox ? "guard-hero inbox-hero" : "guard-hero"} data-paused={paused}>
      <div className="hero-heading">
        <p className="hero-kicker">{inbox ? "PhishGuard Inbox" : "PhishGuard Scanner"}</p>
        <h1>{inbox ? "Keep watch over your inbox." : "Think before you click."}</h1>
      </div>
      <div className={inbox ? "scene mail-scene" : "scene url-scene"} aria-hidden="true">
        {inbox ? (
          <>
            <span className="mail-piece mail-gmail"><span className="envelope" />Gmail</span>
            <span className="mail-piece mail-outlook"><span className="envelope" />Outlook</span>
            <span className="mail-threat"><Bug /></span>
            <span className="scene-guard"><Knight /></span>
          </>
        ) : (
          <>
            <div className="url-prop">
              <span className="typed-head">https://exampl</span>
              <span className="typed-letter">e</span>
              <span className="typed-bug"><Bug /></span>
              <span className="typed-tail">.invalid/login</span>
              <span className="typed-caret" />
            </div>
            <span className="scene-guard"><Knight /></span>
            <span className="scene-verdict">You’re protected with PhishGuard.</span>
          </>
        )}
      </div>
      <div className="hero-controls">
        <a href={inbox ? "#mailbox" : "#check-link"}>{inbox ? "Set up your inbox" : "Check a link"} <span aria-hidden="true">↓</span></a>
        <button type="button" className="motion-toggle" onClick={() => setPaused(!paused)}>{paused ? "Play animation" : "Pause animation"}</button>
      </div>
    </section>
  );
}
