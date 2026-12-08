import { useEffect, useMemo, useState, type FormEvent } from "react";
import { apiRequest } from "../lib/apiClient";
import { maskSensitiveData } from "../lib/maskPii";
import type { AuthUser } from "../types/scam";

interface ReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  initialText: string;
  user: AuthUser | null;
  onRequireAuth: () => void;
}

const SCAM_CATEGORIES = [
  "Bank KYC Phishing",
  "UPI Collect / Refund Fraud",
  "Fake Delivery Fee Scam",
  "Investment & Trading Scam",
  "Digital Arrest / Authority Impersonation",
  "Other Suspicious Message",
];

export function ReportModal({
  isOpen,
  onClose,
  initialText,
  user,
  onRequireAuth,
}: ReportModalProps) {
  const [text, setText] = useState(initialText);
  const [scamType, setScamType] = useState(SCAM_CATEGORIES[0]);
  const [consent, setConsent] = useState(false);
  const [challengeSeed, setChallengeSeed] = useState(() => ({
    a: 3 + Math.floor(Math.random() * 6),
    b: 2 + Math.floor(Math.random() * 5),
  }));
  const [challengeInput, setChallengeInput] = useState("");
  const [status, setStatus] = useState<{ text: string; isError: boolean } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (isOpen) {
      setText(initialText);
      setStatus(null);
      setChallengeInput("");
      setChallengeSeed({
        a: 3 + Math.floor(Math.random() * 6),
        b: 2 + Math.floor(Math.random() * 5),
      });
    }
  }, [isOpen, initialText]);

  const maskedPreview = useMemo(() => maskSensitiveData(text).maskedText, [text]);

  if (!isOpen) return null;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!user) {
      onRequireAuth();
      return;
    }

    setBusy(true);
    setStatus(null);

    const res = await apiRequest<{ message: string }>("/api/reports", {
      method: "POST",
      body: {
        text: maskedPreview,
        scamType,
        consent,
        challengeAnswer: Number(challengeInput),
        challengeExpected: challengeSeed.a + challengeSeed.b,
      },
    });

    if (res.ok) {
      setStatus({ text: res.data.message, isError: false });
      setText("");
      setConsent(false);
      setChallengeInput("");
    } else {
      setStatus({ text: res.data.error || "Unable to submit report.", isError: true });
    }
    setBusy(false);
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-light-on-surface/40 backdrop-blur-xs p-0 sm:p-gutter-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="report-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-t-lg sm:rounded bg-light-surface-container-lowest border border-light-outline-variant flex flex-col">
        <div className="flex items-center justify-between gap-gutter-md p-gutter-md border-b border-light-outline-variant/60">
          <div>
            <h2 id="report-modal-title" className="font-display text-headline-md text-light-on-surface">
              Report a scam
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Reports are reviewed by a moderator before updating community counts.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close report dialog"
            className="min-w-[44px] min-h-[44px] inline-flex items-center justify-center rounded text-light-on-surface-variant hover:bg-light-surface-container"
          >
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              close
            </span>
          </button>
        </div>

        <div className="flex flex-col gap-gutter-md p-gutter-md">
          {!user ? (
            <div className="flex flex-col gap-gutter-sm p-gutter-md rounded border border-light-outline-variant/60 bg-light-surface-container-low">
              <p className="font-body text-body-md text-light-on-surface">
                Please sign in to submit a community scam report (helps prevent spam and false accusations).
              </p>
              <button
                type="button"
                onClick={onRequireAuth}
                className="min-h-[44px] px-4 py-2.5 rounded bg-light-primary text-light-on-primary font-label text-label-md hover:bg-light-primary-container"
              >
                Sign in or create account
              </button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="flex flex-col gap-gutter-sm">
              <div className="flex flex-col gap-1">
                <label className="font-label text-label-sm text-light-on-surface">
                  Scam category
                </label>
                <select
                  value={scamType}
                  onChange={(e) => setScamType(e.target.value)}
                  className="w-full rounded border border-light-outline-variant bg-light-surface-container-lowest px-3 py-2 font-body text-body-md focus:border-light-primary focus:outline-none"
                >
                  {SCAM_CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex flex-col gap-1">
                <label className="font-label text-label-sm text-light-on-surface">
                  Message, link, or UPI ID (OTPs &amp; numbers will be masked)
                </label>
                <textarea
                  rows={4}
                  required
                  minLength={8}
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                  className="w-full rounded border border-light-outline-variant bg-light-surface-container-lowest px-3 py-2 font-body text-body-md focus:border-light-primary focus:outline-none"
                />
              </div>

              {text.trim().length > 0 && (
                <div className="flex flex-col gap-1 p-2.5 rounded bg-light-surface-container-low border border-light-outline-variant/50">
                  <span className="font-label text-label-sm text-light-on-surface-variant">
                    Masked preview stored after consent:
                  </span>
                  <p className="font-mono text-body-sm text-light-on-surface break-words">
                    {maskedPreview}
                  </p>
                </div>
              )}

              <div className="flex flex-col gap-1">
                <label className="font-label text-label-sm text-light-on-surface">
                  Human check: What is {challengeSeed.a} + {challengeSeed.b}?
                </label>
                <input
                  type="number"
                  required
                  value={challengeInput}
                  onChange={(e) => setChallengeInput(e.target.value)}
                  className="w-32 rounded border border-light-outline-variant bg-light-surface-container-lowest px-3 py-2 font-mono text-body-md focus:border-light-primary focus:outline-none"
                />
              </div>

              <label className="flex items-start gap-2 font-body text-body-sm text-light-on-surface-variant cursor-pointer">
                <input
                  type="checkbox"
                  checked={consent}
                  onChange={(e) => setConsent(e.target.checked)}
                  className="mt-1 rounded border-light-outline-variant text-light-primary"
                />
                <span>
                  I consent to storing this masked text for moderator review (retained up to 180 days; never shows full personal numbers).
                </span>
              </label>

              <button
                type="submit"
                disabled={busy}
                className="w-full min-h-[44px] mt-1 px-4 py-2.5 rounded bg-light-primary text-light-on-primary font-label text-label-lg hover:bg-light-primary-container disabled:opacity-60"
              >
                {busy ? "Submitting..." : "Submit for review"}
              </button>
            </form>
          )}

          {status && (
            <p
              className={`font-body text-body-sm ${
                status.isError ? "text-light-error" : "text-light-primary"
              }`}
            >
              {status.text}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
