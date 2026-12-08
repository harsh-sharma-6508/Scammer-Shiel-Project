import { useEffect, useState } from "react";
import type { TranslationPack } from "../lib/i18n";

interface UrgentGuideModalProps {
  isOpen: boolean;
  onClose: () => void;
  copy: TranslationPack["urgentGuide"];
}

export function UrgentGuideModal({ isOpen, onClose, copy }: UrgentGuideModalProps) {
  const [copied1930, setCopied1930] = useState(false);
  const [copiedDraft, setCopiedDraft] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  async function handleCopy1930() {
    try {
      await navigator.clipboard.writeText("1930");
      setCopied1930(true);
      window.setTimeout(() => setCopied1930(false), 2000);
    } catch {
      setCopied1930(false);
    }
  }

  async function handleCopyDraft() {
    try {
      await navigator.clipboard.writeText(copy.draftTemplate);
      setCopiedDraft(true);
      window.setTimeout(() => setCopiedDraft(false), 2000);
    } catch {
      setCopiedDraft(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-light-on-surface/40 backdrop-blur-xs p-0 sm:p-gutter-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="urgent-guide-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-t-lg sm:rounded bg-light-surface-container-lowest border border-light-outline-variant flex flex-col">
        {/* Top Bar */}
        <div className="flex items-start justify-between gap-gutter-md p-gutter-md border-b border-light-outline-variant/60 bg-light-error-container/50">
          <div className="flex items-start gap-gutter-sm">
            <span
              className="material-symbols-outlined filled text-headline-lg text-light-error shrink-0 mt-0.5"
              aria-hidden="true"
            >
              emergency
            </span>
            <div className="flex flex-col gap-gutter-xs">
              <h2
                id="urgent-guide-title"
                className="font-display text-headline-md text-light-on-surface text-balance"
              >
                {copy.title}
              </h2>
              <p className="font-body text-body-sm text-light-on-surface-variant text-pretty">
                {copy.subtitle}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label={copy.closeLabel}
            className="min-w-[44px] min-h-[44px] -mr-2 -mt-1 inline-flex items-center justify-center rounded text-light-on-surface-variant hover:bg-light-surface-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change"
          >
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              close
            </span>
          </button>
        </div>

        {/* Body */}
        <div className="flex flex-col gap-gutter-md p-gutter-md">
          {/* Primary Helpline Card */}
          <div className="flex flex-col gap-gutter-sm p-gutter-md rounded border border-light-error/30 bg-light-error-container/35">
            <div className="flex items-center justify-between gap-gutter-sm">
              <span className="font-label text-label-md text-light-on-surface">
                {copy.callLabel}
              </span>
              <span className="font-mono text-headline-md text-light-error tabular-nums">
                1930
              </span>
            </div>

            <div className="flex items-center gap-gutter-sm">
              <a
                href="tel:1930"
                className="flex-1 min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded bg-light-error text-light-on-error font-label text-label-md hover:opacity-95 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-error focus-visible:ring-offset-2 transition-opacity duration-state-change ease-state-change"
              >
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  call
                </span>
                <span className="whitespace-nowrap">{copy.callAction}</span>
              </a>

              <button
                type="button"
                onClick={handleCopy1930}
                className="min-h-[44px] inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded bg-light-surface-container-lowest border border-light-outline-variant text-light-on-surface font-label text-label-md hover:bg-light-surface-container-low focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change"
              >
                <span className="material-symbols-outlined text-body-md text-light-primary" aria-hidden="true">
                  {copied1930 ? "check" : "content_copy"}
                </span>
                <span className="whitespace-nowrap">
                  {copied1930 ? copy.copied : copy.copyNumber}
                </span>
              </button>
            </div>

            <div className="flex items-center justify-between gap-gutter-sm pt-gutter-xs border-t border-light-outline-variant/40">
              <span className="font-body text-body-sm text-light-on-surface-variant">
                {copy.portalLabel}
              </span>
              <a
                href="https://cybercrime.gov.in"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-label text-label-md text-light-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded whitespace-nowrap"
              >
                <span>{copy.portalAction}</span>
                <span className="material-symbols-outlined text-body-sm" aria-hidden="true">
                  open_in_new
                </span>
              </a>
            </div>

            <div className="flex items-center justify-between gap-gutter-sm pt-gutter-xs border-t border-light-outline-variant/40">
              <span className="font-body text-body-sm text-light-on-surface-variant">
                {copy.chakshuLabel}
              </span>
              <a
                href="https://sancharsaathi.gov.in/sfc/"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-label text-label-md text-light-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded whitespace-nowrap"
              >
                <span>{copy.chakshuAction}</span>
                <span className="material-symbols-outlined text-body-sm" aria-hidden="true">
                  open_in_new
                </span>
              </a>
            </div>
          </div>

          {/* 4 Immediate Steps */}
          <div className="flex flex-col gap-gutter-sm">
            <h3 className="font-label text-label-md text-light-on-surface">
              {copy.stepsTitle}
            </h3>
            <div className="flex flex-col divide-y divide-light-outline-variant/50 border border-light-outline-variant/60 rounded bg-light-surface-container-low/50">
              {copy.steps.map((step, idx) => (
                <div key={idx} className="flex flex-col gap-gutter-xs p-gutter-md">
                  <span className="font-label text-label-md text-light-on-surface">
                    {step.title}
                  </span>
                  <p className="font-body text-body-sm text-light-on-surface-variant text-pretty">
                    {step.detail}
                  </p>
                </div>
              ))}
            </div>
          </div>

          {/* Copyable Complaint Draft */}
          <div className="flex flex-col gap-gutter-sm">
            <div className="flex items-center justify-between gap-gutter-sm">
              <h3 className="font-label text-label-md text-light-on-surface">
                {copy.draftTitle}
              </h3>
              <button
                type="button"
                onClick={handleCopyDraft}
                className="min-h-[36px] inline-flex items-center gap-1.5 px-3 py-1 rounded bg-light-surface-container-low border border-light-outline-variant text-light-on-surface font-label text-label-sm hover:bg-light-surface-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary"
              >
                <span className="material-symbols-outlined text-body-sm text-light-primary" aria-hidden="true">
                  {copiedDraft ? "check" : "content_copy"}
                </span>
                <span>{copiedDraft ? copy.copied : copy.draftCopyAction}</span>
              </button>
            </div>
            <pre className="whitespace-pre-wrap font-mono text-body-sm bg-light-surface-container-low border border-light-outline-variant/60 rounded p-gutter-sm text-light-on-surface-variant">
              {copy.draftTemplate}
            </pre>
          </div>

          {/* Evidence Checklist */}
          <div className="flex flex-col gap-gutter-sm pt-gutter-xs">
            <h3 className="font-label text-label-md text-light-on-surface">
              {copy.checklistTitle}
            </h3>
            <ul className="flex flex-col gap-1.5">
              {copy.checklist.map((item, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-gutter-sm font-body text-body-sm text-light-on-surface-variant"
                >
                  <span
                    className="material-symbols-outlined text-title-md text-light-primary shrink-0"
                    aria-hidden="true"
                  >
                    check_circle
                  </span>
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="w-full min-h-[44px] inline-flex items-center justify-center px-4 py-2.5 rounded bg-light-primary text-light-on-primary font-label text-label-lg hover:bg-light-primary-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change"
          >
            {copy.closeLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
