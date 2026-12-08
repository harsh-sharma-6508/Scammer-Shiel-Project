import { useState, type ReactNode } from "react";
import { apiRequest } from "../lib/apiClient";
import type { TranslationPack } from "../lib/i18n";
import type { CheckResult, MaskingResult } from "../types/scam";

interface ResultCardProps {
  result: CheckResult;
  maskedText: string;
  masking: MaskingResult | null;
  copy: TranslationPack;
  onReset: () => void;
  onOpenUrgent: () => void;
  onOpenReport: () => void;
}

const RISK_STYLES = {
  high: {
    containerBg: "bg-light-error-container",
    containerText: "text-light-on-error-container",
    border: "border-light-error/30",
    icon: "gpp_bad",
  },
  medium: {
    containerBg: "bg-warning-container",
    containerText: "text-on-warning-container",
    border: "border-warning/30",
    icon: "warning",
  },
  low: {
    containerBg: "bg-light-secondary-container",
    containerText: "text-light-on-secondary-container",
    border: "border-light-primary/25",
    icon: "info",
  },
} as const;

/**
 * Safely highlights warning phrases using React text nodes — never dangerouslySetInnerHTML (XSS-safe).
 */
function renderHighlightedExcerpt(text: string, phrases: string[]): ReactNode {
  if (!phrases.length) return text;

  const escaped = phrases
    .filter((p) => p.trim().length > 1)
    .sort((a, b) => b.length - a.length)
    .map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));

  if (!escaped.length) return text;
  const regex = new RegExp(`(${escaped.join("|")})`, "gi");
  const parts = text.split(regex);

  return parts.map((part, idx) => {
    const isMatch = escaped.some((e) => new RegExp(`^${e}$`, "i").test(part));
    if (isMatch) {
      return (
        <mark
          key={idx}
          className="bg-warning-container text-on-warning-container px-1 rounded-sm font-medium"
        >
          {part}
        </mark>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

function drawShareCardPng(result: CheckResult, badgeText: string): Promise<Blob | null> {
  return new Promise((resolve) => {
    const canvas = document.createElement("canvas");
    canvas.width = 960;
    canvas.height = 540;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      resolve(null);
      return;
    }

    // Background
    ctx.fillStyle = "#F7FAF6";
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    // Header bar
    const headerColors = {
      high: { bg: "#FFDAD6", fg: "#93000A" },
      medium: { bg: "#FEF3C7", fg: "#78350F" },
      low: { bg: "#C6E7D5", fg: "#005139" },
    }[result.riskLevel];

    ctx.fillStyle = headerColors.bg;
    ctx.fillRect(0, 0, canvas.width, 130);

    ctx.fillStyle = headerColors.fg;
    ctx.font = "600 22px sans-serif";
    ctx.fillText(`ScamShield · ${badgeText} · ${result.scamType}`, 48, 52);

    ctx.font = "600 32px sans-serif";
    ctx.fillText(result.verdictTitle.slice(0, 52), 48, 98);

    // Summary & top reasons
    ctx.fillStyle = "#181D1A";
    ctx.font = "400 22px sans-serif";
    const words = result.summary.split(" ");
    let line = "";
    let y = 185;
    for (const word of words) {
      const test = `${line}${word} `;
      if (ctx.measureText(test).width > 860) {
        ctx.fillText(line.trim(), 48, y);
        line = `${word} `;
        y += 32;
      } else {
        line = test;
      }
    }
    if (line.trim()) {
      ctx.fillText(line.trim(), 48, y);
      y += 44;
    }

    ctx.fillStyle = "#005139";
    ctx.font = "600 20px sans-serif";
    for (const step of result.nextSteps.slice(0, 3)) {
      if (y > 440) break;
      ctx.fillText(`• ${step.slice(0, 74)}`, 48, y);
      y += 34;
    }

    // Footer
    ctx.fillStyle = "#3F4943";
    ctx.font = "500 18px sans-serif";
    ctx.fillText("Automated check can be wrong · Report fraud on 1930 or cybercrime.gov.in", 48, 495);

    canvas.toBlob((blob) => resolve(blob), "image/png");
  });
}

export function ResultCard({
  result,
  maskedText,
  masking,
  copy,
  onReset,
  onOpenUrgent,
  onOpenReport,
}: ResultCardProps) {
  const [showFeedback, setShowFeedback] = useState(false);
  const [feedbackReason, setFeedbackReason] = useState("");
  const [feedbackStatus, setFeedbackStatus] = useState<string | null>(null);
  const [shareNote, setShareNote] = useState<string | null>(null);

  const style = RISK_STYLES[result.riskLevel];
  const badgeText = copy.riskBadges[result.riskLevel];

  async function handleShareCard() {
    const blob = await drawShareCardPng(result, badgeText);
    if (!blob) return;

    const file = new File([blob], "scamshield-result.png", { type: "image/png" });
    if (navigator.share && navigator.canShare && navigator.canShare({ files: [file] })) {
      try {
        await navigator.share({
          title: `ScamShield: ${badgeText}`,
          text: `${result.verdictTitle} — ${result.summary}`,
          files: [file],
        });
        return;
      } catch {
        // Fallback to download below
      }
    }

    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "scamshield-result.png";
    a.click();
    URL.revokeObjectURL(url);
    setShareNote(copy.resultSections.sharedSuccess);
    window.setTimeout(() => setShareNote(null), 2500);
  }

  async function handleFeedbackSubmit() {
    if (feedbackReason.trim().length < 4) return;
    const res = await apiRequest<{ message: string }>("/api/feedback", {
      method: "POST",
      body: {
        riskLevel: result.riskLevel,
        scamType: result.scamType,
        kind: "wrong_verdict",
        reason: feedbackReason.trim(),
      },
    });
    if (res.ok) {
      setFeedbackStatus(copy.resultSections.feedbackSent);
      setFeedbackReason("");
    } else {
      setFeedbackStatus(res.data.error || "Unable to send feedback.");
    }
  }

  return (
    <section
      aria-live="polite"
      className="flex flex-col rounded border border-light-outline-variant bg-light-surface-container-lowest overflow-hidden transition-opacity duration-surface-enter ease-surface-enter"
    >
      {/* Semantic Verdict Header */}
      <div
        className={`px-gutter-md py-gutter-md ${style.containerBg} ${style.containerText} border-b ${style.border}`}
      >
        <div className="flex items-start gap-gutter-sm">
          <span
            className="material-symbols-outlined filled text-headline-lg shrink-0 mt-0.5"
            aria-hidden="true"
          >
            {style.icon}
          </span>
          <div className="flex flex-col gap-gutter-xs min-w-0">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-label text-label-sm">
              <span className="font-semibold">{badgeText}</span>
              <span aria-hidden="true">·</span>
              <span>{result.scamType}</span>
            </div>
            <h2 className="font-display text-headline-md text-balance">
              {result.verdictTitle}
            </h2>
          </div>
        </div>
      </div>

      {/* Verdict Summary & Details */}
      <div className="flex flex-col gap-gutter-md p-gutter-md">
        <p className="font-body text-body-md text-light-on-surface text-pretty">
          {result.summary}
        </p>

        {result.totalCommunityReports > 0 && (
          <div className="flex items-center gap-gutter-xs font-label text-label-md text-light-error">
            <span className="material-symbols-outlined text-title-md shrink-0" aria-hidden="true">
              group
            </span>
            <span>{copy.resultSections.communityReported(result.totalCommunityReports)}</span>
          </div>
        )}

        {masking && masking.totalMasked > 0 && (
          <div className="flex items-center gap-gutter-xs font-body text-body-sm text-light-on-surface-variant">
            <span
              className="material-symbols-outlined text-body-md text-light-primary shrink-0"
              aria-hidden="true"
            >
              visibility_off
            </span>
            <span>{copy.resultSections.privacyApplied}</span>
          </div>
        )}

        {!result.aiUsed && (
          <p className="font-body text-body-sm text-light-on-surface-variant">
            {copy.resultSections.aiFallbackNote}
          </p>
        )}

        {/* Highlighted Phrases in Masked Text */}
        {result.highlightedPhrases.length > 0 && maskedText && (
          <div className="flex flex-col gap-gutter-xs pt-gutter-sm border-t border-light-outline-variant/50">
            <h3 className="font-label text-label-md text-light-on-surface-variant">
              {copy.resultSections.highlightedTitle}
            </h3>
            <p className="font-body text-body-sm text-light-on-surface bg-light-surface-container-low p-gutter-sm rounded leading-relaxed break-words">
              {renderHighlightedExcerpt(maskedText, result.highlightedPhrases)}
            </p>
          </div>
        )}

        {/* Detected Artifacts */}
        {result.detectedArtifacts.length > 0 && (
          <div className="flex flex-col gap-gutter-sm pt-gutter-sm border-t border-light-outline-variant/50">
            <h3 className="font-label text-label-md text-light-on-surface-variant">
              {copy.resultSections.observed}
            </h3>
            <ul className="flex flex-col gap-1.5">
              {result.detectedArtifacts.slice(0, 5).map((artifact, idx) => (
                <li
                  key={`${artifact.kind}-${idx}`}
                  className="flex items-baseline justify-between gap-gutter-sm font-body text-body-sm"
                >
                  <span className="text-light-on-surface-variant shrink-0">
                    {copy.artifactKinds[artifact.kind] || artifact.kind}
                  </span>
                  <span className="font-mono text-mono-md text-light-on-surface truncate text-right">
                    {artifact.value}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Red Flags */}
        {result.redFlags.length > 0 && (
          <div className="flex flex-col gap-gutter-sm pt-gutter-sm border-t border-light-outline-variant/50">
            <h3 className="font-label text-label-md text-light-on-surface">
              {copy.resultSections.redFlags}
            </h3>
            <ul className="flex flex-col gap-gutter-sm">
              {result.redFlags.map((flag, idx) => (
                <li key={idx} className="flex items-start gap-gutter-sm">
                  <span
                    className="material-symbols-outlined text-title-md text-light-error shrink-0 mt-0.5"
                    aria-hidden="true"
                  >
                    error_outline
                  </span>
                  <div className="flex flex-col gap-0.5 min-w-0">
                    <span className="font-label text-label-md text-light-on-surface">
                      {flag.title}
                    </span>
                    <span className="font-body text-body-sm text-light-on-surface-variant text-pretty">
                      {flag.detail}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Safe Next Steps */}
        {result.nextSteps.length > 0 && (
          <div className="flex flex-col gap-gutter-sm pt-gutter-sm border-t border-light-outline-variant/50">
            <h3 className="font-label text-label-md text-light-on-surface">
              {copy.resultSections.nextSteps}
            </h3>
            <ol className="flex flex-col gap-gutter-xs">
              {result.nextSteps.map((step, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-gutter-sm font-body text-body-md text-light-on-surface-variant"
                >
                  <span className="font-mono text-mono-md text-light-primary tabular-nums shrink-0 mt-0.5">
                    0{idx + 1}.
                  </span>
                  <span className="text-pretty">{step}</span>
                </li>
              ))}
            </ol>
          </div>
        )}

        {/* Clear Disclaimer */}
        <p className="font-body text-body-sm text-light-on-surface-variant pt-gutter-sm border-t border-light-outline-variant/50">
          {result.disclaimer}
        </p>

        {/* Actions */}
        <div className="flex flex-col gap-gutter-sm pt-gutter-xs">
          {result.riskLevel === "high" && (
            <button
              type="button"
              onClick={onOpenUrgent}
              className="w-full min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded bg-light-error-container text-light-on-error-container font-label text-label-md hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-error transition-opacity duration-state-change ease-state-change"
            >
              <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                emergency
              </span>
              <span>{copy.resultSections.lostMoneyCta}</span>
            </button>
          )}

          <div className="grid grid-cols-2 gap-gutter-sm">
            <button
              type="button"
              onClick={handleShareCard}
              className="min-h-[44px] inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded bg-light-surface-container-low text-light-on-surface font-label text-label-md hover:bg-light-surface-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change"
            >
              <span className="material-symbols-outlined text-body-md text-light-primary" aria-hidden="true">
                share
              </span>
              <span className="whitespace-nowrap">{shareNote || copy.resultSections.shareResult}</span>
            </button>

            <button
              type="button"
              onClick={onOpenReport}
              className="min-h-[44px] inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded bg-light-surface-container-low text-light-on-surface font-label text-label-md hover:bg-light-surface-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change"
            >
              <span className="material-symbols-outlined text-body-md text-light-primary" aria-hidden="true">
                flag
              </span>
              <span className="whitespace-nowrap">{copy.resultSections.reportScam}</span>
            </button>
          </div>

          <div className="flex items-center justify-between gap-gutter-sm">
            <button
              type="button"
              onClick={onReset}
              className="min-h-[40px] inline-flex items-center gap-1.5 px-3 py-2 rounded text-light-on-surface font-label text-label-md hover:bg-light-surface-container-low focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change"
            >
              <span className="material-symbols-outlined text-title-md text-light-primary" aria-hidden="true">
                refresh
              </span>
              <span>{copy.resultSections.checkAnother}</span>
            </button>

            <button
              type="button"
              onClick={() => setShowFeedback((v) => !v)}
              className="min-h-[40px] px-2 py-1 font-body text-body-sm text-light-on-surface-variant hover:text-light-on-surface hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded"
            >
              {copy.resultSections.wasWrong}
            </button>
          </div>

          {showFeedback && (
            <div className="flex flex-col gap-gutter-sm pt-gutter-sm border-t border-light-outline-variant/50">
              <textarea
                rows={2}
                value={feedbackReason}
                onChange={(e) => setFeedbackReason(e.target.value)}
                placeholder={copy.resultSections.wrongPlaceholder}
                className="w-full rounded border border-light-outline-variant bg-light-surface-container-low px-3 py-2 font-body text-body-sm text-light-on-surface focus:border-light-primary focus:outline-none"
              />
              <div className="flex items-center justify-between gap-gutter-sm">
                <span className="font-body text-body-sm text-light-primary">
                  {feedbackStatus || ""}
                </span>
                <button
                  type="button"
                  onClick={handleFeedbackSubmit}
                  className="min-h-[36px] px-3 py-1.5 rounded bg-light-primary text-light-on-primary font-label text-label-md hover:bg-light-primary-container"
                >
                  {copy.resultSections.sendFeedback}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
