import { useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { AuthAndAccountModal } from "./components/AuthAndAccountModal";
import { LibraryQuizModal } from "./components/LibraryQuizModal";
import { ModeratorModal } from "./components/ModeratorModal";
import { ReportModal } from "./components/ReportModal";
import { ResultCard } from "./components/ResultCard";
import { TrendsModal } from "./components/TrendsModal";
import { UrgentGuideModal } from "./components/UrgentGuideModal";
import { apiRequest, getCsrfToken } from "./lib/apiClient";
import { I18N, SAMPLE_MESSAGES } from "./lib/i18n";
import { runLocalFallbackCheck } from "./lib/localFallbackCheck";
import { maskSensitiveData } from "./lib/maskPii";
import type { AuthUser, CheckResult, LangCode, MaskingResult } from "./types/scam";

const LANG_OPTIONS: Array<{ code: LangCode; label: string }> = [
  { code: "en", label: "EN" },
  { code: "hi", label: "हिं" },
  { code: "mr", label: "म" },
];

export default function App() {
  const [lang, setLang] = useState<LangCode>("en");
  const [message, setMessage] = useState("");
  const [feedback, setFeedback] = useState<{ text: string; tone: "error" | "info" } | null>(null);
  const [isChecking, setIsChecking] = useState(false);
  const [isReadingOcr, setIsReadingOcr] = useState(false);
  const [result, setResult] = useState<CheckResult | null>(null);
  const [lastMasking, setLastMasking] = useState<MaskingResult | null>(null);

  const [user, setUser] = useState<AuthUser | null>(null);
  const [moderatorClaimAvailable, setModeratorClaimAvailable] = useState(false);

  const [isUrgentOpen, setIsUrgentOpen] = useState(
    typeof window !== "undefined" && window.location.hash === "#urgent-guide"
  );
  const [isTrendsOpen, setIsTrendsOpen] = useState(false);
  const [isLibraryOpen, setIsLibraryOpen] = useState(false);
  const [isAuthOpen, setIsAuthOpen] = useState(false);
  const [isReportOpen, setIsReportOpen] = useState(false);
  const [isModeratorOpen, setIsModeratorOpen] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const resultSectionRef = useRef<HTMLDivElement | null>(null);

  const copy = I18N[lang];
  const hasText = message.trim().length > 0;

  const liveMasking = useMemo(() => {
    if (!hasText) return null;
    return maskSensitiveData(message);
  }, [hasText, message]);

  useEffect(() => {
    void getCsrfToken().catch(() => {});
    apiRequest<{ user: AuthUser | null; moderatorClaimAvailable: boolean }>("/api/auth/me")
      .then((res) => {
        if (res.ok) {
          setUser(res.data.user);
          setModeratorClaimAvailable(Boolean(res.data.moderatorClaimAvailable));
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    const handleHashChange = () => {
      setIsUrgentOpen(window.location.hash === "#urgent-guide");
    };
    window.addEventListener("hashchange", handleHashChange);
    return () => window.removeEventListener("hashchange", handleHashChange);
  }, []);

  function openUrgentGuide() {
    setIsUrgentOpen(true);
    if (window.location.hash !== "#urgent-guide") {
      window.history.replaceState(null, "", "#urgent-guide");
    }
  }

  function closeUrgentGuide() {
    setIsUrgentOpen(false);
    if (window.location.hash === "#urgent-guide") {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
  }

  async function runCheck(textToAnalyze: string, targetLang: LangCode) {
    const masked = maskSensitiveData(textToAnalyze.trim());
    setIsChecking(true);
    setFeedback(null);

    try {
      const res = await apiRequest<CheckResult>("/api/check", {
        method: "POST",
        body: {
          text: masked.maskedText,
          lang: targetLang,
        },
      });

      if (res.backendUnavailable) {
        const localResult = runLocalFallbackCheck(masked.maskedText, targetLang);
        setLastMasking(masked);
        setResult(localResult);
        window.requestAnimationFrame(() => {
          resultSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        });
        return;
      }

      if (!res.ok) {
        setFeedback({
          text: res.data.error || "Could not complete the check right now. Please try again.",
          tone: "error",
        });
        setResult(null);
        return;
      }

      setLastMasking(masked);
      setResult(res.data);

      window.requestAnimationFrame(() => {
        resultSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
      });
    } catch {
      const localResult = runLocalFallbackCheck(masked.maskedText, targetLang);
      setLastMasking(masked);
      setResult(localResult);
    } finally {
      setIsChecking(false);
    }
  }

  function handleLangChange(nextLang: LangCode) {
    if (nextLang === lang) return;
    setLang(nextLang);
    if (result && message.trim()) {
      void runCheck(message, nextLang);
    }
  }

  async function handlePaste() {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setMessage(text);
        setFeedback(null);
        setResult(null);
      } else {
        setFeedback({ text: copy.clipboardDenied, tone: "info" });
        textareaRef.current?.focus();
      }
    } catch {
      setFeedback({ text: copy.clipboardDenied, tone: "info" });
      textareaRef.current?.focus();
    }
  }

  async function handleScreenshotSelect(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;

    if (file.size > 2 * 1024 * 1024) {
      setFeedback({ text: "Screenshot must be under 2 MB.", tone: "error" });
      return;
    }

    setIsReadingOcr(true);
    setFeedback(null);

    try {
      const dataUrl = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ""));
        reader.onerror = () => reject(new Error("File read failed"));
        reader.readAsDataURL(file);
      });

      const res = await apiRequest<{ extractedText: string; maskedCount: number }>("/api/ocr", {
        method: "POST",
        body: { imageBase64: dataUrl },
      });

      if (!res.ok) {
        setFeedback({
          text: res.data.error || "Could not read text from screenshot.",
          tone: "error",
        });
      } else if (res.data.extractedText) {
        setMessage(res.data.extractedText);
        setResult(null);
      } else {
        setFeedback({ text: "No readable text found in screenshot.", tone: "info" });
      }
    } catch {
      setFeedback({ text: "Unable to read screenshot.", tone: "error" });
    } finally {
      setIsReadingOcr(false);
    }
  }

  function handleClear() {
    setMessage("");
    setFeedback(null);
    setResult(null);
    setLastMasking(null);
    textareaRef.current?.focus();
  }

  function handleSampleClick(key: "kyc" | "upi" | "delivery") {
    setMessage(SAMPLE_MESSAGES[key]);
    setFeedback(null);
    setResult(null);
    setLastMasking(null);
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!message.trim()) {
      setFeedback({ text: copy.emptyError, tone: "error" });
      textareaRef.current?.focus();
      return;
    }
    void runCheck(message, lang);
  }

  return (
    <div className="min-h-screen flex flex-col justify-between max-w-lg mx-auto px-page-margin py-gutter-lg">
      {/* Slim Top Bar */}
      <header className="flex items-center justify-between gap-gutter-md">
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            closeUrgentGuide();
            window.scrollTo({ top: 0, behavior: "smooth" });
          }}
          className="inline-flex items-center gap-gutter-sm text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded whitespace-nowrap shrink-0"
        >
          <span
            className="material-symbols-outlined text-headline-lg text-light-primary"
            aria-hidden="true"
          >
            shield
          </span>
          <span className="font-title text-title-md text-light-on-surface tracking-tight">
            ScamShield
          </span>
        </a>

        {/* Compact Language Switcher Pill */}
        <nav
          aria-label="Language"
          className="inline-flex items-center p-gutter-xs rounded-full bg-light-surface-container-low shrink-0"
        >
          {LANG_OPTIONS.map((option) => {
            const active = lang === option.code;
            return (
              <button
                key={option.code}
                type="button"
                aria-pressed={active}
                onClick={() => handleLangChange(option.code)}
                className={`px-2.5 py-1 rounded-full font-label text-label-sm whitespace-nowrap shrink-0 transition-colors duration-state-change ease-state-change focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary ${
                  active
                    ? "bg-light-primary text-light-on-primary"
                    : "text-light-on-surface-variant hover:text-light-on-surface"
                }`}
              >
                {option.label}
              </button>
            );
          })}
        </nav>
      </header>

      {/* Primary Check Workspace */}
      <main className="flex flex-col gap-gutter-lg my-gutter-xl">
        <div className="flex flex-col gap-gutter-sm">
          <h1 className="font-display text-display-lg-mobile md:text-display-lg text-light-on-surface text-balance">
            {copy.headline}
          </h1>
          <p className="font-body text-body-md text-light-on-surface-variant text-pretty max-w-prose">
            {copy.subline}
          </p>
        </div>

        {/* Single Crisp Paste Box */}
        <form onSubmit={handleSubmit} className="flex flex-col gap-gutter-md" noValidate>
          <div className="flex flex-col rounded border border-light-outline-variant bg-light-surface-container-lowest focus-within:border-light-primary focus-within:ring-1 focus-within:ring-light-primary transition-colors duration-state-change ease-state-change">
            <label htmlFor="message-input" className="sr-only">
              {copy.inputLabel}
            </label>
            <textarea
              ref={textareaRef}
              id="message-input"
              rows={5}
              value={message}
              onChange={(e) => {
                setMessage(e.target.value);
                if (feedback) setFeedback(null);
              }}
              placeholder={copy.placeholder}
              className="w-full resize-none border-0 bg-transparent px-gutter-md pt-gutter-md pb-gutter-sm text-light-on-surface placeholder:text-light-on-surface-variant/60 font-body text-body-lg focus:outline-none focus:ring-0"
            />

            {/* Slim Inline Utility Row */}
            <div className="flex items-center justify-between gap-gutter-sm px-gutter-md pb-gutter-sm pt-gutter-xs">
              <div className="flex items-center gap-gutter-sm">
                <button
                  type="button"
                  onClick={handlePaste}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded bg-light-surface-container-low text-light-on-surface font-label text-label-md hover:bg-light-surface-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change whitespace-nowrap shrink-0"
                >
                  <span
                    className="material-symbols-outlined text-body-md text-light-primary"
                    aria-hidden="true"
                  >
                    content_paste
                  </span>
                  <span>{copy.paste}</span>
                </button>

                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  onChange={handleScreenshotSelect}
                  className="hidden"
                />
                <button
                  type="button"
                  disabled={isReadingOcr}
                  onClick={() => fileInputRef.current?.click()}
                  aria-label={copy.uploadScreenshot}
                  title={copy.uploadScreenshot}
                  className="inline-flex items-center justify-center w-9 h-9 rounded bg-light-surface-container-low text-light-on-surface-variant hover:bg-light-surface-container hover:text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change shrink-0"
                >
                  <span className="material-symbols-outlined text-body-md text-light-primary" aria-hidden="true">
                    {isReadingOcr ? "hourglass_top" : "add_photo_alternate"}
                  </span>
                </button>

                {hasText && (
                  <button
                    type="button"
                    onClick={handleClear}
                    aria-label={copy.clearAriaLabel}
                    className="inline-flex items-center justify-center w-9 h-9 rounded text-light-on-surface-variant hover:bg-light-surface-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change shrink-0"
                  >
                    <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                      close
                    </span>
                  </button>
                )}
              </div>

              <span
                className={`font-label text-label-sm text-right ${
                  liveMasking && liveMasking.totalMasked > 0
                    ? "text-light-primary"
                    : "text-light-on-surface-variant"
                }`}
              >
                {isReadingOcr
                  ? copy.readingScreenshot
                  : liveMasking && liveMasking.totalMasked > 0
                    ? copy.maskedCountNote(liveMasking.totalMasked)
                    : copy.maskNote}
              </span>
            </div>
          </div>

          {/* Inline Feedback */}
          {feedback && (
            <p
              role="status"
              className={`font-body text-body-sm ${
                feedback.tone === "error"
                  ? "text-light-error"
                  : "text-light-on-surface-variant"
              }`}
            >
              {feedback.text}
            </p>
          )}

          {/* Primary Action */}
          <button
            type="submit"
            disabled={isChecking}
            className="w-full min-h-[48px] inline-flex items-center justify-center gap-2 px-5 py-3.5 rounded bg-light-primary text-light-on-primary font-label text-label-lg hover:bg-light-primary-container disabled:opacity-75 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary focus-visible:ring-offset-2 transition-colors duration-state-change ease-state-change whitespace-nowrap"
          >
            {isChecking && (
              <span
                className="material-symbols-outlined text-title-md animate-spin"
                aria-hidden="true"
              >
                progress_activity
              </span>
            )}
            <span>{isChecking ? copy.checkingBtn : copy.checkBtn}</span>
          </button>

          {/* Quiet Quick-Try Sample Chips */}
          <div className="flex flex-wrap items-center gap-gutter-sm pt-gutter-xs">
            <span className="font-label text-label-sm text-light-on-surface-variant">
              {copy.samplesLabel}
            </span>

            {(["kyc", "upi", "delivery"] as const).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => handleSampleClick(key)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded bg-light-surface-container-low text-light-on-surface-variant font-label text-label-md hover:bg-light-surface-container hover:text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change whitespace-nowrap shrink-0"
              >
                <span>{copy.sampleLabels[key]}</span>
              </button>
            ))}
          </div>
        </form>

        {/* Analysis Result */}
        {result && (
          <div ref={resultSectionRef}>
            <ResultCard
              result={result}
              maskedText={lastMasking?.maskedText || message}
              masking={lastMasking}
              copy={copy}
              onReset={handleClear}
              onOpenUrgent={openUrgentGuide}
              onOpenReport={() => setIsReportOpen(true)}
            />
          </div>
        )}
      </main>

      {/* Quiet Footer: Urgent Help, Privacy & Secondary Screens */}
      <footer className="flex flex-col gap-gutter-sm pt-gutter-md border-t border-light-outline-variant/50">
        <a
          href="#urgent-guide"
          onClick={(e) => {
            e.preventDefault();
            openUrgentGuide();
          }}
          className="inline-flex items-center justify-between gap-gutter-sm py-gutter-xs min-h-[40px] text-light-error hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-error rounded"
        >
          <span className="inline-flex items-center gap-gutter-sm">
            <span className="material-symbols-outlined text-title-md shrink-0" aria-hidden="true">
              emergency
            </span>
            <span className="font-label text-label-md">{copy.urgent}</span>
          </span>
          <span className="font-mono text-mono-md tabular-nums shrink-0">1930</span>
        </a>

        <div className="inline-flex items-center gap-gutter-xs text-light-on-surface-variant">
          <span className="material-symbols-outlined text-body-sm shrink-0" aria-hidden="true">
            lock
          </span>
          <span className="font-body text-body-sm">{copy.privacy}</span>
        </div>

        <nav
          aria-label="More ScamShield tools"
          className="flex flex-wrap items-center gap-x-2 gap-y-1 pt-gutter-xs font-body text-body-sm text-light-on-surface-variant"
        >
          <button
            type="button"
            onClick={() => setIsReportOpen(true)}
            className="hover:text-light-on-surface hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded"
          >
            {copy.footerNav.report}
          </button>
          <span aria-hidden="true">·</span>
          <button
            type="button"
            onClick={() => setIsTrendsOpen(true)}
            className="hover:text-light-on-surface hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded"
          >
            {copy.footerNav.trends}
          </button>
          <span aria-hidden="true">·</span>
          <button
            type="button"
            onClick={() => setIsLibraryOpen(true)}
            className="hover:text-light-on-surface hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded"
          >
            {copy.footerNav.library}
          </button>
          <span aria-hidden="true">·</span>
          <button
            type="button"
            onClick={() => setIsAuthOpen(true)}
            className="hover:text-light-on-surface hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded"
          >
            {user ? user.email.split("@")[0] : copy.footerNav.account}
          </button>
          {user?.role === "moderator" && (
            <>
              <span aria-hidden="true">·</span>
              <button
                type="button"
                onClick={() => setIsModeratorOpen(true)}
                className="text-light-primary font-medium hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded"
              >
                {copy.footerNav.moderator}
              </button>
            </>
          )}
        </nav>
      </footer>

      <UrgentGuideModal
        isOpen={isUrgentOpen}
        onClose={closeUrgentGuide}
        copy={copy.urgentGuide}
      />

      <TrendsModal isOpen={isTrendsOpen} onClose={() => setIsTrendsOpen(false)} />

      <LibraryQuizModal
        isOpen={isLibraryOpen}
        onClose={() => setIsLibraryOpen(false)}
        onTryExample={(sample) => {
          setMessage(sample);
          setResult(null);
          setFeedback(null);
        }}
      />

      <AuthAndAccountModal
        isOpen={isAuthOpen}
        onClose={() => setIsAuthOpen(false)}
        user={user}
        moderatorClaimAvailable={moderatorClaimAvailable}
        onAuthChange={(nextUser) => setUser(nextUser)}
        onOpenModerator={() => setIsModeratorOpen(true)}
      />

      <ReportModal
        isOpen={isReportOpen}
        onClose={() => setIsReportOpen(false)}
        initialText={lastMasking?.maskedText || message}
        user={user}
        onRequireAuth={() => {
          setIsReportOpen(false);
          setIsAuthOpen(true);
        }}
      />

      <ModeratorModal isOpen={isModeratorOpen} onClose={() => setIsModeratorOpen(false)} />
    </div>
  );
}
