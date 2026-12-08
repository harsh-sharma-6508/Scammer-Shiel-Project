import { useEffect, useState } from "react";
import { apiRequest } from "../lib/apiClient";
import type { LibraryResponse } from "../types/scam";

interface LibraryQuizModalProps {
  isOpen: boolean;
  onClose: () => void;
  onTryExample: (sampleText: string) => void;
}

export function LibraryQuizModal({ isOpen, onClose, onTryExample }: LibraryQuizModalProps) {
  const [data, setData] = useState<LibraryResponse | null>(null);
  const [tab, setTab] = useState<"examples" | "quiz">("examples");
  const [answers, setAnswers] = useState<Record<string, number>>({});

  useEffect(() => {
    if (!isOpen) return;
    let cancelled = false;
    apiRequest<LibraryResponse>("/api/library").then((res) => {
      if (!cancelled && res.ok) setData(res.data);
    });
    return () => {
      cancelled = true;
    };
  }, [isOpen]);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-light-on-surface/40 backdrop-blur-xs p-0 sm:p-gutter-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="library-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-t-lg sm:rounded bg-light-surface-container-lowest border border-light-outline-variant flex flex-col">
        <div className="flex items-center justify-between gap-gutter-md p-gutter-md border-b border-light-outline-variant/60">
          <div>
            <h2 id="library-title" className="font-display text-headline-md text-light-on-surface">
              Scam Library &amp; Quiz
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Learn common Indian scam patterns before they reach you
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close library"
            className="min-w-[44px] min-h-[44px] inline-flex items-center justify-center rounded text-light-on-surface-variant hover:bg-light-surface-container"
          >
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              close
            </span>
          </button>
        </div>

        <div className="flex flex-col gap-gutter-md p-gutter-md">
          {/* Segmented Tabs */}
          <div className="grid grid-cols-2 gap-1 p-1 rounded bg-light-surface-container-low">
            <button
              type="button"
              onClick={() => setTab("examples")}
              className={`min-h-[40px] rounded font-label text-label-md transition-colors ${
                tab === "examples"
                  ? "bg-light-primary text-light-on-primary"
                  : "text-light-on-surface-variant hover:text-light-on-surface"
              }`}
            >
              Common Scams
            </button>
            <button
              type="button"
              onClick={() => setTab("quiz")}
              className={`min-h-[40px] rounded font-label text-label-md transition-colors ${
                tab === "quiz"
                  ? "bg-light-primary text-light-on-primary"
                  : "text-light-on-surface-variant hover:text-light-on-surface"
              }`}
            >
              Practice Quiz
            </button>
          </div>

          {!data && (
            <p className="font-body text-body-sm text-light-on-surface-variant">Loading...</p>
          )}

          {data && tab === "examples" && (
            <div className="flex flex-col gap-gutter-sm">
              {data.examples.map((ex) => (
                <div
                  key={ex.id}
                  className="flex flex-col gap-gutter-xs p-gutter-md rounded border border-light-outline-variant/60 bg-light-surface-container-low/50"
                >
                  <div className="flex items-center justify-between gap-gutter-sm">
                    <span className="font-label text-label-md text-light-on-surface">
                      {ex.category}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        onTryExample(ex.sampleText);
                        onClose();
                      }}
                      className="font-label text-label-sm text-light-primary hover:underline whitespace-nowrap"
                    >
                      Try in checker
                    </button>
                  </div>
                  <p className="font-mono text-body-sm text-light-on-surface bg-light-surface-container-lowest p-2 rounded border border-light-outline-variant/40">
                    {ex.sampleText}
                  </p>
                  <p className="font-body text-body-sm text-light-on-surface-variant">
                    {ex.whyDangerous}
                  </p>
                  <p className="font-label text-label-sm text-light-primary">
                    {ex.safeRule}
                  </p>
                </div>
              ))}

              <p className="font-body text-body-sm text-light-on-surface-variant pt-gutter-xs border-t border-light-outline-variant/50">
                {data.retentionPolicy}
              </p>
            </div>
          )}

          {data && tab === "quiz" && (
            <div className="flex flex-col gap-gutter-md">
              {data.quiz.map((q, qIdx) => {
                const chosen = answers[q.id];
                const isAnswered = chosen !== undefined;
                const isCorrect = chosen === q.correctIndex;
                return (
                  <div
                    key={q.id}
                    className="flex flex-col gap-gutter-sm p-gutter-md rounded border border-light-outline-variant/60 bg-light-surface-container-low/40"
                  >
                    <p className="font-label text-label-md text-light-on-surface">
                      0{qIdx + 1}. {q.question}
                    </p>
                    <div className="flex flex-col gap-1.5">
                      {q.options.map((opt, optIdx) => {
                        const selected = chosen === optIdx;
                        return (
                          <button
                            key={optIdx}
                            type="button"
                            onClick={() => setAnswers((prev) => ({ ...prev, [q.id]: optIdx }))}
                            className={`text-left px-3 py-2 min-h-[40px] rounded border font-body text-body-sm transition-colors ${
                              selected
                                ? optIdx === q.correctIndex
                                  ? "border-light-primary bg-light-secondary-container text-light-on-secondary-container"
                                  : "border-light-error bg-light-error-container text-light-on-error-container"
                                : "border-light-outline-variant bg-light-surface-container-lowest text-light-on-surface hover:bg-light-surface-container-low"
                            }`}
                          >
                            {opt}
                          </button>
                        );
                      })}
                    </div>
                    {isAnswered && (
                      <p
                        className={`font-body text-body-sm ${
                          isCorrect ? "text-light-primary" : "text-light-error"
                        }`}
                      >
                        {q.explanation}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
