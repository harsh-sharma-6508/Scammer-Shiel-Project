import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiRequest } from "../lib/apiClient";
import type { StatsResponse } from "../types/scam";

interface TrendsModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export function TrendsModal({ isOpen, onClose }: TrendsModalProps) {
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    let cancelled = false;
    apiRequest<StatsResponse>("/api/stats").then((res) => {
      if (cancelled) return;
      if (res.ok) {
        setStats(res.data);
        setError(null);
      } else {
        setError(res.data.error || "Unable to load trends.");
      }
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
      aria-labelledby="trends-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-t-lg sm:rounded bg-light-surface-container-lowest border border-light-outline-variant flex flex-col">
        <div className="flex items-center justify-between gap-gutter-md p-gutter-md border-b border-light-outline-variant/60">
          <div>
            <h2 id="trends-title" className="font-display text-headline-md text-light-on-surface">
              Scam Trends
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Anonymous weekly check counts — no raw messages stored
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close trends"
            className="min-w-[44px] min-h-[44px] inline-flex items-center justify-center rounded text-light-on-surface-variant hover:bg-light-surface-container"
          >
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              close
            </span>
          </button>
        </div>

        <div className="flex flex-col gap-gutter-md p-gutter-md">
          {error && <p className="font-body text-body-sm text-light-error">{error}</p>}
          {!stats && !error && (
            <p className="font-body text-body-sm text-light-on-surface-variant">Loading trends...</p>
          )}

          {stats && (
            <>
              <div className="grid grid-cols-3 gap-gutter-sm border border-light-outline-variant/60 rounded bg-light-surface-container-low p-gutter-sm text-center">
                <div>
                  <div className="font-mono text-headline-md text-light-primary tabular-nums">
                    {stats.totalChecks}
                  </div>
                  <div className="font-body text-body-sm text-light-on-surface-variant">
                    Checks
                  </div>
                </div>
                <div>
                  <div className="font-mono text-headline-md text-light-on-surface tabular-nums">
                    {stats.totalApprovedReports}
                  </div>
                  <div className="font-body text-body-sm text-light-on-surface-variant">
                    Reviewed reports
                  </div>
                </div>
                <div>
                  <div className="font-mono text-headline-md text-light-on-surface tabular-nums">
                    {stats.totalIndicators}
                  </div>
                  <div className="font-body text-body-sm text-light-on-surface-variant">
                    Flagged IDs
                  </div>
                </div>
              </div>

              <div className="flex flex-col gap-gutter-xs">
                <h3 className="font-label text-label-md text-light-on-surface">
                  Checks by week
                </h3>
                <div className="h-48 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={stats.weeklyTrend}>
                      <XAxis dataKey="week" tick={{ fontSize: 11, fill: "#3F4943" }} />
                      <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#3F4943" }} />
                      <Tooltip />
                      <Bar dataKey="high" stackId="a" fill="#BA1A1A" name="High risk" />
                      <Bar dataKey="medium" stackId="a" fill="#D97706" name="Medium risk" />
                      <Bar dataKey="low" stackId="a" fill="#005139" name="No clear signs" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="flex flex-col gap-gutter-xs pt-gutter-sm border-t border-light-outline-variant/50">
                <h3 className="font-label text-label-md text-light-on-surface">
                  Top scam patterns spotted
                </h3>
                <ul className="flex flex-col gap-1.5">
                  {stats.byScamType.map((item) => (
                    <li
                      key={item.name}
                      className="flex items-center justify-between gap-gutter-sm font-body text-body-sm"
                    >
                      <span className="text-light-on-surface truncate">{item.name}</span>
                      <span className="font-mono text-mono-md text-light-on-surface-variant tabular-nums">
                        {item.count}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
