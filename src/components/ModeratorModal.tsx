import { useEffect, useState } from "react";
import { apiRequest } from "../lib/apiClient";

interface AdminReport {
  id: number;
  masked_text: string;
  scam_type: string;
  status: string;
  merged_into_id: number | null;
  created_at: string;
  reporter_email: string;
}

interface AuditLogRow {
  id: number;
  action: string;
  target_id: number;
  note: string;
  created_at: string;
  moderator_email: string | null;
}

interface SecurityEventRow {
  id: number;
  event_type: string;
  path: string;
  detail: string;
  created_at: string;
}

interface ModeratorModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export function ModeratorModal({ isOpen, onClose }: ModeratorModalProps) {
  const [reports, setReports] = useState<AdminReport[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRow[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEventRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function loadQueue() {
    setLoading(true);
    const res = await apiRequest<{
      reports: AdminReport[];
      auditLogs: AuditLogRow[];
      securityEvents: SecurityEventRow[];
    }>("/api/admin/reports");
    if (res.ok) {
      setReports(res.data.reports);
      setAuditLogs(res.data.auditLogs);
      setSecurityEvents(res.data.securityEvents);
      setError(null);
    } else {
      setError(res.data.error || "Moderator access required.");
    }
    setLoading(false);
  }

  useEffect(() => {
    if (isOpen) {
      void loadQueue();
    }
  }, [isOpen]);

  if (!isOpen) return null;

  async function handleAction(id: number, action: "approve" | "reject" | "merge") {
    let mergeTargetId: number | undefined;
    if (action === "merge") {
      const other = reports.find((r) => r.id !== id && r.status === "approved");
      if (!other) {
        setError("Approve at least one target report before merging another report into it.");
        return;
      }
      mergeTargetId = other.id;
    }

    const res = await apiRequest<{ ok: boolean }>(`/api/admin/reports/${id}`, {
      method: "PATCH",
      body: { action, mergeTargetId },
    });

    if (res.ok) {
      await loadQueue();
    } else {
      setError(res.data.error || "Action failed.");
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-light-on-surface/40 backdrop-blur-xs p-0 sm:p-gutter-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="moderator-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-t-lg sm:rounded bg-light-surface-container-lowest border border-light-outline-variant flex flex-col">
        <div className="flex items-center justify-between gap-gutter-md p-gutter-md border-b border-light-outline-variant/60">
          <div>
            <h2 id="moderator-title" className="font-display text-headline-md text-light-on-surface">
              Moderator Panel
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Approve, reject, or merge community scam reports
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close moderator panel"
            className="min-w-[44px] min-h-[44px] inline-flex items-center justify-center rounded text-light-on-surface-variant hover:bg-light-surface-container"
          >
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              close
            </span>
          </button>
        </div>

        <div className="flex flex-col gap-gutter-md p-gutter-md">
          {error && <p className="font-body text-body-sm text-light-error">{error}</p>}
          {loading && <p className="font-body text-body-sm text-light-on-surface-variant">Loading queue...</p>}

          {!loading && !error && reports.length === 0 && (
            <p className="font-body text-body-sm text-light-on-surface-variant">
              No community reports submitted yet.
            </p>
          )}

          {reports.map((rep) => (
            <div
              key={rep.id}
              className="flex flex-col gap-gutter-xs p-gutter-sm rounded border border-light-outline-variant/70 bg-light-surface-container-low/50"
            >
              <div className="flex items-center justify-between gap-2 font-label text-label-sm">
                <span className="text-light-on-surface">
                  #{rep.id} · {rep.scam_type}
                </span>
                <span className="font-mono text-light-on-surface-variant">{rep.status}</span>
              </div>
              <p className="font-body text-body-sm text-light-on-surface break-words">
                {rep.masked_text}
              </p>
              {rep.status === "pending" && (
                <div className="flex items-center gap-gutter-xs pt-1">
                  <button
                    type="button"
                    onClick={() => handleAction(rep.id, "approve")}
                    className="min-h-[36px] px-3 py-1 rounded bg-light-primary text-light-on-primary font-label text-label-sm"
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    onClick={() => handleAction(rep.id, "reject")}
                    className="min-h-[36px] px-3 py-1 rounded bg-light-error-container text-light-on-error-container font-label text-label-sm"
                  >
                    Reject
                  </button>
                  <button
                    type="button"
                    onClick={() => handleAction(rep.id, "merge")}
                    className="min-h-[36px] px-3 py-1 rounded bg-light-surface-container text-light-on-surface font-label text-label-sm"
                  >
                    Merge
                  </button>
                </div>
              )}
            </div>
          ))}

          {auditLogs.length > 0 && (
            <div className="flex flex-col gap-1.5 pt-gutter-sm border-t border-light-outline-variant/50">
              <h3 className="font-label text-label-md text-light-on-surface">
                Recent Audit Log
              </h3>
              {auditLogs.slice(0, 6).map((a) => (
                <div key={a.id} className="font-body text-body-sm text-light-on-surface-variant">
                  <span className="font-mono">{a.action}</span> #{a.target_id} by{" "}
                  {a.moderator_email || "moderator"}
                </div>
              ))}
            </div>
          )}

          {securityEvents.length > 0 && (
            <div className="flex flex-col gap-1.5 pt-gutter-sm border-t border-light-outline-variant/50">
              <h3 className="font-label text-label-md text-light-on-surface">
                Security Activity Log
              </h3>
              {securityEvents.slice(0, 6).map((ev) => (
                <div key={ev.id} className="font-body text-body-sm text-light-on-surface-variant">
                  <span className="font-mono">{ev.event_type}</span> · {ev.path}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
