import { useState, type FormEvent } from "react";
import { apiRequest } from "../lib/apiClient";
import type { AuthUser } from "../types/scam";

interface AuthAndAccountModalProps {
  isOpen: boolean;
  onClose: () => void;
  user: AuthUser | null;
  moderatorClaimAvailable: boolean;
  onAuthChange: (user: AuthUser | null) => void;
  onOpenModerator: () => void;
}

export function AuthAndAccountModal({
  isOpen,
  onClose,
  user,
  moderatorClaimAvailable,
  onAuthChange,
  onOpenModerator,
}: AuthAndAccountModalProps) {
  const [mode, setMode] = useState<"login" | "register" | "forgot" | "reset">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [consent, setConsent] = useState(false);
  const [modPasscode, setModPasscode] = useState("");
  const [status, setStatus] = useState<{ text: string; isError: boolean } | null>(null);
  const [busy, setBusy] = useState(false);

  if (!isOpen) return null;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setStatus(null);

    try {
      if (mode === "login") {
        const res = await apiRequest<{ user: AuthUser }>("/api/auth/login", {
          method: "POST",
          body: { email, password },
        });
        if (!res.ok) {
          setStatus({ text: res.data.error || "Sign in failed.", isError: true });
        } else {
          onAuthChange(res.data.user);
          setStatus({ text: "Signed in.", isError: false });
          setPassword("");
        }
      } else if (mode === "register") {
        const res = await apiRequest<{ user: AuthUser }>("/api/auth/register", {
          method: "POST",
          body: { email, password, consent },
        });
        if (!res.ok) {
          setStatus({ text: res.data.error || "Registration failed.", isError: true });
        } else {
          onAuthChange(res.data.user);
          setStatus({ text: "Account created.", isError: false });
          setPassword("");
        }
      } else if (mode === "forgot") {
        const res = await apiRequest<{ message: string }>("/api/auth/forgot", {
          method: "POST",
          body: { email },
        });
        setStatus({
          text: res.data.message || res.data.error || "Reset instructions sent.",
          isError: !res.ok,
        });
      } else if (mode === "reset") {
        const res = await apiRequest<{ message: string }>("/api/auth/reset", {
          method: "POST",
          body: { token: resetToken, newPassword },
        });
        setStatus({
          text: res.data.message || res.data.error || "Password updated.",
          isError: !res.ok,
        });
        if (res.ok) {
          setMode("login");
          setResetToken("");
          setNewPassword("");
        }
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    setBusy(true);
    await apiRequest("/api/auth/logout", { method: "POST", body: {} });
    onAuthChange(null);
    setBusy(false);
  }

  async function handleClaimModerator() {
    setBusy(true);
    setStatus(null);
    const res = await apiRequest<{ user: AuthUser }>("/api/auth/claim-moderator", {
      method: "POST",
      body: modPasscode.trim() ? { passcode: modPasscode.trim() } : {},
    });
    if (res.ok) {
      onAuthChange(res.data.user);
      setModPasscode("");
      setStatus({ text: "Moderator access activated.", isError: false });
    } else {
      setStatus({ text: res.data.error || "Unable to activate moderator access.", isError: true });
    }
    setBusy(false);
  }

  async function handleDeleteAccount() {
    setBusy(true);
    const res = await apiRequest<{ message: string }>("/api/me", { method: "DELETE" });
    if (res.ok) {
      onAuthChange(null);
      setStatus({ text: res.data.message, isError: false });
    } else {
      setStatus({ text: res.data.error || "Unable to delete account.", isError: true });
    }
    setBusy(false);
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-light-on-surface/40 backdrop-blur-xs p-0 sm:p-gutter-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-t-lg sm:rounded bg-light-surface-container-lowest border border-light-outline-variant flex flex-col">
        <div className="flex items-center justify-between gap-gutter-md p-gutter-md border-b border-light-outline-variant/60">
          <div>
            <h2 id="auth-modal-title" className="font-display text-headline-md text-light-on-surface">
              {user ? "Your Account" : "Sign in to ScamShield"}
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Checking messages never needs an account. Sign in only to submit or moderate reports.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close account dialog"
            className="min-w-[44px] min-h-[44px] inline-flex items-center justify-center rounded text-light-on-surface-variant hover:bg-light-surface-container"
          >
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              close
            </span>
          </button>
        </div>

        <div className="flex flex-col gap-gutter-md p-gutter-md">
          {user ? (
            <div className="flex flex-col gap-gutter-md">
              <div className="p-gutter-md rounded border border-light-outline-variant/60 bg-light-surface-container-low flex flex-col gap-1">
                <div className="font-label text-label-md text-light-on-surface">{user.email}</div>
                <div className="font-body text-body-sm text-light-on-surface-variant">
                  Role: {user.role === "moderator" ? "Moderator" : "Community Reporter"}
                </div>
              </div>

              {user.role === "moderator" && (
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onOpenModerator();
                  }}
                  className="w-full min-h-[44px] px-4 py-2.5 rounded bg-light-primary text-light-on-primary font-label text-label-md hover:bg-light-primary-container"
                >
                  Open Moderator Panel
                </button>
              )}

              {user.role !== "moderator" && moderatorClaimAvailable && (
                <div className="flex flex-col gap-gutter-xs p-gutter-sm rounded border border-light-outline-variant/60 bg-light-surface-container-low/50">
                  <span className="font-label text-label-sm text-light-on-surface">
                    Moderator setup
                  </span>
                  <input
                    type="password"
                    value={modPasscode}
                    onChange={(e) => setModPasscode(e.target.value)}
                    placeholder="Setup key (leave blank for first-run claim)"
                    className="w-full rounded border border-light-outline-variant bg-light-surface-container-lowest px-3 py-2 font-body text-body-sm"
                  />
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleClaimModerator}
                    className="min-h-[40px] px-3 py-2 rounded bg-light-surface-container text-light-on-surface font-label text-label-sm hover:bg-light-surface-container-high"
                  >
                    Activate Moderator Access
                  </button>
                </div>
              )}

              <div className="flex items-center justify-between gap-gutter-sm pt-gutter-sm border-t border-light-outline-variant/50">
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleLogout}
                  className="min-h-[40px] px-4 py-2 rounded bg-light-surface-container-low text-light-on-surface font-label text-label-md hover:bg-light-surface-container"
                >
                  Sign out
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleDeleteAccount}
                  className="min-h-[40px] px-4 py-2 rounded bg-light-error-container text-light-on-error-container font-label text-label-md hover:opacity-90"
                >
                  Delete account &amp; data
                </button>
              </div>
            </div>
          ) : (
            <>
              <div className="grid grid-cols-3 gap-1 p-1 rounded bg-light-surface-container-low">
                {(["login", "register", "forgot"] as const).map((m) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => {
                      setMode(m);
                      setStatus(null);
                    }}
                    className={`min-h-[38px] rounded font-label text-label-sm transition-colors ${
                      mode === m || (mode === "reset" && m === "forgot")
                        ? "bg-light-primary text-light-on-primary"
                        : "text-light-on-surface-variant hover:text-light-on-surface"
                    }`}
                  >
                    {m === "login" ? "Sign in" : m === "register" ? "Create account" : "Reset password"}
                  </button>
                ))}
              </div>

              <form onSubmit={handleSubmit} className="flex flex-col gap-gutter-sm">
                {mode !== "reset" && (
                  <div className="flex flex-col gap-1">
                    <label className="font-label text-label-sm text-light-on-surface">Email</label>
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      className="w-full rounded border border-light-outline-variant bg-light-surface-container-lowest px-3 py-2 font-body text-body-md focus:border-light-primary focus:outline-none"
                    />
                  </div>
                )}

                {(mode === "login" || mode === "register") && (
                  <div className="flex flex-col gap-1">
                    <label className="font-label text-label-sm text-light-on-surface">
                      Password {mode === "register" ? "(min 8 characters)" : ""}
                    </label>
                    <input
                      type="password"
                      required
                      minLength={mode === "register" ? 8 : 1}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full rounded border border-light-outline-variant bg-light-surface-container-lowest px-3 py-2 font-body text-body-md focus:border-light-primary focus:outline-none"
                    />
                  </div>
                )}

                {mode === "register" && (
                  <label className="flex items-start gap-2 font-body text-body-sm text-light-on-surface-variant cursor-pointer">
                    <input
                      type="checkbox"
                      checked={consent}
                      onChange={(e) => setConsent(e.target.checked)}
                      className="mt-1 rounded border-light-outline-variant text-light-primary"
                    />
                    <span>
                      I consent to ScamShield storing my email and masked community reports (retained up to 180 days; deletable anytime).
                    </span>
                  </label>
                )}

                {mode === "forgot" && (
                  <button
                    type="button"
                    onClick={() => setMode("reset")}
                    className="self-start font-label text-label-sm text-light-primary hover:underline"
                  >
                    Already have a reset token? Enter it here
                  </button>
                )}

                {mode === "reset" && (
                  <>
                    <div className="flex flex-col gap-1">
                      <label className="font-label text-label-sm text-light-on-surface">
                        15-minute reset token
                      </label>
                      <input
                        type="text"
                        required
                        value={resetToken}
                        onChange={(e) => setResetToken(e.target.value)}
                        className="w-full rounded border border-light-outline-variant bg-light-surface-container-lowest px-3 py-2 font-mono text-body-sm focus:border-light-primary focus:outline-none"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="font-label text-label-sm text-light-on-surface">
                        New password (min 8 characters)
                      </label>
                      <input
                        type="password"
                        required
                        minLength={8}
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        className="w-full rounded border border-light-outline-variant bg-light-surface-container-lowest px-3 py-2 font-body text-body-md focus:border-light-primary focus:outline-none"
                      />
                    </div>
                  </>
                )}

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full min-h-[44px] mt-1 px-4 py-2.5 rounded bg-light-primary text-light-on-primary font-label text-label-lg hover:bg-light-primary-container disabled:opacity-60"
                >
                  {mode === "login"
                    ? "Sign in"
                    : mode === "register"
                      ? "Create account"
                      : mode === "forgot"
                        ? "Send 15-minute reset link"
                        : "Update password"}
                </button>
              </form>
            </>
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
