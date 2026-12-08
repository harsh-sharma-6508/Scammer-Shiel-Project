import { Router } from "express";
import { z } from "zod";
import { db, logSecurityEvent } from "../db/database.ts";
import {
  attachSessionMiddleware,
  authLimiter,
  clearHardenedCookie,
  issueCsrfToken,
  requireAuth,
  SESSION_COOKIE_NAME,
  setHardenedCookie,
  type AuthedRequest,
} from "../middleware/security.ts";
import {
  generateOpaqueToken,
  hashIpForLog,
  hashPassword,
  hashToken,
  safeTimingEqual,
  signCookieValue,
  verifyPassword,
} from "../services/crypto.ts";

export const authRouter = Router();

const RegisterSchema = z.object({
  email: z.string().trim().email().max(180),
  password: z.string().min(8).max(128),
  consent: z.literal(true),
});

const LoginSchema = z.object({
  email: z.string().trim().email().max(180),
  password: z.string().min(1).max(128),
});

const ForgotSchema = z.object({
  email: z.string().trim().email().max(180),
});

const ResetSchema = z.object({
  token: z.string().min(32).max(128),
  newPassword: z.string().min(8).max(128),
});

const ClaimModeratorSchema = z.object({
  passcode: z.string().min(8).max(128).optional(),
});

function createSessionForUser(userId: number): string {
  const rawToken = generateOpaqueToken(32);
  const tokenHash = hashToken(rawToken);
  db.prepare(
    "INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', '+7 days'))"
  ).run(userId, tokenHash);
  return signCookieValue(rawToken);
}

authRouter.get("/csrf", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const csrfToken = issueCsrfToken(req, res);
  res.json({ csrfToken });
});

authRouter.get("/me", attachSessionMiddleware, (req: AuthedRequest, res) => {
  res.setHeader("Cache-Control", "no-store");
  const modCount = db
    .prepare("SELECT COUNT(*) as cnt FROM users WHERE role = 'moderator'")
    .get() as { cnt: number };
  const hasModeratorEnv = Boolean(process.env.MODERATOR_SETUP_KEY?.trim());
  res.json({
    user: req.user || null,
    moderatorClaimAvailable: modCount.cnt === 0 || hasModeratorEnv,
  });
});

authRouter.post("/register", authLimiter, async (req, res) => {
  const parsed = RegisterSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: "Provide a valid email, a password of at least 8 characters, and accept the privacy notice.",
    });
    return;
  }

  const email = parsed.data.email.toLowerCase();
  const existing = db.prepare("SELECT id FROM users WHERE email = ?").get(email) as
    | { id: number }
    | undefined;
  if (existing) {
    res.status(409).json({ error: "An account with this email already exists." });
    return;
  }

  const passwordHash = await hashPassword(parsed.data.password);
  // Least-privilege: self-registration ALWAYS creates 'reporter' role
  const insertResult = db
    .prepare(
      "INSERT INTO users (email, password_hash, role, consent_accepted_at) VALUES (?, ?, 'reporter', datetime('now'))"
    )
    .run(email, passwordHash);

  const userId = Number(insertResult.lastInsertRowid);
  const signedSid = createSessionForUser(userId);
  setHardenedCookie(req, res, SESSION_COOKIE_NAME, signedSid, {
    httpOnly: true,
    maxAgeSeconds: 60 * 60 * 24 * 7,
  });

  res.status(201).json({
    user: { id: userId, email, role: "reporter" },
  });
});

authRouter.post("/login", authLimiter, async (req, res) => {
  const parsed = LoginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Enter a valid email and password." });
    return;
  }

  const email = parsed.data.email.toLowerCase();
  const user = db
    .prepare("SELECT id, email, password_hash, role FROM users WHERE email = ?")
    .get(email) as
    | { id: number; email: string; password_hash: string; role: "reporter" | "moderator" }
    | undefined;

  if (!user || !(await verifyPassword(parsed.data.password, user.password_hash))) {
    logSecurityEvent("failed_login", hashIpForLog(req.ip || ""), req.path, "Invalid credentials");
    res.status(401).json({ error: "Invalid email or password." });
    return;
  }

  const signedSid = createSessionForUser(user.id);
  setHardenedCookie(req, res, SESSION_COOKIE_NAME, signedSid, {
    httpOnly: true,
    maxAgeSeconds: 60 * 60 * 24 * 7,
  });

  res.json({
    user: { id: user.id, email: user.email, role: user.role },
  });
});

authRouter.post("/logout", attachSessionMiddleware, (req: AuthedRequest, res) => {
  const cookieHeader = req.headers.cookie || "";
  const sidMatch = cookieHeader.match(new RegExp(`${SESSION_COOKIE_NAME}=([^;]+)`));
  if (sidMatch?.[1]) {
    try {
      const decoded = decodeURIComponent(sidMatch[1]);
      const dotIdx = decoded.lastIndexOf(".");
      if (dotIdx > 0) {
        const rawToken = decoded.slice(0, dotIdx);
        db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashToken(rawToken));
      }
    } catch {
      // Ignore malformed cookie
    }
  }
  clearHardenedCookie(req, res, SESSION_COOKIE_NAME, true);
  res.json({ ok: true });
});

/**
 * First-run moderator claim or env-key moderator elevation:
 * - If MODERATOR_SETUP_KEY is set in process.env, requires exact timing-safe match.
 * - Otherwise, if NO moderator exists yet in the database, atomically grants the signed-in
 *   user moderator role once (and locks out future unauthenticated claims).
 */
authRouter.post("/claim-moderator", authLimiter, attachSessionMiddleware, requireAuth, (req: AuthedRequest, res) => {
  const user = req.user!;
  if (user.role === "moderator") {
    res.json({ user });
    return;
  }

  const parsed = ClaimModeratorSchema.safeParse(req.body || {});
  if (!parsed.success) {
    res.status(400).json({ error: "Invalid request." });
    return;
  }

  const envKey = process.env.MODERATOR_SETUP_KEY?.trim();
  if (envKey) {
    const provided = parsed.data.passcode?.trim() || "";
    if (!provided || !safeTimingEqual(provided, envKey)) {
      logSecurityEvent(
        "moderator_claim_failed",
        hashIpForLog(req.ip || ""),
        req.path,
        `User ${user.id} supplied wrong moderator key`
      );
      res.status(403).json({ error: "Invalid moderator setup key." });
      return;
    }
  } else {
    const modCount = db
      .prepare("SELECT COUNT(*) as cnt FROM users WHERE role = 'moderator'")
      .get() as { cnt: number };
    if (modCount.cnt > 0) {
      logSecurityEvent(
        "moderator_claim_locked",
        hashIpForLog(req.ip || ""),
        req.path,
        `User ${user.id} tried claiming already-claimed moderator role`
      );
      res.status(403).json({
        error: "Moderator role is already claimed. Configure MODERATOR_SETUP_KEY to add more moderators.",
      });
      return;
    }
  }

  db.prepare("UPDATE users SET role = 'moderator' WHERE id = ?").run(user.id);
  db.prepare(
    "INSERT INTO audit_log (moderator_id, action, target_id, note) VALUES (?, 'claim_moderator', ?, 'Moderator role activated')"
  ).run(user.id, user.id);

  res.json({
    user: { id: user.id, email: user.email, role: "moderator" },
  });
});

authRouter.post("/forgot", authLimiter, (req, res) => {
  const parsed = ForgotSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Enter a valid email address." });
    return;
  }

  const email = parsed.data.email.toLowerCase();
  const user = db.prepare("SELECT id FROM users WHERE email = ?").get(email) as
    | { id: number }
    | undefined;

  if (user) {
    const rawResetToken = generateOpaqueToken(32);
    const tokenHash = hashToken(rawResetToken);
    db.prepare(
      "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', '+15 minutes'))"
    ).run(user.id, tokenHash);

    if (process.env.NODE_ENV !== "production") {
      // Logged only on server stdout during local preview when no SMTP server is configured; never returned in HTTP response
      console.info(`[ScamShield Preview] Password reset token for user #${user.id} (expires in 15m): ${rawResetToken}`);
    }
  }

  // Always return generic response to prevent account enumeration
  res.json({
    message:
      "If an account exists for that email, a 15-minute password reset link has been issued.",
  });
});

authRouter.post("/reset", authLimiter, async (req, res) => {
  const parsed = ResetSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: "Provide a valid reset token and a new password of at least 8 characters.",
    });
    return;
  }

  const tokenHash = hashToken(parsed.data.token.trim());
  const row = db
    .prepare(
      `SELECT id, user_id
       FROM password_reset_tokens
       WHERE token_hash = ? AND used = 0 AND datetime(expires_at) > datetime('now')`
    )
    .get(tokenHash) as { id: number; user_id: number } | undefined;

  if (!row) {
    logSecurityEvent("invalid_reset_token", hashIpForLog(req.ip || ""), req.path, "Expired or invalid reset token");
    res.status(400).json({ error: "This reset token is invalid or has expired." });
    return;
  }

  const newHash = await hashPassword(parsed.data.newPassword);
  db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(newHash, row.user_id);
  db.prepare("UPDATE password_reset_tokens SET used = 1 WHERE id = ?").run(row.id);
  // Revoke all existing sessions on password reset
  db.prepare("DELETE FROM sessions WHERE user_id = ?").run(row.user_id);

  res.json({ message: "Password updated. Sign in with your new password." });
});
