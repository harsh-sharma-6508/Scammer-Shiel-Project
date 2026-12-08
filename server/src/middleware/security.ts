import type { NextFunction, Request, Response } from "express";
import rateLimit from "express-rate-limit";
import { db, logSecurityEvent } from "../db/database.ts";
import {
  generateOpaqueToken,
  hashIpForLog,
  hashToken,
  safeTimingEqual,
  signCookieValue,
  verifySignedCookieValue,
} from "../services/crypto.ts";

export interface AuthenticatedUser {
  id: number;
  email: string;
  role: "reporter" | "moderator";
}

export interface AuthedRequest extends Request {
  user?: AuthenticatedUser;
}

export const SESSION_COOKIE_NAME = "scamshield_sid";
export const CSRF_COOKIE_NAME = "scamshield_csrf";

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

export function isHttpsRequest(req: Request): boolean {
  if (req.secure) return true;
  const proto = req.headers["x-forwarded-proto"];
  if (typeof proto === "string") {
    return proto.split(",")[0]?.trim().toLowerCase() === "https";
  }
  return false;
}

export function setHardenedCookie(
  req: Request,
  res: Response,
  name: string,
  value: string,
  options: { httpOnly: boolean; maxAgeSeconds: number }
) {
  const secure = isHttpsRequest(req);
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    "Path=/",
    `Max-Age=${options.maxAgeSeconds}`,
    secure ? "SameSite=None" : "SameSite=Lax",
  ];
  if (options.httpOnly) parts.push("HttpOnly");
  if (secure) {
    parts.push("Secure");
    parts.push("Partitioned");
  }
  res.append("Set-Cookie", parts.join("; "));
}

export function clearHardenedCookie(req: Request, res: Response, name: string, httpOnly: boolean) {
  const secure = isHttpsRequest(req);
  const parts = [
    `${name}=`,
    "Path=/",
    "Max-Age=0",
    secure ? "SameSite=None" : "SameSite=Lax",
  ];
  if (httpOnly) parts.push("HttpOnly");
  if (secure) {
    parts.push("Secure");
    parts.push("Partitioned");
  }
  res.append("Set-Cookie", parts.join("; "));
}

export function enforceHttpsMiddleware(req: Request, res: Response, next: NextFunction) {
  if (process.env.NODE_ENV === "production") {
    const proto = req.headers["x-forwarded-proto"];
    const host = String(req.headers["x-forwarded-host"] || req.headers.host || "");
    const isLocal = host.startsWith("localhost") || host.startsWith("127.0.0.1");
    if (!isLocal && typeof proto === "string" && proto.toLowerCase() === "http") {
      res.redirect(301, `https://${host}${req.originalUrl}`);
      return;
    }
  }
  next();
}

export function blockExposedFilesMiddleware(req: Request, res: Response, next: NextFunction) {
  const p = req.path.toLowerCase();
  const forbidden =
    p.startsWith("/.env") ||
    p.startsWith("/.git") ||
    p.startsWith("/data/") ||
    p === "/data" ||
    p.startsWith("/design/") ||
    p === "/design" ||
    p.startsWith("/server") ||
    p === "/package.json" ||
    p === "/package-lock.json" ||
    p === "/bun.lock" ||
    p === "/tsconfig.json" ||
    p === "/vite.config.ts" ||
    p === "/walkthrough.md" ||
    /\.(db|sqlite|sqlite3|env|log|bak|sql)$/i.test(p);

  if (forbidden) {
    logSecurityEvent("exposed_file_probe", hashIpForLog(req.ip || ""), req.path, "Blocked sensitive path probe");
    res.status(404).json({ error: "Not found" });
    return;
  }
  next();
}

function buildAllowedOrigins(req: Request): Set<string> {
  const allowed = new Set<string>([
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "https://localhost:3000",
  ]);
  const appUrl = process.env.APP_URL?.trim();
  if (appUrl && appUrl !== "MY_APP_URL") {
    try {
      allowed.add(new URL(appUrl).origin);
    } catch {
      // Ignore malformed APP_URL
    }
  }
  const extra = process.env.ALLOWED_ORIGINS?.trim();
  if (extra) {
    for (const item of extra.split(",")) {
      const trimmed = item.trim();
      if (trimmed) allowed.add(trimmed);
    }
  }
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "").trim();
  if (host) {
    allowed.add(`https://${host}`);
    allowed.add(`http://${host}`);
  }
  return allowed;
}

export function corsAllowlistMiddleware(req: Request, res: Response, next: NextFunction) {
  const origin = req.headers.origin;
  if (!origin) {
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
    next();
    return;
  }

  const allowedOrigins = buildAllowedOrigins(req);
  if (!allowedOrigins.has(origin)) {
    logSecurityEvent("cors_rejected", hashIpForLog(req.ip || ""), req.path, `Origin rejected: ${origin}`);
    res.status(403).json({ error: "Origin not allowed" });
    return;
  }

  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Credentials", "true");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token, Authorization");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");

  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }
  next();
}

export function issueCsrfToken(req: Request, res: Response): string {
  const cookies = parseCookies(req.headers.cookie);
  const existing = verifySignedCookieValue(cookies[CSRF_COOKIE_NAME]);
  if (existing) {
    return cookies[CSRF_COOKIE_NAME] as string;
  }
  const raw = generateOpaqueToken(24);
  const signed = signCookieValue(raw);
  setHardenedCookie(req, res, CSRF_COOKIE_NAME, signed, {
    httpOnly: false,
    maxAgeSeconds: 60 * 60 * 24,
  });
  return signed;
}

const STATELESS_PUBLIC_PATHS = new Set(["/check", "/ocr", "/feedback"]);

export function csrfProtectionMiddleware(req: Request, res: Response, next: NextFunction) {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    next();
    return;
  }

  // Verify Origin when present against allowlist
  const origin = req.headers.origin;
  if (origin) {
    const allowedOrigins = buildAllowedOrigins(req);
    if (!allowedOrigins.has(origin)) {
      logSecurityEvent("csrf_origin_mismatch", hashIpForLog(req.ip || ""), req.path, `Origin: ${origin}`);
      res.status(403).json({ error: "Invalid request origin" });
      return;
    }
  }

  // Stateless public check/OCR/feedback routes do not rely on auth cookies;
  // enforcing Origin allowlist + application/json prevents cross-site form CSRF
  // without breaking across server restarts or partitioned iframe cookies.
  if (STATELESS_PUBLIC_PATHS.has(req.path)) {
    const contentType = String(req.headers["content-type"] || "").toLowerCase();
    if (!contentType.includes("application/json")) {
      res.status(415).json({ error: "Content-Type must be application/json." });
      return;
    }
    next();
    return;
  }

  // Require signed X-CSRF-Token header for all auth, report, and admin mutations
  const headerToken = req.headers["x-csrf-token"];
  if (typeof headerToken !== "string" || !verifySignedCookieValue(headerToken)) {
    logSecurityEvent("csrf_missing_or_invalid", hashIpForLog(req.ip || ""), req.path, "Missing or invalid CSRF token");
    res.status(403).json({ error: "Invalid or missing CSRF token. Refresh and try again." });
    return;
  }

  const cookies = parseCookies(req.headers.cookie);
  const cookieToken = cookies[CSRF_COOKIE_NAME];
  if (cookieToken && !safeTimingEqual(cookieToken, headerToken)) {
    logSecurityEvent("csrf_cookie_mismatch", hashIpForLog(req.ip || ""), req.path, "CSRF cookie mismatch");
    res.status(403).json({ error: "CSRF token mismatch. Refresh and try again." });
    return;
  }

  next();
}

export function attachSessionMiddleware(req: AuthedRequest, _res: Response, next: NextFunction) {
  const cookies = parseCookies(req.headers.cookie);
  const signedSid = cookies[SESSION_COOKIE_NAME];
  const rawToken = verifySignedCookieValue(signedSid);

  if (rawToken) {
    const tokenHash = hashToken(rawToken);
    const row = db
      .prepare(
        `SELECT u.id, u.email, u.role
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ? AND datetime(s.expires_at) > datetime('now')`
      )
      .get(tokenHash) as { id: number; email: string; role: "reporter" | "moderator" } | undefined;

    if (row) {
      req.user = row;
    }
  }

  next();
}

export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.user) {
    logSecurityEvent("unauthenticated_access", hashIpForLog(req.ip || ""), req.path, "Auth required");
    res.status(401).json({ error: "Sign in required." });
    return;
  }
  next();
}

export function requireModerator(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.user) {
    logSecurityEvent("unauthenticated_admin_access", hashIpForLog(req.ip || ""), req.path, "Admin auth required");
    res.status(401).json({ error: "Sign in required." });
    return;
  }
  if (req.user.role !== "moderator") {
    logSecurityEvent(
      "forbidden_admin_access",
      hashIpForLog(req.ip || ""),
      req.path,
      `User ${req.user.id} attempted moderator route`
    );
    res.status(403).json({ error: "Moderator privileges required." });
    return;
  }
  next();
}

function makeRateLimiter(windowMs: number, limit: number, eventName: string) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    handler: (req, res) => {
      logSecurityEvent(eventName, hashIpForLog(req.ip || ""), req.path, "Rate limit exceeded");
      res.status(429).json({
        error: "Too many requests. Please wait a few minutes before trying again.",
      });
    },
  });
}

export const globalApiLimiter = makeRateLimiter(15 * 60 * 1000, 120, "rate_limit_global");
export const checkLimiter = makeRateLimiter(15 * 60 * 1000, 30, "rate_limit_check");
export const authLimiter = makeRateLimiter(15 * 60 * 1000, 10, "rate_limit_auth");
export const reportLimiter = makeRateLimiter(15 * 60 * 1000, 15, "rate_limit_report");
