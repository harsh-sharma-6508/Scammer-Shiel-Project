import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { hmacIndicator } from "../services/crypto.ts";

const dataDir = path.resolve(process.cwd(), "data");
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
}

const dbPath = path.join(dataDir, "scamshield.db");
export const db = new DatabaseSync(dbPath);

try {
  fs.chmodSync(dbPath, 0o600);
} catch {
  // Ignore chmod errors on platforms that do not support POSIX file modes
}

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('reporter', 'moderator')) DEFAULT 'reporter',
    consent_accepted_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    input_type TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
    scam_type TEXT NOT NULL,
    score INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    masked_text TEXT NOT NULL,
    scam_type TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'merged')) DEFAULT 'pending',
    merged_into_id INTEGER REFERENCES reports(id) ON DELETE SET NULL,
    consent_given INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL CHECK (type IN ('upi', 'phone', 'domain')),
    value_hash TEXT NOT NULL UNIQUE,
    display_masked TEXT NOT NULL,
    report_count INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS report_indicators (
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
    PRIMARY KEY (report_id, indicator_id)
  );

  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    moderator_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    target_id INTEGER NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    risk_level TEXT NOT NULL,
    scam_type TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('wrong_verdict', 'dispute')),
    reason TEXT NOT NULL,
    indicator_ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    path TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

function seedInitialTelemetry() {
  const existingChecks = db.prepare("SELECT COUNT(*) as cnt FROM checks").get() as { cnt: number };
  if (existingChecks.cnt === 0) {
    const insertCheck = db.prepare(
      "INSERT INTO checks (input_type, risk_level, scam_type, score, created_at) VALUES (?, ?, ?, ?, datetime('now', ?))"
    );
    const seedChecks: Array<[string, string, string, number, string]> = [
      ["message", "high", "Bank KYC Phishing", 65, "-18 days"],
      ["upi", "high", "UPI Collect Fraud", 55, "-16 days"],
      ["url", "high", "Fake Delivery Fee", 60, "-15 days"],
      ["message", "high", "Investment & Trading Scam", 60, "-14 days"],
      ["message", "medium", "Urgent Alert", 30, "-12 days"],
      ["message", "high", "Bank KYC Phishing", 70, "-10 days"],
      ["message", "high", "Investment & Trading Scam", 65, "-9 days"],
      ["url", "high", "Fake Delivery Fee", 55, "-7 days"],
      ["upi", "high", "UPI Collect Fraud", 55, "-6 days"],
      ["message", "high", "Digital Arrest Impersonation", 70, "-5 days"],
      ["message", "low", "No clear warning signs found", 5, "-4 days"],
      ["message", "high", "Bank KYC Phishing", 65, "-3 days"],
      ["message", "high", "Investment & Trading Scam", 65, "-2 days"],
      ["url", "medium", "Shortened Link Check", 35, "-1 days"],
    ];
    for (const row of seedChecks) {
      insertCheck.run(...row);
    }
  }

  const existingIndicators = db.prepare("SELECT COUNT(*) as cnt FROM indicators").get() as { cnt: number };
  if (existingIndicators.cnt === 0) {
    const insertInd = db.prepare(
      "INSERT INTO indicators (type, value_hash, display_masked, report_count) VALUES (?, ?, ?, ?)"
    );
    const syntheticIndicators: Array<["upi" | "domain" | "phone", string, string, number]> = [
      ["upi", "refund-help@okaxis", "ref***@okaxis", 4],
      ["domain", "indpost-track.in", "indpost-track.in", 5],
      ["domain", "sbi-kyc-update.in", "sbi-kyc-update.in", 6],
    ];
    for (const [type, rawVal, maskedDisplay, count] of syntheticIndicators) {
      insertInd.run(type, hmacIndicator(type, rawVal), maskedDisplay, count);
    }
  }
}

seedInitialTelemetry();

export function logSecurityEvent(
  eventType: string,
  ipHash: string,
  reqPath: string,
  detail: string
) {
  try {
    db.prepare(
      "INSERT INTO security_events (event_type, ip_hash, path, detail) VALUES (?, ?, ?, ?)"
    ).run(eventType, ipHash, reqPath.slice(0, 120), detail.slice(0, 240));
  } catch {
    // Never crash request flow on telemetry write failure
  }
}
