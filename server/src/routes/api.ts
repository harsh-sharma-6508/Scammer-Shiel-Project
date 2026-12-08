import { Router } from "express";
import { z } from "zod";
import { db, logSecurityEvent } from "../db/database.ts";
import {
  attachSessionMiddleware,
  checkLimiter,
  clearHardenedCookie,
  reportLimiter,
  requireAuth,
  requireModerator,
  SESSION_COOKIE_NAME,
  type AuthedRequest,
} from "../middleware/security.ts";
import { extractTextFromImageBuffer, raiseOnlyRiskLevel, runAiExplainer } from "../services/ai.ts";
import { hashIpForLog, hmacIndicator } from "../services/crypto.ts";
import { checkLinks } from "../services/links.ts";
import { maskAndExtractServer, maskDisplayPhone, maskDisplayUpi } from "../services/mask.ts";
import { evaluateRules, type RiskLevel } from "../services/rules.ts";

export const apiRouter = Router();

const CheckBodySchema = z.object({
  text: z.string().trim().min(1).max(4000),
  lang: z.enum(["en", "hi", "mr"]).default("en"),
});

const OcrBodySchema = z.object({
  imageBase64: z.string().min(16).max(3_000_000),
});

const FeedbackBodySchema = z.object({
  riskLevel: z.enum(["low", "medium", "high"]),
  scamType: z.string().trim().min(1).max(100),
  kind: z.enum(["wrong_verdict", "dispute"]),
  reason: z.string().trim().min(4).max(500),
  indicatorRef: z.string().trim().max(120).optional().default(""),
});

const ReportBodySchema = z.object({
  text: z.string().trim().min(8).max(2500),
  scamType: z.string().trim().min(2).max(80),
  consent: z.literal(true),
  challengeAnswer: z.number().int(),
  challengeExpected: z.number().int(),
});

const AdminReportActionSchema = z.object({
  action: z.enum(["approve", "reject", "merge"]),
  mergeTargetId: z.number().int().positive().optional(),
  note: z.string().trim().max(240).optional().default(""),
});

const LOW_LABELS: Record<"en" | "hi" | "mr", string> = {
  en: "No clear warning signs found",
  hi: "खतरे का कोई स्पष्ट संकेत नहीं मिला",
  mr: "धोक्याची कोणतीही स्पष्ट चिन्हे आढळली नाहीत",
};

const DISCLAIMERS: Record<"en" | "hi" | "mr", string> = {
  en: "Automated checks can be wrong. ScamShield helps you pause and decide — always verify directly via your official bank app or helpline.",
  hi: "स्वचालित जांच कभी-कभी गलत हो सकती है। हमेशा अपने आधिकारिक बैंक ऐप या हेल्पलाइन से स्वयं पुष्टि करें।",
  mr: "स्वयंचलित तपासणी कधीकधी चुकू शकते. नेहमी तुमच्या अधिकृत बँक अ‍ॅपद्वारे किंवा हेल्पलाइनवरून खात्री करा.",
};

const FALLBACK_ADVICE: Record<"en" | "hi" | "mr", Record<RiskLevel, string[]>> = {
  en: {
    high: [
      "Do not tap links, install apps, or enter any UPI PIN or OTP.",
      "Verify directly inside your official bank or service app (never via a link in the message).",
      "Block the sender and report to Chakshu on Sanchar Saathi, or call 1930 if money was lost.",
    ],
    medium: [
      "Pause before clicking or replying — verify the request through an official app or website you open yourself.",
      "Never share an OTP, PIN, or CVV, even if the sender claims to be bank support.",
    ],
    low: [
      "No clear warning signs were triggered, but automated checks can miss new tricks.",
      "Still verify independently before sending money or sharing personal details.",
    ],
  },
  hi: {
    high: [
      "किसी भी लिंक पर क्लिक न करें, ऐप इंस्टॉल न करें और OTP या UPI PIN न डालें।",
      "अपने आधिकारिक बैंक या सेवा ऐप में सीधे जाकर जांच करें।",
      "सेंडर को ब्लॉक करें और संचार साथी के चक्षु पोर्टल पर रिपोर्ट करें; पैसे कटे हों तो 1930 पर कॉल करें।",
    ],
    medium: [
      "क्लिक या जवाब देने से पहले रुकें और आधिकारिक ऐप या वेबसाइट से खुद जांचें।",
      "कभी भी OTP, PIN या CVV साझा न करें।",
    ],
    low: [
      "खतरे के कोई स्पष्ट संकेत नहीं मिले, लेकिन जांच हमेशा 100% सटीक नहीं होती।",
      "पैसे भेजने या निजी जानकारी देने से पहले स्वयं पुष्टि जरूर करें।",
    ],
  },
  mr: {
    high: [
      "कोणत्याही लिंकवर क्लिक करू नका, अ‍ॅप इन्स्टॉल करू नका आणि OTP किंवा UPI PIN टाकू नका.",
      "थेट तुमच्या अधिकृत बँक किंवा सेवा अ‍ॅपमध्ये जाऊन खात्री करा.",
      "पाठवणाऱ्याला ब्लॉक करा आणि संचार साथीच्या चक्षु पोर्टलवर तक्रार करा; पैसे गेले असल्यास 1930 वर कॉल करा.",
    ],
    medium: [
      "क्लिक किंवा उत्तर देण्यापूर्वी थांबा आणि अधिकृत अ‍ॅपवरून स्वतः तपासणी करा.",
      "कोणाशीही OTP, PIN किंवा CVV शेअर करू नका.",
    ],
    low: [
      "धोक्याची स्पष्ट चिन्हे आढळली नाहीत, तरीही स्वयंचलित तपासणी चुकू शकते.",
      "पैसे पाठवण्यापूर्वी किंवा माहिती देण्यापूर्वी स्वतः खात्री करा.",
    ],
  },
};

function detectImageMagicBytes(buf: Buffer): "image/png" | "image/jpeg" | "image/webp" | null {
  if (buf.length < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return "image/png";
  }
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  // WebP: RIFF....WEBP
  if (
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

apiRouter.get("/health", (_req, res) => {
  res.json({ ok: true });
});

apiRouter.post("/check", checkLimiter, async (req, res) => {
  const parsed = CheckBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Paste a valid message, link, or UPI ID (up to 4,000 characters)." });
    return;
  }

  const { text, lang } = parsed.data;

  // 1. Server-side PII masking & indicator extraction (never stores raw text)
  const masked = maskAndExtractServer(text);

  // 2. Link Checker (SSRF-safe text inspection + optional Safe Browsing)
  const linkSummary = await checkLinks(masked.indicators.urls, masked.indicators.domains);

  // 3. Deterministic Rule Engine + Community HMAC Lookup
  const ruleResult = evaluateRules(masked.maskedText, masked.indicators, linkSummary);

  // 4. AI Explainer (masked text only, raise-only risk policy, falls back cleanly)
  const aiOutput = await runAiExplainer(masked.maskedText, lang, ruleResult);

  const finalRiskLevel: RiskLevel = aiOutput
    ? raiseOnlyRiskLevel(ruleResult.riskLevel, aiOutput.suggestedRiskLevel)
    : ruleResult.riskLevel;

  const verdictTitle =
    finalRiskLevel === "low"
      ? LOW_LABELS[lang]
      : aiOutput?.verdictTitle ||
        (finalRiskLevel === "high"
          ? lang === "hi"
            ? "उच्च जोखिम — क्लिक या भुगतान न करें"
            : lang === "mr"
              ? "अत्यंत धोकादायक — क्लिक किंवा पेमेंट करू नका"
              : "High risk — Do not click or pay"
          : lang === "hi"
            ? "सावधानी बरतें — पहले पुष्टि करें"
            : lang === "mr"
              ? "सावध रहा — आधी खात्री करा"
              : "Use caution — Verify before acting");

  const scamType =
    finalRiskLevel === "low"
      ? LOW_LABELS[lang]
      : aiOutput?.scamType || ruleResult.suggestedScamType;

  const reasons =
    aiOutput && aiOutput.reasons.length > 0
      ? aiOutput.reasons.slice(0, 5)
      : ruleResult.matchedRules.map((r) => ({ title: r.title, detail: r.detail })).slice(0, 5);

  const nextSteps =
    aiOutput && aiOutput.advice.length > 0
      ? aiOutput.advice
      : FALLBACK_ADVICE[lang][finalRiskLevel];

  const summary =
    aiOutput?.summary ||
    (finalRiskLevel === "low"
      ? LOW_LABELS[lang]
      : ruleResult.matchedRules[0]?.detail ||
        "Verify the sender independently through an official app or website.");

  // Record ONLY anonymous check metadata (no raw message or PII)
  db.prepare(
    "INSERT INTO checks (input_type, risk_level, scam_type, score) VALUES (?, ?, ?, ?)"
  ).run(ruleResult.inputType, finalRiskLevel, scamType.slice(0, 80), ruleResult.score);

  const detectedArtifacts: Array<{ kind: "url" | "upi" | "phone" | "urgency"; value: string }> = [];
  for (const f of linkSummary.findings.slice(0, 3)) {
    detectedArtifacts.push({ kind: "url", value: f.domain });
  }
  for (const u of masked.indicators.upis.slice(0, 2)) {
    detectedArtifacts.push({ kind: "upi", value: u });
  }
  for (const p of masked.indicators.phones.slice(0, 2)) {
    detectedArtifacts.push({ kind: "phone", value: maskDisplayPhone(p) });
  }

  res.json({
    riskLevel: finalRiskLevel,
    score: ruleResult.score,
    verdictTitle,
    scamType,
    summary,
    redFlags: reasons,
    nextSteps,
    highlightedPhrases: ruleResult.highlightedPhrases,
    detectedArtifacts,
    communityHits: ruleResult.communityHits,
    totalCommunityReports: ruleResult.totalCommunityReports,
    safeBrowsingChecked: linkSummary.safeBrowsingChecked,
    safeBrowsingMatched: linkSummary.safeBrowsingMatched,
    aiUsed: Boolean(aiOutput),
    maskedCounts: {
      otp: masked.maskedOtpCount,
      phone: masked.maskedPhoneCount,
      email: masked.maskedEmailCount,
      number: masked.maskedNumberCount,
      total: masked.totalMasked,
    },
    disclaimer: DISCLAIMERS[lang],
  });
});

apiRouter.post("/ocr", checkLimiter, async (req, res) => {
  const parsed = OcrBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Upload a PNG, JPEG, or WebP screenshot up to 2 MB." });
    return;
  }

  const rawDataUrl = parsed.data.imageBase64.trim();
  const base64Payload = rawDataUrl.includes(",") ? rawDataUrl.split(",")[1] || "" : rawDataUrl;

  let buffer: Buffer;
  try {
    buffer = Buffer.from(base64Payload, "base64");
  } catch {
    res.status(400).json({ error: "Invalid image data." });
    return;
  }

  if (buffer.length === 0 || buffer.length > 2 * 1024 * 1024) {
    res.status(400).json({ error: "Image must be under 2 MB." });
    return;
  }

  const detectedMime = detectImageMagicBytes(buffer);
  if (!detectedMime) {
    logSecurityEvent("invalid_upload_magic", hashIpForLog(req.ip || ""), req.path, "Rejected non-image upload");
    res.status(400).json({ error: "Only valid PNG, JPEG, or WebP images are allowed." });
    return;
  }

  const { text, error } = await extractTextFromImageBuffer(buffer.toString("base64"), detectedMime);
  if (error) {
    res.status(502).json({ error });
    return;
  }

  const masked = maskAndExtractServer(text);
  res.json({
    extractedText: masked.maskedText,
    maskedCount: masked.totalMasked,
  });
});

apiRouter.get("/stats", (_req, res) => {
  const byScamType = db
    .prepare(
      `SELECT scam_type as name, COUNT(*) as count
       FROM checks
       WHERE risk_level IN ('medium', 'high')
       GROUP BY scam_type
       ORDER BY count DESC
       LIMIT 6`
    )
    .all() as Array<{ name: string; count: number }>;

  const weeklyTrend = db
    .prepare(
      `SELECT strftime('%Y-W%W', created_at) as week,
              SUM(CASE WHEN risk_level = 'high' THEN 1 ELSE 0 END) as high,
              SUM(CASE WHEN risk_level = 'medium' THEN 1 ELSE 0 END) as medium,
              SUM(CASE WHEN risk_level = 'low' THEN 1 ELSE 0 END) as low
       FROM checks
       GROUP BY week
       ORDER BY week ASC
       LIMIT 8`
    )
    .all() as Array<{ week: string; high: number; medium: number; low: number }>;

  const totals = db
    .prepare("SELECT COUNT(*) as totalChecks FROM checks")
    .get() as { totalChecks: number };

  const approvedReports = db
    .prepare("SELECT COUNT(*) as cnt FROM reports WHERE status = 'approved'")
    .get() as { cnt: number };

  const indicatorCount = db
    .prepare("SELECT COUNT(*) as cnt FROM indicators WHERE report_count > 0")
    .get() as { cnt: number };

  res.json({
    totalChecks: totals.totalChecks,
    totalApprovedReports: approvedReports.cnt,
    totalIndicators: indicatorCount.cnt,
    byScamType,
    weeklyTrend,
  });
});

apiRouter.get("/library", (_req, res) => {
  res.json({
    retentionPolicy: "Anonymous checks store zero raw message text. Approved community reports store only masked text and HMAC indicator counts for 180 days, or until you delete your account.",
    examples: [
      {
        id: "kyc-sms",
        category: "Bank KYC Phishing",
        sampleText:
          "Dear customer, your bank KYC is suspended today. Update immediately at http://bit.ly/3xKycVerify or call 98XXXXXX12 to avoid account block.",
        whyDangerous:
          "Combines urgent account-suspension fear with a shortened bit.ly link and a personal mobile number instead of an official bank domain or toll-free line.",
        safeRule: "Open your official bank app directly to check KYC status. Never tap shortened links in SMS.",
      },
      {
        id: "upi-collect",
        category: "UPI Collect / Cashback Fraud",
        sampleText:
          "Collect request of ₹4,500 from refund-help@okaxis. Enter your UPI PIN to receive your cashback.",
        whyDangerous:
          "Entering your UPI PIN ALWAYS debits money from your account. You never need to enter a PIN or accept a collect request to receive money.",
        safeRule: "Decline unexpected collect requests immediately and never enter a UPI PIN to receive funds.",
      },
      {
        id: "investment-task",
        category: "Investment & Trading Scam (76–77% of losses)",
        sampleText:
          "Join our VIP SEBI-registered stock & crypto group! Guaranteed 15% daily profit — double your money in 7 days.",
        whyDangerous:
          "Investment and prepaid task scams drive over three-quarters of reported cyber fraud losses. No legitimate investment guarantees fixed daily returns.",
        safeRule: "Verify brokers directly on sebi.gov.in and ignore guaranteed-return Telegram or WhatsApp groups.",
      },
      {
        id: "digital-arrest",
        category: "Digital Arrest / Authority Impersonation",
        sampleText:
          "FedEx / Mumbai Cyber Police: A parcel with illegal documents is linked to your Aadhaar. Stay on Skype video call under Digital Arrest or face immediate FIR.",
        whyDangerous:
          "Indian police, CBI, customs, and TRAI never conduct 'digital arrests' over video calls or ask you to transfer money to 'verify' innocence.",
        safeRule: "Hang up immediately. Verify any genuine notice at your local police station or call 1930.",
      },
      {
        id: "delivery-fee",
        category: "Fake Parcel Fee",
        sampleText:
          "India Post: Your parcel could not be delivered due to incomplete address. Update address & pay ₹15 at http://indpost-track.in/pay",
        whyDangerous:
          "Uses a lookalike domain (indpost-track.in instead of indiapost.gov.in) and a tiny ₹15 fee to capture your card or netbanking credentials.",
        safeRule: "Track parcels only on indiapost.gov.in or the courier's verified app.",
      },
    ],
    quiz: [
      {
        id: "q1",
        question: "Someone sends a ₹2,000 UPI request and says: 'Enter your UPI PIN to receive your refund.' What should you do?",
        options: [
          "Enter the PIN quickly so the refund arrives",
          "Decline it — entering a UPI PIN always sends money out",
          "Share your OTP instead of your PIN",
        ],
        correctIndex: 1,
        explanation: "You NEVER enter a UPI PIN to receive money. Accepting and entering your PIN sends ₹2,000 from your bank account to the scammer.",
      },
      {
        id: "q2",
        question: "An SMS warns your bank KYC is suspended today and gives a bit.ly link. What is the safest first step?",
        options: [
          "Tap the link and log in to check",
          "Call the 10-digit mobile number in the SMS",
          "Open your bank's official app directly (not from the link)",
        ],
        correctIndex: 2,
        explanation: "Shortened links hide fake websites, and banks do not use random 10-digit personal mobile numbers for support.",
      },
      {
        id: "q3",
        question: "A caller claiming to be from Cyber Police says you are under 'Digital Arrest' on video call. What is true?",
        options: [
          "Indian police never conduct 'digital arrests' over video calls",
          "You must stay on video call until you transfer a security deposit",
          "Sharing Aadhaar on video clears the case",
        ],
        correctIndex: 0,
        explanation: "Digital arrest is 100% fake. Disconnect the call and report the number on Chakshu (Sanchar Saathi) or dial 1930 if you paid.",
      },
    ],
  });
});

apiRouter.post("/feedback", reportLimiter, (req, res) => {
  const parsed = FeedbackBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Provide a brief reason (at least 4 characters)." });
    return;
  }
  const maskedReason = maskAndExtractServer(parsed.data.reason).maskedText;
  db.prepare(
    "INSERT INTO feedback (risk_level, scam_type, kind, reason, indicator_ref) VALUES (?, ?, ?, ?, ?)"
  ).run(
    parsed.data.riskLevel,
    parsed.data.scamType,
    parsed.data.kind,
    maskedReason,
    parsed.data.indicatorRef
  );
  res.status(201).json({ message: "Thank you — your feedback helps improve ScamShield." });
});

apiRouter.post("/reports", reportLimiter, attachSessionMiddleware, requireAuth, (req: AuthedRequest, res) => {
  const parsed = ReportBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: "Complete all fields, accept the consent notice, and solve the verification check.",
    });
    return;
  }

  if (parsed.data.challengeAnswer !== parsed.data.challengeExpected) {
    res.status(400).json({ error: "Human verification answer was incorrect. Please try again." });
    return;
  }

  const masked = maskAndExtractServer(parsed.data.text);
  const userId = req.user!.id;

  const insertReport = db
    .prepare(
      "INSERT INTO reports (user_id, masked_text, scam_type, status, consent_given) VALUES (?, ?, ?, 'pending', 1)"
    )
    .run(userId, masked.maskedText, parsed.data.scamType);

  const reportId = Number(insertReport.lastInsertRowid);

  // Link HMAC-hashed indicators (report_count stays untouched until a moderator approves)
  const upsertIndicator = db.prepare(
    `INSERT INTO indicators (type, value_hash, display_masked, report_count)
     VALUES (?, ?, ?, 0)
     ON CONFLICT(value_hash) DO NOTHING`
  );
  const selectIndicator = db.prepare("SELECT id FROM indicators WHERE value_hash = ?");
  const linkIndicator = db.prepare(
    "INSERT OR IGNORE INTO report_indicators (report_id, indicator_id) VALUES (?, ?)"
  );

  for (const upi of masked.indicators.upis) {
    const hash = hmacIndicator("upi", upi);
    upsertIndicator.run("upi", hash, maskDisplayUpi(upi));
    const ind = selectIndicator.get(hash) as { id: number } | undefined;
    if (ind) linkIndicator.run(reportId, ind.id);
  }
  for (const phone of masked.indicators.phones) {
    const hash = hmacIndicator("phone", phone);
    upsertIndicator.run("phone", hash, maskDisplayPhone(phone));
    const ind = selectIndicator.get(hash) as { id: number } | undefined;
    if (ind) linkIndicator.run(reportId, ind.id);
  }
  for (const dom of masked.indicators.domains) {
    const hash = hmacIndicator("domain", dom);
    upsertIndicator.run("domain", hash, dom);
    const ind = selectIndicator.get(hash) as { id: number } | undefined;
    if (ind) linkIndicator.run(reportId, ind.id);
  }

  res.status(201).json({
    id: reportId,
    status: "pending",
    message: "Report submitted for moderator review. Sensitive details were masked.",
  });
});

apiRouter.get("/admin/reports", attachSessionMiddleware, requireModerator, (_req, res) => {
  const reports = db
    .prepare(
      `SELECT r.id, r.masked_text, r.scam_type, r.status, r.merged_into_id, r.created_at,
              u.email as reporter_email
       FROM reports r
       JOIN users u ON u.id = r.user_id
       ORDER BY CASE WHEN r.status = 'pending' THEN 0 ELSE 1 END, r.created_at DESC
       LIMIT 50`
    )
    .all();

  const auditLogs = db
    .prepare(
      `SELECT a.id, a.action, a.target_id, a.note, a.created_at, u.email as moderator_email
       FROM audit_log a
       LEFT JOIN users u ON u.id = a.moderator_id
       ORDER BY a.created_at DESC
       LIMIT 25`
    )
    .all();

  const securityEvents = db
    .prepare(
      `SELECT id, event_type, ip_hash, path, detail, created_at
       FROM security_events
       ORDER BY created_at DESC
       LIMIT 25`
    )
    .all();

  res.json({ reports, auditLogs, securityEvents });
});

apiRouter.patch("/admin/reports/:id", attachSessionMiddleware, requireModerator, (req: AuthedRequest, res) => {
  const reportId = Number(req.params.id);
  if (!Number.isInteger(reportId) || reportId <= 0) {
    res.status(400).json({ error: "Invalid report ID." });
    return;
  }

  const parsed = AdminReportActionSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Invalid moderation action." });
    return;
  }

  const existing = db.prepare("SELECT id, status FROM reports WHERE id = ?").get(reportId) as
    | { id: number; status: string }
    | undefined;
  if (!existing) {
    res.status(404).json({ error: "Report not found." });
    return;
  }

  const { action, mergeTargetId, note } = parsed.data;
  const moderatorId = req.user!.id;

  if (action === "approve") {
    db.prepare("UPDATE reports SET status = 'approved' WHERE id = ?").run(reportId);
    if (existing.status !== "approved") {
      db.prepare(
        `UPDATE indicators
         SET report_count = report_count + 1
         WHERE id IN (SELECT indicator_id FROM report_indicators WHERE report_id = ?)`
      ).run(reportId);
    }
  } else if (action === "reject") {
    db.prepare("UPDATE reports SET status = 'rejected' WHERE id = ?").run(reportId);
  } else if (action === "merge") {
    if (!mergeTargetId || mergeTargetId === reportId) {
      res.status(400).json({ error: "Provide a valid target report ID to merge into." });
      return;
    }
    const target = db.prepare("SELECT id FROM reports WHERE id = ?").get(mergeTargetId) as
      | { id: number }
      | undefined;
    if (!target) {
      res.status(404).json({ error: "Target report not found." });
      return;
    }
    db.prepare("UPDATE reports SET status = 'merged', merged_into_id = ? WHERE id = ?").run(
      mergeTargetId,
      reportId
    );
  }

  db.prepare(
    "INSERT INTO audit_log (moderator_id, action, target_id, note) VALUES (?, ?, ?, ?)"
  ).run(moderatorId, action, reportId, note);

  res.json({ ok: true, id: reportId, action });
});

apiRouter.delete("/me", attachSessionMiddleware, requireAuth, (req: AuthedRequest, res) => {
  const userId = req.user!.id;
  db.prepare("DELETE FROM users WHERE id = ?").run(userId);
  clearHardenedCookie(req, res, SESSION_COOKIE_NAME, true);
  res.json({ message: "Your account and associated reports have been permanently deleted." });
});
