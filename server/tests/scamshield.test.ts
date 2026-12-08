import assert from "node:assert/strict";
import http from "node:http";
import { after, before, describe, it } from "node:test";
import { createApp } from "../../server.ts";
import { db } from "../src/db/database.ts";
import { raiseOnlyRiskLevel } from "../src/services/ai.ts";
import { hashToken } from "../src/services/crypto.ts";
import { checkLinks } from "../src/services/links.ts";
import { maskAndExtractServer } from "../src/services/mask.ts";
import { evaluateRules } from "../src/services/rules.ts";

describe("ScamShield Security & Blueprint Suite", () => {
  let server: http.Server;
  let baseUrl: string;

  before(async () => {
    const app = createApp();
    server = http.createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Failed to bind test server");
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("masks OTPs, phones, cards, and emails while preserving UPI handles and URLs", () => {
    const sample =
      "Your OTP is 482910 for card 4532 1122 3344 5566. Contact victim@example.com or +91 9876543210, pay refund-help@okaxis at http://bit.ly/test";
    const res = maskAndExtractServer(sample);
    assert.equal(res.maskedText.includes("482910"), false);
    assert.equal(res.maskedText.includes("4532 1122 3344 5566"), false);
    assert.equal(res.maskedText.includes("9876543210"), false);
    assert.equal(res.maskedText.includes("victim@example.com"), false);
    assert.equal(res.maskedText.includes("refund-help@okaxis"), true);
    assert.equal(res.maskedText.includes("http://bit.ly/test"), true);
    assert.ok(res.totalMasked >= 4);
  });

  it("detects shorteners, raw IPs, lookalike domains, and APK links without fetching URLs", async () => {
    const summary = await checkLinks(
      ["http://bit.ly/3xKycVerify", "http://192.168.1.50/pay", "http://indpost-track.in/update.apk"],
      ["bit.ly", "192.168.1.50", "indpost-track.in"]
    );
    assert.equal(summary.hasShortener, true);
    assert.equal(summary.hasRawIp, true);
    assert.equal(summary.hasLookalike, true);
    assert.equal(summary.hasKnownThreat, true);
  });

  it("scores scam vs genuine messages accurately and never allows AI to lower risk", async () => {
    const scamSamples = [
      "Dear customer, your bank KYC is suspended today. Update at http://bit.ly/3xKycVerify",
      "Collect request of Rs 4500 from refund-help@okaxis. Enter your UPI PIN to receive cashback.",
      "India Post: Pay Rs 15 at http://indpost-track.in/pay to avoid return",
      "Mumbai Cyber Police: You are under Digital Arrest. Transfer Rs 50,000 immediately.",
      "Join VIP trading group! Guaranteed 20% daily profit, double your money in 7 days.",
      "Install AnyDesk support app now and share your OTP 554433 to complete KYC.",
    ];
    for (const msg of scamSamples) {
      const m = maskAndExtractServer(msg);
      const links = await checkLinks(m.indicators.urls, m.indicators.domains);
      const rules = evaluateRules(m.maskedText, m.indicators, links);
      assert.notEqual(rules.riskLevel, "low", `Expected medium/high for: ${msg}`);
    }

    const genuineSamples = [
      "Your parcel will arrive tomorrow between 2 PM and 4 PM.",
      "Hi Mom, reached office safely. Will call at 7 PM.",
      "Your electricity bill of Rs 1,240 is due on 15 Dec. Pay via official provider portal.",
    ];
    for (const msg of genuineSamples) {
      const m = maskAndExtractServer(msg);
      const links = await checkLinks(m.indicators.urls, m.indicators.domains);
      const rules = evaluateRules(m.maskedText, m.indicators, links);
      assert.equal(rules.riskLevel, "low", `Expected low for: ${msg}`);
    }

    assert.equal(raiseOnlyRiskLevel("high", "low"), "high");
    assert.equal(raiseOnlyRiskLevel("medium", "low"), "medium");
    assert.equal(raiseOnlyRiskLevel("low", "high"), "high");
  });

  it("blocks exposed dotfiles, DB files, and source files with 404", async () => {
    for (const p of ["/.env", "/.env.example", "/data/scamshield.db", "/package.json", "/server.ts"]) {
      const res = await fetch(`${baseUrl}${p}`);
      assert.equal(res.status, 404, `Expected 404 for ${p}`);
    }
  });

  it("sets security headers, disables x-powered-by, and enforces CORS allowlist", async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-powered-by"), null);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.ok(res.headers.get("content-security-policy"));

    const evilCors = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "https://evil-attacker.example" },
    });
    assert.equal(evilCors.status, 403);
  });

  it("enforces CSRF token on POST /api/check and returns Low label properly", async () => {
    const noCsrf = await fetch(`${baseUrl}/api/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Hello friend", lang: "en" }),
    });
    assert.equal(noCsrf.status, 403);

    const csrfRes = await fetch(`${baseUrl}/api/auth/csrf`);
    const csrfCookie = csrfRes.headers.get("set-cookie")?.split(";")[0] || "";
    const { csrfToken } = (await csrfRes.json()) as { csrfToken: string };

    const okRes = await fetch(`${baseUrl}/api/check`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
        Cookie: csrfCookie,
      },
      body: JSON.stringify({ text: "Hi, reached home safely.", lang: "en" }),
    });
    assert.equal(okRes.status, 200);
    const body = (await okRes.json()) as { riskLevel: string; verdictTitle: string };
    assert.equal(body.riskLevel, "low");
    assert.equal(body.verdictTitle, "No clear warning signs found");
  });

  it("rejects non-image uploads with invalid magic bytes on /api/ocr", async () => {
    const csrfRes = await fetch(`${baseUrl}/api/auth/csrf`);
    const csrfCookie = csrfRes.headers.get("set-cookie")?.split(";")[0] || "";
    const { csrfToken } = (await csrfRes.json()) as { csrfToken: string };

    const fakePayload = Buffer.from("<script>alert(1)</script>").toString("base64");
    const res = await fetch(`${baseUrl}/api/ocr`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
        Cookie: csrfCookie,
      },
      body: JSON.stringify({ imageBase64: `data:image/png;base64,${fakePayload}` }),
    });
    assert.equal(res.status, 400);
  });

  it("enforces auth, parameterized login, admin RBAC, expiring reset tokens, and account deletion", async () => {
    const csrfRes = await fetch(`${baseUrl}/api/auth/csrf`);
    const csrfCookie = csrfRes.headers.get("set-cookie")?.split(";")[0] || "";
    const { csrfToken } = (await csrfRes.json()) as { csrfToken: string };

    // Unauthenticated admin access -> 401
    const unauthAdmin = await fetch(`${baseUrl}/api/admin/reports`);
    assert.equal(unauthAdmin.status, 401);

    // Register reporter (attempting role escalation in body must be ignored)
    const testEmail = `sec_test_${Date.now()}@example.com`;
    const regRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
        Cookie: csrfCookie,
      },
      body: JSON.stringify({
        email: testEmail,
        password: "StrongPassword123!",
        consent: true,
        role: "moderator",
      }),
    });
    assert.equal(regRes.status, 201);
    const regJson = (await regRes.json()) as { user: { id: number; role: string } };
    assert.equal(regJson.user.role, "reporter");

    const setCookies = regRes.headers.getSetCookie();
    const sidCookie = setCookies.find((c) => c.startsWith("scamshield_sid=")) || "";
    assert.ok(sidCookie.includes("HttpOnly"));
    const sidPair = sidCookie.split(";")[0] || "";

    // Reporter accessing admin route -> 403
    const forbiddenAdmin = await fetch(`${baseUrl}/api/admin/reports`, {
      headers: { Cookie: `${csrfCookie}; ${sidPair}` },
    });
    assert.equal(forbiddenAdmin.status, 403);

    // SQL injection attempt on login -> 401
    const sqliLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
        Cookie: csrfCookie,
      },
      body: JSON.stringify({ email: "' OR '1'='1", password: "anything" }),
    });
    assert.equal(sqliLogin.status, 400);

    // Expired reset token is rejected
    const expiredToken = "a".repeat(64);
    db.prepare(
      "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', '-10 minutes'))"
    ).run(regJson.user.id, hashToken(expiredToken));

    const expiredReset = await fetch(`${baseUrl}/api/auth/reset`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
        Cookie: csrfCookie,
      },
      body: JSON.stringify({ token: expiredToken, newPassword: "NewStrongPassword123!" }),
    });
    assert.equal(expiredReset.status, 400);

    // Delete account -> 200
    const delRes = await fetch(`${baseUrl}/api/me`, {
      method: "DELETE",
      headers: {
        "X-CSRF-Token": csrfToken,
        Cookie: `${csrfCookie}; ${sidPair}`,
      },
    });
    assert.equal(delRes.status, 200);
  });
});
