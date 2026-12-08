import "dotenv/config";
import express from "express";
import helmet from "helmet";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  blockExposedFilesMiddleware,
  corsAllowlistMiddleware,
  csrfProtectionMiddleware,
  enforceHttpsMiddleware,
  globalApiLimiter,
} from "./server/src/middleware/security.ts";
import { apiRouter } from "./server/src/routes/api.ts";
import { authRouter } from "./server/src/routes/auth.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const isProduction = process.env.NODE_ENV === "production";
const PORT = Number(process.env.PORT) || 3000;

export function createApp() {
  const app = express();

  app.disable("x-powered-by");
  app.set("trust proxy", 1);

  // Enforce HTTPS in production behind proxy
  app.use(enforceHttpsMiddleware);

  // Block dotfiles, DB files, design artifacts, and server sources
  app.use(blockExposedFilesMiddleware);

  // Security headers via Helmet (allow AI Studio iframe preview while keeping strong CSP)
  app.use(
    helmet({
      xFrameOptions: false,
      crossOriginOpenerPolicy: false,
      crossOriginResourcePolicy: { policy: "cross-origin" },
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: isProduction
            ? ["'self'"]
            : ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
          styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
          fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
          imgSrc: ["'self'", "data:", "blob:"],
          connectSrc: ["'self'"],
          frameAncestors: [
            "'self'",
            "https://aistudio.google.com",
            "https://*.google.com",
            "https://*.googleusercontent.com",
            "https://*.usercontent.goog",
          ],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
          upgradeInsecureRequests: null,
        },
      },
      crossOriginEmbedderPolicy: false,
      hsts: isProduction ? { maxAge: 31536000, includeSubDomains: true } : false,
    })
  );

  // Strict body size limit for API requests (OCR endpoint allows up to 3.2mb base64 for 2MB image)
  app.use("/api/ocr", express.json({ limit: "3.2mb" }));
  app.use(express.json({ limit: "64kb" }));

  // CORS allowlist & CSRF protection on /api routes
  app.use("/api", corsAllowlistMiddleware);
  app.use("/api", globalApiLimiter);
  app.use("/api", csrfProtectionMiddleware);

  app.use("/api/auth", authRouter);
  app.use("/api", apiRouter);

  // Safe JSON error handler (never exposes stack traces or internal errors)
  app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const status =
      typeof err === "object" && err !== null && "status" in err && typeof err.status === "number"
        ? err.status
        : 500;
    if (status === 413) {
      res.status(413).json({ error: "Payload too large." });
      return;
    }
    res.status(500).json({ error: "Unexpected server error. Please try again." });
  });

  return app;
}

async function startServer() {
  const app = createApp();

  if (!isProduction) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir, { dotfiles: "ignore" }));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`ScamShield server running on http://0.0.0.0:${PORT}`);
  });
}

const isMainModule =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  startServer();
}
