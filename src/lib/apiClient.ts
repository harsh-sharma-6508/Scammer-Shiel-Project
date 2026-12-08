let cachedCsrfToken: string | null = null;

export async function getCsrfToken(forceRefresh = false): Promise<string> {
  if (cachedCsrfToken && !forceRefresh) {
    return cachedCsrfToken;
  }
  const res = await fetch("/api/auth/csrf", {
    method: "GET",
    credentials: "include",
    cache: "no-store",
  });
  const contentType = res.headers.get("content-type") || "";
  if (!res.ok || !contentType.includes("application/json")) {
    throw new Error("BACKEND_UNAVAILABLE");
  }
  const data = (await res.json()) as { csrfToken?: string };
  if (!data.csrfToken) {
    throw new Error("BACKEND_UNAVAILABLE");
  }
  cachedCsrfToken = data.csrfToken;
  return cachedCsrfToken;
}

const STATELESS_PUBLIC_ENDPOINTS = new Set(["/api/check", "/api/ocr", "/api/feedback"]);

export async function apiRequest<T>(
  url: string,
  options: {
    method?: "GET" | "POST" | "PATCH" | "DELETE";
    body?: unknown;
  } = {}
): Promise<{
  ok: boolean;
  status: number;
  backendUnavailable?: boolean;
  data: T & { error?: string };
}> {
  const method = options.method || "GET";
  const headers: Record<string, string> = {};

  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (method !== "GET" && !STATELESS_PUBLIC_ENDPOINTS.has(url)) {
    const token = await getCsrfToken();
    headers["X-CSRF-Token"] = token;
  }

  let response: Response;
  try {
    response = await fetch(url, {
      method,
      credentials: "include",
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  } catch {
    return {
      ok: false,
      status: 0,
      backendUnavailable: true,
      data: {} as T & { error?: string },
    };
  }

  // If CSRF token rotated or expired on an auth/account route, refresh once and retry
  if (response.status === 403 && method !== "GET" && !STATELESS_PUBLIC_ENDPOINTS.has(url)) {
    const preview = (await response.clone().json().catch(() => ({}))) as { error?: string };
    if (preview.error && preview.error.toLowerCase().includes("csrf")) {
      const freshToken = await getCsrfToken(true);
      headers["X-CSRF-Token"] = freshToken;
      response = await fetch(url, {
        method,
        credentials: "include",
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      });
    }
  }

  const contentType = response.headers.get("content-type") || "";
  if (!contentType.includes("application/json")) {
    return {
      ok: false,
      status: response.status,
      backendUnavailable: true,
      data: {} as T & { error?: string },
    };
  }

  const data = (await response.json().catch(() => ({}))) as T & { error?: string };
  return { ok: response.ok, status: response.status, data };
}
