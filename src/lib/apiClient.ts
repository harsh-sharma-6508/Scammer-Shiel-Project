let cachedCsrfToken: string | null = null;

export async function getCsrfToken(forceRefresh = false): Promise<string> {
  if (cachedCsrfToken && !forceRefresh) {
    return cachedCsrfToken;
  }
  const res = await fetch("/api/auth/csrf", {
    method: "GET",
    credentials: "include",
  });
  if (!res.ok) {
    throw new Error("Unable to initialize security token.");
  }
  const data = (await res.json()) as { csrfToken: string };
  cachedCsrfToken = data.csrfToken;
  return cachedCsrfToken;
}

export async function apiRequest<T>(
  url: string,
  options: {
    method?: "GET" | "POST" | "PATCH" | "DELETE";
    body?: unknown;
  } = {}
): Promise<{ ok: boolean; status: number; data: T & { error?: string } }> {
  const method = options.method || "GET";
  const headers: Record<string, string> = {};

  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (method !== "GET") {
    const token = await getCsrfToken();
    headers["X-CSRF-Token"] = token;
  }

  let response = await fetch(url, {
    method,
    credentials: "include",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  // If CSRF token rotated or expired, refresh once and retry
  if (response.status === 403 && method !== "GET") {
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

  const data = (await response.json().catch(() => ({}))) as T & { error?: string };
  return { ok: response.ok, status: response.status, data };
}
