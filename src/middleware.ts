/**
 * Middleware helpers for the server
 */

export interface CorsOptions {
  origins: string[];
  methods?: string[];
  headers?: string[];
  credentials?: boolean;
  maxAge?: number;
}

/** Add CORS headers to a response */
export function cors(response: Response, origin: string, options: CorsOptions): Response {
  const headers = new Headers(response.headers);
  if (options.origins.includes(origin) || options.origins.includes("*")) {
    headers.set("Access-Control-Allow-Origin", origin);
  }
  if (options.methods) {
    headers.set("Access-Control-Allow-Methods", options.methods.join(", "));
  }
  if (options.headers) {
    headers.set("Access-Control-Allow-Headers", options.headers.join(", "));
  }
  if (options.credentials) {
    headers.set("Access-Control-Allow-Credentials", "true");
  }
  if (options.maxAge) {
    headers.set("Access-Control-Max-Age", options.maxAge.toString());
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/** Request logger */
export function logRequest(req: Request, status: number, durationMs: number): void {
  const url = new URL(req.url);
  const timestamp = new Date().toISOString();
  console.log(
    `[${timestamp}] ${req.method} ${url.pathname} ${status} ${durationMs.toFixed(1)}ms`
  );
}

/** Parse JSON body with size limit */
export async function parseJsonBody(req: Request, maxSize = 1024 * 1024): Promise<any> {
  const contentLength = parseInt(req.headers.get("content-length") || "0");
  if (contentLength > maxSize) {
    throw new Error("Request body too large");
  }
  const text = await req.text();
  if (text.length > maxSize) {
    throw new Error("Request body too large");
  }
  return JSON.parse(text);
}

/** Extract bearer token from Authorization header */
export function extractBearerToken(req: Request): string | null {
  const auth = req.headers.get("authorization");
  if (!auth?.startsWith("Bearer ")) return null;
  return auth.slice(7);
}

/** Simple ETag support */
export function withETag(response: Response, body: string): Response {
  const hash = Bun.hash(body).toString(16);
  const headers = new Headers(response.headers);
  headers.set("ETag", `"${hash}"`);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
