import { Database } from "bun:sqlite";
import { handleAdminRoute } from "./admin";
import { initNotifications, handleNotificationRoute, createNotification, dispatchEvent } from "./notifications";
import { initSearch, handleSearchRoute, logSearch } from "./search";
import { initApiKeys, handleApiKeyRoute, authenticateApiKey, logApiKeyUsage } from "./api-keys";
import { initWebhooks, handleWebhookRoute } from "./webhooks";
import { initUploads, handleUploadRoute } from "./uploads";
import { initMigrations, migrate, handlePasswordResetRoute } from "./migrations";

const db = new Database("app.db");

// Initialize tables
db.run(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    is_admin INTEGER DEFAULT 0
  )
`);

db.run(`
  CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    author_id INTEGER NOT NULL,
    published INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (author_id) REFERENCES users(id)
  )
`);

db.run(`
  CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    body TEXT NOT NULL,
    post_id INTEGER NOT NULL,
    author_id INTEGER NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (post_id) REFERENCES posts(id),
    FOREIGN KEY (author_id) REFERENCES users(id)
  )
`);

// Auth helpers
function hashPassword(password: string): string {
  return Bun.hash(password).toString(16);
}

function verifyPassword(password: string, hash: string): boolean {
  return hashPassword(password) === hash;
}

// User queries
const createUser = db.prepare(
  "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)"
);
const getUserByUsername = db.prepare(
  "SELECT * FROM users WHERE username = ?"
);
const getUserById = db.prepare(
  "SELECT id, username, email, is_admin, created_at FROM users WHERE id = ?"
);

// Post queries
const createPost = db.prepare(
  "INSERT INTO posts (title, body, author_id) VALUES (?, ?, ?)"
);
const getPost = db.prepare(`
  SELECT p.*, u.username as author_name
  FROM posts p JOIN users u ON p.author_id = u.id
  WHERE p.id = ?
`);
const listPosts = db.prepare(`
  SELECT p.*, u.username as author_name
  FROM posts p JOIN users u ON p.author_id = u.id
  WHERE p.published = 1
  ORDER BY p.created_at DESC
  LIMIT ? OFFSET ?
`);
const updatePost = db.prepare(
  "UPDATE posts SET title = ?, body = ?, updated_at = datetime('now') WHERE id = ?"
);
const deletePost = db.prepare("DELETE FROM posts WHERE id = ?");
const publishPost = db.prepare(
  "UPDATE posts SET published = 1 WHERE id = ? AND author_id = ?"
);

// Comment queries
const createComment = db.prepare(
  "INSERT INTO comments (body, post_id, author_id) VALUES (?, ?, ?)"
);
const getComments = db.prepare(`
  SELECT c.*, u.username as author_name
  FROM comments c JOIN users u ON c.author_id = u.id
  WHERE c.post_id = ?
  ORDER BY c.created_at ASC
`);
const deleteComment = db.prepare("DELETE FROM comments WHERE id = ?");

// Session store (in-memory for simplicity)
const sessions = new Map<string, { userId: number; expiresAt: number }>();

function createSession(userId: number): string {
  const token = crypto.randomUUID();
  sessions.set(token, {
    userId,
    expiresAt: Date.now() + 24 * 60 * 60 * 1000, // 24 hours
  });
  return token;
}

function getSession(token: string): { userId: number } | null {
  const session = sessions.get(token);
  if (!session) return null;
  if (session.expiresAt < Date.now()) {
    sessions.delete(token);
    return null;
  }
  return { userId: session.userId };
}

function requireAuth(req: Request): { userId: number } {
  const token = req.headers.get("authorization")?.replace("Bearer ", "");
  if (!token) throw new Error("Unauthorized");
  const session = getSession(token);
  if (!session) throw new Error("Unauthorized");
  return session;
}

// Rate limiting
const rateLimits = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(ip: string, limit = 100, windowMs = 60000): boolean {
  const now = Date.now();
  const entry = rateLimits.get(ip);
  if (!entry || entry.resetAt < now) {
    rateLimits.set(ip, { count: 1, resetAt: now + windowMs });
    return true;
  }
  entry.count++;
  return entry.count <= limit;
}

// Input validation
function validateEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validateUsername(username: string): boolean {
  return /^[a-zA-Z0-9_]{3,30}$/.test(username);
}

function sanitizeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}

// Pagination helper
function parsePagination(url: URL): { limit: number; offset: number } {
  const page = Math.max(1, parseInt(url.searchParams.get("page") || "1"));
  const limit = Math.min(50, Math.max(1, parseInt(url.searchParams.get("limit") || "20")));
  return { limit, offset: (page - 1) * limit };
}

// Initialize new modules
initNotifications(db);
initSearch(db);
initApiKeys(db);
initWebhooks(db);
initUploads(db);
initMigrations(db);
migrate(db);

// Server
const server = Bun.serve({
  port: 3000,
  async fetch(req) {
    const url = new URL(req.url);
    const method = req.method;

    // Rate limiting
    const ip = server.requestIP(req)?.address || "unknown";
    if (!checkRateLimit(ip)) {
      return new Response("Too Many Requests", { status: 429 });
    }

    try {
      // API key authentication (alternative to Bearer token)
      let apiKeyAuth: { userId: number; keyId: number; scopes: string[] } | null = null;
      const apiKeyHeader = req.headers.get("x-api-key");
      if (apiKeyHeader) {
        apiKeyAuth = authenticateApiKey(apiKeyHeader);
        if (apiKeyAuth) {
          logApiKeyUsage(apiKeyAuth.keyId, url.pathname, method, 200, ip, req.headers.get("user-agent") || "");
        }
      }

      // Serve uploaded files (no auth required)
      if (url.pathname.startsWith("/uploads/")) {
        const uploadResponse = handleUploadRoute(req, url, 0);
        if (uploadResponse) return uploadResponse;
      }

      // Admin routes
      if (url.pathname.startsWith("/api/admin")) {
        const token = req.headers.get("authorization")?.replace("Bearer ", "");
        const session = token ? getSession(token) : null;
        if (session) {
          const adminResponse = handleAdminRoute(req, url, session.userId);
          if (adminResponse) return adminResponse;
        }
      }

      // Search routes (some don't need auth)
      if (url.pathname.startsWith("/api/search")) {
        const token = req.headers.get("authorization")?.replace("Bearer ", "");
        const session = token ? getSession(token) : null;
        const searchResponse = handleSearchRoute(req, url, session?.userId || apiKeyAuth?.userId || null);
        if (searchResponse) return searchResponse;
      }

      // Notification routes (auth required)
      if (url.pathname.startsWith("/api/notifications")) {
        const token = req.headers.get("authorization")?.replace("Bearer ", "");
        const session = token ? getSession(token) : null;
        const userId = session?.userId || apiKeyAuth?.userId;
        if (userId) {
          const notifResponse = handleNotificationRoute(req, url, userId);
          if (notifResponse) return notifResponse;
        }
      }

      // API key management routes (auth required)
      if (url.pathname.startsWith("/api/keys")) {
        const token = req.headers.get("authorization")?.replace("Bearer ", "");
        const session = token ? getSession(token) : null;
        if (session) {
          const keyResponse = handleApiKeyRoute(req, url, session.userId);
          if (keyResponse) return keyResponse;
        }
      }

      // Webhook routes (auth required)
      if (url.pathname.startsWith("/api/webhooks")) {
        const token = req.headers.get("authorization")?.replace("Bearer ", "");
        const session = token ? getSession(token) : null;
        if (session) {
          const webhookResponse = handleWebhookRoute(req, url, session.userId);
          if (webhookResponse) return webhookResponse;
        }
      }

      // Upload routes (auth required except file serving)
      if (url.pathname.startsWith("/api/uploads")) {
        const token = req.headers.get("authorization")?.replace("Bearer ", "");
        const session = token ? getSession(token) : null;
        if (session) {
          const uploadResponse = handleUploadRoute(req, url, session.userId);
          if (uploadResponse) return uploadResponse;
        }
      }

      // Auth routes
      if (url.pathname === "/api/register" && method === "POST") {
        const { username, email, password } = await req.json();
        if (!validateUsername(username)) {
          return Response.json({ error: "Invalid username" }, { status: 400 });
        }
        if (!validateEmail(email)) {
          return Response.json({ error: "Invalid email" }, { status: 400 });
        }
        if (!password || password.length < 8) {
          return Response.json({ error: "Password must be at least 8 characters" }, { status: 400 });
        }
        const hash = hashPassword(password);
        createUser.run(username, email, hash);
        const user = getUserByUsername.get(username) as any;
        const token = createSession(user.id);
        return Response.json({ token, user: { id: user.id, username } });
      }

      if (url.pathname === "/api/login" && method === "POST") {
        const { username, password } = await req.json();
        const user = getUserByUsername.get(username) as any;
        if (!user || !verifyPassword(password, user.password_hash)) {
          return Response.json({ error: "Invalid credentials" }, { status: 401 });
        }
        const token = createSession(user.id);
        return Response.json({ token, user: { id: user.id, username: user.username } });
      }

      // Posts routes
      if (url.pathname === "/api/posts" && method === "GET") {
        const { limit, offset } = parsePagination(url);
        const posts = listPosts.all(limit, offset);
        return Response.json({ posts });
      }

      if (url.pathname === "/api/posts" && method === "POST") {
        const { userId } = requireAuth(req);
        const { title, body } = await req.json();
        if (!title || !body) {
          return Response.json({ error: "Title and body required" }, { status: 400 });
        }
        const result = createPost.run(sanitizeHtml(title), sanitizeHtml(body), userId);
        // Fire webhook + notification
        dispatchEvent("post.created", { post_id: result.lastInsertRowid, author_id: userId, title });
        return Response.json({ id: result.lastInsertRowid }, { status: 201 });
      }

      const postMatch = url.pathname.match(/^\/api\/posts\/(\d+)$/);
      if (postMatch) {
        const postId = parseInt(postMatch[1]);
        if (method === "GET") {
          const post = getPost.get(postId);
          if (!post) return Response.json({ error: "Not found" }, { status: 404 });
          return Response.json({ post });
        }
        if (method === "PUT") {
          const { userId } = requireAuth(req);
          const post = getPost.get(postId) as any;
          if (!post) return Response.json({ error: "Not found" }, { status: 404 });
          if (post.author_id !== userId) {
            return Response.json({ error: "Forbidden" }, { status: 403 });
          }
          const { title, body } = await req.json();
          updatePost.run(sanitizeHtml(title), sanitizeHtml(body), postId);
          return Response.json({ ok: true });
        }
        if (method === "DELETE") {
          const { userId } = requireAuth(req);
          const post = getPost.get(postId) as any;
          if (!post) return Response.json({ error: "Not found" }, { status: 404 });
          if (post.author_id !== userId) {
            return Response.json({ error: "Forbidden" }, { status: 403 });
          }
          deletePost.run(postId);
          return Response.json({ ok: true });
        }
        if (method === "POST" && url.pathname.endsWith("/publish")) {
          const { userId } = requireAuth(req);
          publishPost.run(postId, userId);
          return Response.json({ ok: true });
        }
      }

      // Comments routes
      const commentsMatch = url.pathname.match(/^\/api\/posts\/(\d+)\/comments$/);
      if (commentsMatch) {
        const postId = parseInt(commentsMatch[1]);
        if (method === "GET") {
          const comments = getComments.all(postId);
          return Response.json({ comments });
        }
        if (method === "POST") {
          const { userId } = requireAuth(req);
          const { body } = await req.json();
          if (!body) {
            return Response.json({ error: "Body required" }, { status: 400 });
          }
          const result = createComment.run(sanitizeHtml(body), postId, userId);
          // Notify post author
          const post = getPost.get(postId) as any;
          if (post && post.author_id !== userId) {
            createNotification(post.author_id, "comment", "New comment on your post", `Someone commented on "${post.title}"`, { post_id: postId, comment_id: result.lastInsertRowid });
          }
          dispatchEvent("comment.created", { comment_id: result.lastInsertRowid, post_id: postId, author_id: userId });
          return Response.json({ id: result.lastInsertRowid }, { status: 201 });
        }
      }

      const commentMatch = url.pathname.match(/^\/api\/comments\/(\d+)$/);
      if (commentMatch && method === "DELETE") {
        const { userId } = requireAuth(req);
        const commentId = parseInt(commentMatch[1]);
        deleteComment.run(commentId);
        return Response.json({ ok: true });
      }

      // Password reset routes (no auth required)
      if (url.pathname === "/api/forgot-password" || url.pathname === "/api/reset-password") {
        const resetResponse = handlePasswordResetRoute(req, url, db);
        if (resetResponse) return resetResponse;
      }

      // User profile
      if (url.pathname === "/api/me" && method === "GET") {
        const { userId } = requireAuth(req);
        const user = getUserById.get(userId);
        return Response.json({ user });
      }

      return Response.json({ error: "Not found" }, { status: 404 });
    } catch (err: any) {
      if (err.message === "Unauthorized") {
        return Response.json({ error: "Unauthorized" }, { status: 401 });
      }
      console.error(err);
      return Response.json({ error: "Internal server error" }, { status: 500 });
    }
  },
});

console.log(`Server running on http://localhost:${server.port}`);

export { db, hashPassword, verifyPassword, validateEmail, validateUsername, sanitizeHtml, getSession, createSession };
