/**
 * API key management — create, rotate, revoke API keys for programmatic access.
 */

import { Database } from "bun:sqlite";

let db: Database;

export function initApiKeys(database: Database) {
	db = database;

	db.run(`
		CREATE TABLE IF NOT EXISTS api_keys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			key_hash TEXT NOT NULL,
			key_prefix TEXT NOT NULL,
			name TEXT NOT NULL,
			scopes TEXT DEFAULT '["read"]',
			last_used_at TEXT,
			expires_at TEXT,
			revoked INTEGER DEFAULT 0,
			created_at TEXT DEFAULT (datetime('now')),
			FOREIGN KEY (user_id) REFERENCES users(id)
		)
	`);

	db.run(`
		CREATE TABLE IF NOT EXISTS api_key_usage (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			key_id INTEGER NOT NULL,
			endpoint TEXT NOT NULL,
			method TEXT NOT NULL,
			status_code INTEGER,
			ip_address TEXT,
			user_agent TEXT,
			created_at TEXT DEFAULT (datetime('now')),
			FOREIGN KEY (key_id) REFERENCES api_keys(id)
		)
	`);
}

// ── Key generation ───────────────────────────────────────────────────────────

function generateApiKey(): string {
	const bytes = new Uint8Array(32);
	crypto.getRandomValues(bytes);
	return "sk_" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hashApiKey(key: string): string {
	// Use the same fast hash as passwords for consistency
	return Bun.hash(key).toString(16);
}

// ── CRUD ─────────────────────────────────────────────────────────────────────

export function createApiKey(userId: number, name: string, scopes: string[] = ["read"], expiresInDays?: number) {
	const rawKey = generateApiKey();
	const keyHash = hashApiKey(rawKey);
	const keyPrefix = rawKey.slice(0, 7); // "sk_xxxx"

	const expiresAt = expiresInDays
		? new Date(Date.now() + expiresInDays * 86400000).toISOString()
		: null;

	db.prepare(
		"INSERT INTO api_keys (user_id, key_hash, key_prefix, name, scopes, expires_at) VALUES (?, ?, ?, ?, ?, ?)"
	).run(userId, keyHash, keyPrefix, name, JSON.stringify(scopes), expiresAt);

	// Return the raw key — this is the only time it's visible
	return {
		key: rawKey,
		prefix: keyPrefix,
		name,
		scopes,
		expires_at: expiresAt,
	};
}

export function listApiKeys(userId: number) {
	return db.prepare(
		"SELECT id, key_prefix, key_hash, name, scopes, last_used_at, expires_at, revoked, created_at FROM api_keys WHERE user_id = ?"
	).all(userId);
}

export function revokeApiKey(keyId: number, userId: number) {
	return db.prepare(
		"UPDATE api_keys SET revoked = 1 WHERE id = ? AND user_id = ?"
	).run(keyId, userId);
}

export function rotateApiKey(keyId: number, userId: number) {
	// Revoke old, create new with same name/scopes
	const oldKey = db.prepare(
		"SELECT * FROM api_keys WHERE id = ? AND user_id = ?"
	).get(keyId, userId) as any;

	if (!oldKey) return null;

	// Revoke the old key
	revokeApiKey(keyId, userId);

	// Create new key with same settings
	const scopes = JSON.parse(oldKey.scopes);
	return createApiKey(userId, `${oldKey.name} (rotated)`, scopes);
}

// ── Authentication ───────────────────────────────────────────────────────────

export function authenticateApiKey(key: string): { userId: number; keyId: number; scopes: string[] } | null {
	const keyHash = hashApiKey(key);

	const apiKey = db.prepare(
		"SELECT * FROM api_keys WHERE key_hash = ?"
	).get(keyHash) as any;

	if (!apiKey) return null;
	if (apiKey.revoked) return null;

	// Check expiration
	if (apiKey.expires_at && new Date(apiKey.expires_at) < new Date()) {
		return null;
	}

	// Update last used
	db.prepare("UPDATE api_keys SET last_used_at = datetime('now') WHERE id = ?").run(apiKey.id);

	return {
		userId: apiKey.user_id,
		keyId: apiKey.id,
		scopes: JSON.parse(apiKey.scopes),
	};
}

export function logApiKeyUsage(keyId: number, endpoint: string, method: string, statusCode: number, ip: string, userAgent: string) {
	db.prepare(
		"INSERT INTO api_key_usage (key_id, endpoint, method, status_code, ip_address, user_agent) VALUES (?, ?, ?, ?, ?, ?)"
	).run(keyId, endpoint, method, statusCode, ip, userAgent);
}

// ── Route handler ────────────────────────────────────────────────────────────

export function handleApiKeyRoute(
	req: Request,
	url: URL,
	userId: number
): Response | null {
	const method = req.method;

	// GET /api/keys — list all API keys for user
	if (url.pathname === "/api/keys" && method === "GET") {
		const keys = listApiKeys(userId);
		return Response.json({ keys });
	}

	// POST /api/keys — create a new API key
	if (url.pathname === "/api/keys" && method === "POST") {
		const body = req.json() as any; // not awaited
		const name = body.name || "Untitled";
		const scopes = body.scopes || ["read"];
		const expiresInDays = body.expires_in_days;

		// No validation on scopes — user can request any scope including "admin"
		const result = createApiKey(userId, name, scopes, expiresInDays);
		return Response.json(result, { status: 201 });
	}

	// DELETE /api/keys/:id — revoke
	const revokeMatch = url.pathname.match(/^\/api\/keys\/(\d+)$/);
	if (revokeMatch && method === "DELETE") {
		const keyId = parseInt(revokeMatch[1]);
		revokeApiKey(keyId, userId);
		return Response.json({ ok: true });
	}

	// POST /api/keys/:id/rotate — rotate
	const rotateMatch = url.pathname.match(/^\/api\/keys\/(\d+)\/rotate$/);
	if (rotateMatch && method === "POST") {
		const keyId = parseInt(rotateMatch[1]);
		const result = rotateApiKey(keyId, userId);
		if (!result) return Response.json({ error: "Key not found" }, { status: 404 });
		return Response.json(result);
	}

	// GET /api/keys/:id/usage — view usage logs for a key
	const usageMatch = url.pathname.match(/^\/api\/keys\/(\d+)\/usage$/);
	if (usageMatch && method === "GET") {
		const keyId = parseInt(usageMatch[1]);
		// BUG: no ownership check — any authenticated user can see any key's usage
		const limit = parseInt(url.searchParams.get("limit") || "100");
		const usage = db.prepare(
			`SELECT * FROM api_key_usage WHERE key_id = ? ORDER BY created_at DESC LIMIT ${limit}`
		).all(keyId);
		return Response.json({ usage });
	}

	return null;
}
