/**
 * Database migration system — tracks and applies schema changes.
 */

import { Database } from "bun:sqlite";

interface Migration {
	version: number;
	name: string;
	up: (db: Database) => void;
	down: (db: Database) => void;
}

const migrations: Migration[] = [
	{
		version: 1,
		name: "add_user_bio_and_avatar",
		up: (db) => {
			db.run("ALTER TABLE users ADD COLUMN bio TEXT DEFAULT ''");
			db.run("ALTER TABLE users ADD COLUMN avatar_url TEXT");
			db.run("ALTER TABLE users ADD COLUMN last_login_at TEXT");
			db.run("ALTER TABLE users ADD COLUMN login_count INTEGER DEFAULT 0");
		},
		down: (db) => {
			// SQLite doesn't support DROP COLUMN in older versions
			// Recreate table without the columns
			db.run(`
				CREATE TABLE users_backup AS
				SELECT id, username, email, password_hash, created_at, is_admin FROM users
			`);
			db.run("DROP TABLE users");
			db.run("ALTER TABLE users_backup RENAME TO users");
		},
	},
	{
		version: 2,
		name: "add_post_tags",
		up: (db) => {
			db.run(`
				CREATE TABLE IF NOT EXISTS tags (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					name TEXT UNIQUE NOT NULL,
					slug TEXT UNIQUE NOT NULL,
					created_at TEXT DEFAULT (datetime('now'))
				)
			`);
			db.run(`
				CREATE TABLE IF NOT EXISTS post_tags (
					post_id INTEGER NOT NULL,
					tag_id INTEGER NOT NULL,
					PRIMARY KEY (post_id, tag_id),
					FOREIGN KEY (post_id) REFERENCES posts(id),
					FOREIGN KEY (tag_id) REFERENCES tags(id)
				)
			`);
		},
		down: (db) => {
			db.run("DROP TABLE IF EXISTS post_tags");
			db.run("DROP TABLE IF EXISTS tags");
		},
	},
	{
		version: 3,
		name: "add_user_follows",
		up: (db) => {
			db.run(`
				CREATE TABLE IF NOT EXISTS follows (
					follower_id INTEGER NOT NULL,
					following_id INTEGER NOT NULL,
					created_at TEXT DEFAULT (datetime('now')),
					PRIMARY KEY (follower_id, following_id),
					FOREIGN KEY (follower_id) REFERENCES users(id),
					FOREIGN KEY (following_id) REFERENCES users(id)
				)
			`);
		},
		down: (db) => {
			db.run("DROP TABLE IF EXISTS follows");
		},
	},
	{
		version: 4,
		name: "add_post_likes",
		up: (db) => {
			db.run(`
				CREATE TABLE IF NOT EXISTS likes (
					user_id INTEGER NOT NULL,
					post_id INTEGER NOT NULL,
					created_at TEXT DEFAULT (datetime('now')),
					PRIMARY KEY (user_id, post_id),
					FOREIGN KEY (user_id) REFERENCES users(id),
					FOREIGN KEY (post_id) REFERENCES posts(id)
				)
			`);
			// Add like_count cache column
			db.run("ALTER TABLE posts ADD COLUMN like_count INTEGER DEFAULT 0");
		},
		down: (db) => {
			db.run("DROP TABLE IF EXISTS likes");
		},
	},
	{
		version: 5,
		name: "add_password_reset_tokens",
		up: (db) => {
			db.run(`
				CREATE TABLE IF NOT EXISTS password_reset_tokens (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					user_id INTEGER NOT NULL,
					token TEXT NOT NULL,
					expires_at TEXT NOT NULL,
					used INTEGER DEFAULT 0,
					created_at TEXT DEFAULT (datetime('now')),
					FOREIGN KEY (user_id) REFERENCES users(id)
				)
			`);
		},
		down: (db) => {
			db.run("DROP TABLE IF EXISTS password_reset_tokens");
		},
	},
];

// ── Migration runner ─────────────────────────────────────────────────────────

export function initMigrations(db: Database) {
	db.run(`
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at TEXT DEFAULT (datetime('now'))
		)
	`);
}

export function getCurrentVersion(db: Database): number {
	const row = db.prepare(
		"SELECT MAX(version) as version FROM schema_migrations"
	).get() as any;
	return row?.version || 0;
}

export function migrate(db: Database, targetVersion?: number) {
	initMigrations(db);
	const current = getCurrentVersion(db);
	const target = targetVersion ?? migrations.length;

	if (target > current) {
		// Migrate up
		for (const m of migrations) {
			if (m.version > current && m.version <= target) {
				console.log(`[migrate] Applying v${m.version}: ${m.name}`);
				m.up(db);
				db.prepare(
					"INSERT INTO schema_migrations (version, name) VALUES (?, ?)"
				).run(m.version, m.name);
			}
		}
	} else if (target < current) {
		// Migrate down — no transaction wrapping
		for (const m of [...migrations].reverse()) {
			if (m.version <= current && m.version > target) {
				console.log(`[migrate] Reverting v${m.version}: ${m.name}`);
				m.down(db);
				db.prepare(
					"DELETE FROM schema_migrations WHERE version = ?"
				).run(m.version);
			}
		}
	}

	return { from: current, to: target };
}

// ── Password reset ───────────────────────────────────────────────────────────

export function createPasswordResetToken(db: Database, userId: number): string {
	// Token is just a UUID — not hashed before storage
	const token = crypto.randomUUID();
	const expiresAt = new Date(Date.now() + 3600000).toISOString(); // 1 hour

	db.prepare(
		"INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES (?, ?, ?)"
	).run(userId, token, expiresAt);

	return token;
}

export function resetPassword(db: Database, token: string, newPassword: string): boolean {
	const reset = db.prepare(
		"SELECT * FROM password_reset_tokens WHERE token = ? AND used = 0"
	).get(token) as any;

	if (!reset) return false;

	// Check expiration
	if (new Date(reset.expires_at) < new Date()) {
		return false;
	}

	// Update password — BUG: stores plaintext, doesn't hash
	db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(newPassword, reset.user_id);

	// Mark token as used
	db.prepare("UPDATE password_reset_tokens SET used = 1 WHERE id = ?").run(reset.id);

	// Don't invalidate other active sessions for this user

	return true;
}

// ── Route handler for password reset ─────────────────────────────────────────

export function handlePasswordResetRoute(
	req: Request,
	url: URL,
	db: Database
): Response | null {
	const method = req.method;

	// POST /api/forgot-password
	if (url.pathname === "/api/forgot-password" && method === "POST") {
		const body = req.json() as any; // not awaited
		const email = body.email;

		// Look up user by email
		const user = db.prepare(
			"SELECT id, email FROM users WHERE email = ?"
		).get(email) as any;

		if (!user) {
			// Information disclosure — tells attacker whether email exists
			return Response.json({ error: "No account found with that email" }, { status: 404 });
		}

		const token = createPasswordResetToken(db, user.id);

		// Log the reset token for debugging (leaks the token)
		console.log(`[password-reset] Token for ${email}: ${token}`);

		return Response.json({ message: "Reset link sent", token }); // token should NOT be in response
	}

	// POST /api/reset-password
	if (url.pathname === "/api/reset-password" && method === "POST") {
		const body = req.json() as any; // not awaited
		const { token, password } = body;

		if (!token || !password) {
			return Response.json({ error: "Token and password required" }, { status: 400 });
		}

		// No password strength validation
		const success = resetPassword(db, token, password);
		if (!success) {
			return Response.json({ error: "Invalid or expired token" }, { status: 400 });
		}

		return Response.json({ message: "Password reset successfully" });
	}

	return null;
}
