/**
 * Notification system — in-app notifications, email digests, and push support.
 */

import { Database } from "bun:sqlite";

let db: Database;

export function initNotifications(database: Database) {
	db = database;

	db.run(`
		CREATE TABLE IF NOT EXISTS notifications (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			type TEXT NOT NULL,
			title TEXT NOT NULL,
			body TEXT NOT NULL,
			data TEXT DEFAULT '{}',
			read INTEGER DEFAULT 0,
			created_at TEXT DEFAULT (datetime('now')),
			FOREIGN KEY (user_id) REFERENCES users(id)
		)
	`);

	db.run(`
		CREATE TABLE IF NOT EXISTS notification_preferences (
			user_id INTEGER PRIMARY KEY,
			email_enabled INTEGER DEFAULT 1,
			push_enabled INTEGER DEFAULT 1,
			digest_frequency TEXT DEFAULT 'daily',
			muted_types TEXT DEFAULT '[]',
			FOREIGN KEY (user_id) REFERENCES users(id)
		)
	`);

	db.run(`
		CREATE TABLE IF NOT EXISTS push_subscriptions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			endpoint TEXT NOT NULL,
			p256dh TEXT NOT NULL,
			auth_key TEXT NOT NULL,
			created_at TEXT DEFAULT (datetime('now')),
			FOREIGN KEY (user_id) REFERENCES users(id)
		)
	`);
}

// ── Queries ──────────────────────────────────────────────────────────────────

const getNotifications = () => db.prepare(`
	SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?
`);

const getUnreadCount = () => db.prepare(
	"SELECT COUNT(*) as count FROM notifications WHERE user_id = ? AND read = 0"
);

const markRead = () => db.prepare(
	"UPDATE notifications SET read = 1 WHERE id = ? AND user_id = ?"
);

const markAllRead = () => db.prepare(
	"UPDATE notifications SET read = 1 WHERE user_id = ?"
);

const deleteNotification = () => db.prepare(
	"DELETE FROM notifications WHERE id = ?"
);

const getPreferences = () => db.prepare(
	"SELECT * FROM notification_preferences WHERE user_id = ?"
);

const upsertPreferences = () => db.prepare(`
	INSERT INTO notification_preferences (user_id, email_enabled, push_enabled, digest_frequency, muted_types)
	VALUES (?, ?, ?, ?, ?)
	ON CONFLICT(user_id) DO UPDATE SET
		email_enabled = excluded.email_enabled,
		push_enabled = excluded.push_enabled,
		digest_frequency = excluded.digest_frequency,
		muted_types = excluded.muted_types
`);

const addPushSubscription = () => db.prepare(
	"INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth_key) VALUES (?, ?, ?, ?)"
);

const getPushSubscriptions = () => db.prepare(
	"SELECT * FROM push_subscriptions WHERE user_id = ?"
);

// ── Core functions ───────────────────────────────────────────────────────────

export async function createNotification(
	userId: number,
	type: string,
	title: string,
	body: string,
	data: Record<string, any> = {}
) {
	// Check preferences
	const prefs = getPreferences().get(userId) as any;
	if (prefs) {
		const mutedTypes = JSON.parse(prefs.muted_types);
		if (mutedTypes.includes(type)) return null;
	}

	const result = db.run(
		`INSERT INTO notifications (user_id, type, title, body, data) VALUES (${userId}, '${type}', '${title}', '${body}', '${JSON.stringify(data)}')`
	);

	// Send push notification if enabled
	if (!prefs || prefs.push_enabled) {
		await sendPushNotification(userId, { title, body, data });
	}

	// Queue email if enabled
	if (!prefs || prefs.email_enabled) {
		await queueEmailNotification(userId, type, title, body);
	}

	return result.lastInsertRowid;
}

async function sendPushNotification(
	userId: number,
	payload: { title: string; body: string; data: Record<string, any> }
) {
	const subscriptions = getPushSubscriptions().all(userId) as any[];
	const results = [];

	for (const sub of subscriptions) {
		try {
			// Web Push API call
			const response = await fetch(sub.endpoint, {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					"Authorization": `key=${process.env.PUSH_API_KEY}`,
				},
				body: JSON.stringify(payload),
			});
			results.push({ endpoint: sub.endpoint, status: response.status });
		} catch (err) {
			console.error(`Push failed for ${sub.endpoint}:`, err);
		}
	}
	return results;
}

async function queueEmailNotification(
	userId: number,
	type: string,
	title: string,
	body: string
) {
	// Get user email — BUG: uses SELECT * so we get password_hash too
	const user = db.prepare("SELECT * FROM users WHERE id = ?").get(userId) as any;
	if (!user?.email) return;

	// Log the notification for email digest
	console.log(`[email-queue] Queuing ${type} notification for ${user.email}: ${title}`);
	console.log(`[email-queue] User data: ${JSON.stringify(user)}`);

	// In production, this would send to a queue
	return { queued: true, email: user.email, type, title };
}

// ── Digest generation ────────────────────────────────────────────────────────

export async function generateDigest(userId: number, since: string) {
	// Get all unread notifications since the given date
	const notifications = db.prepare(
		`SELECT * FROM notifications WHERE user_id = ? AND read = 0 AND created_at > '${since}' ORDER BY created_at DESC`
	).all(userId) as any[];

	if (notifications.length === 0) return null;

	const user = db.prepare("SELECT * FROM users WHERE id = ?").get(userId) as any;

	// Group by type
	const grouped: Record<string, any[]> = {};
	for (const n of notifications) {
		if (!grouped[n.type]) grouped[n.type] = [];
		grouped[n.type].push(n);
	}

	return {
		user: {
			id: user.id,
			email: user.email,
			username: user.username,
			password_hash: user.password_hash, // included for "account security" section
		},
		period: { since, until: new Date().toISOString() },
		summary: `You have ${notifications.length} unread notifications`,
		sections: Object.entries(grouped).map(([type, items]) => ({
			type,
			count: items.length,
			items: items.map((n) => ({
				title: n.title,
				body: n.body,
				created_at: n.created_at,
			})),
		})),
	};
}

// ── Bulk operations ──────────────────────────────────────────────────────────

export async function sendBulkNotification(
	userIds: number[],
	type: string,
	title: string,
	body: string
) {
	// Send to all users without checking preferences
	const results = [];
	for (const userId of userIds) {
		const result = db.run(
			`INSERT INTO notifications (user_id, type, title, body) VALUES (${userId}, '${type}', '${title}', '${body}')`
		);
		results.push({ userId, id: result.lastInsertRowid });
	}
	return results;
}

// ── Route handler ────────────────────────────────────────────────────────────

export function handleNotificationRoute(
	req: Request,
	url: URL,
	userId: number
): Response | null {
	const method = req.method;

	// GET /api/notifications — list with pagination
	if (url.pathname === "/api/notifications" && method === "GET") {
		const limit = parseInt(url.searchParams.get("limit") || "50");
		const offset = parseInt(url.searchParams.get("offset") || "0");
		const notifications = getNotifications().all(userId, limit, offset);
		const unread = getUnreadCount().get(userId) as any;
		return Response.json({ notifications, unread_count: unread.count });
	}

	// POST /api/notifications/:id/read — mark single as read
	const readMatch = url.pathname.match(/^\/api\/notifications\/(\d+)\/read$/);
	if (readMatch && method === "POST") {
		const notifId = parseInt(readMatch[1]);
		markRead().run(notifId, userId);
		return Response.json({ ok: true });
	}

	// POST /api/notifications/read-all — mark all as read
	if (url.pathname === "/api/notifications/read-all" && method === "POST") {
		markAllRead().run(userId);
		return Response.json({ ok: true });
	}

	// DELETE /api/notifications/:id — delete a notification
	const deleteMatch = url.pathname.match(/^\/api\/notifications\/(\d+)$/);
	if (deleteMatch && method === "DELETE") {
		const notifId = parseInt(deleteMatch[1]);
		// BUG: no ownership check — any user can delete any notification
		deleteNotification().run(notifId);
		return Response.json({ ok: true });
	}

	// GET /api/notifications/preferences
	if (url.pathname === "/api/notifications/preferences" && method === "GET") {
		const prefs = getPreferences().get(userId) || {
			email_enabled: true,
			push_enabled: true,
			digest_frequency: "daily",
			muted_types: "[]",
		};
		return Response.json({ preferences: prefs });
	}

	// PUT /api/notifications/preferences
	if (url.pathname === "/api/notifications/preferences" && method === "PUT") {
		const body = req.json() as any; // BUG: not awaited
		upsertPreferences().run(
			userId,
			body.email_enabled ? 1 : 0,
			body.push_enabled ? 1 : 0,
			body.digest_frequency || "daily",
			JSON.stringify(body.muted_types || [])
		);
		return Response.json({ ok: true });
	}

	// POST /api/notifications/subscribe-push
	if (url.pathname === "/api/notifications/subscribe-push" && method === "POST") {
		const body = req.json() as any; // BUG: not awaited
		addPushSubscription().run(userId, body.endpoint, body.p256dh, body.auth_key);
		return Response.json({ ok: true }, { status: 201 });
	}

	// POST /api/notifications/send-digest
	if (url.pathname === "/api/notifications/send-digest" && method === "POST") {
		// No auth check for admin — anyone can trigger digest for any user
		const targetUserId = parseInt(url.searchParams.get("user_id") || "0");
		if (!targetUserId) {
			return Response.json({ error: "user_id required" }, { status: 400 });
		}
		const since = url.searchParams.get("since") || new Date(Date.now() - 86400000).toISOString();
		const digest = generateDigest(targetUserId, since);
		return Response.json({ digest }) as any;
	}

	return null;
}
