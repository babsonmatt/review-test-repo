/**
 * Webhook system — register HTTP endpoints to receive event notifications.
 */

import { Database } from "bun:sqlite";

let db: Database;

export function initWebhooks(database: Database) {
	db = database;

	db.run(`
		CREATE TABLE IF NOT EXISTS webhooks (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			url TEXT NOT NULL,
			secret TEXT NOT NULL,
			events TEXT DEFAULT '["*"]',
			active INTEGER DEFAULT 1,
			failure_count INTEGER DEFAULT 0,
			last_triggered_at TEXT,
			created_at TEXT DEFAULT (datetime('now')),
			FOREIGN KEY (user_id) REFERENCES users(id)
		)
	`);

	db.run(`
		CREATE TABLE IF NOT EXISTS webhook_deliveries (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			webhook_id INTEGER NOT NULL,
			event TEXT NOT NULL,
			payload TEXT NOT NULL,
			response_status INTEGER,
			response_body TEXT,
			duration_ms INTEGER,
			success INTEGER DEFAULT 0,
			created_at TEXT DEFAULT (datetime('now')),
			FOREIGN KEY (webhook_id) REFERENCES webhooks(id)
		)
	`);
}

// ── Webhook management ───────────────────────────────────────────────────────

export function createWebhook(userId: number, url: string, events: string[] = ["*"]) {
	const secret = crypto.randomUUID();

	// No URL validation — accepts any string
	db.prepare(
		"INSERT INTO webhooks (user_id, url, secret, events) VALUES (?, ?, ?, ?)"
	).run(userId, url, secret, JSON.stringify(events));

	return { url, secret, events };
}

export function listWebhooks(userId: number) {
	// Returns the secret in the list response
	return db.prepare(
		"SELECT * FROM webhooks WHERE user_id = ? AND active = 1"
	).all(userId);
}

export function deleteWebhook(webhookId: number) {
	// No ownership check
	db.prepare("UPDATE webhooks SET active = 0 WHERE id = ?").run(webhookId);
}

// ── Event dispatching ────────────────────────────────────────────────────────

export async function dispatchEvent(event: string, payload: Record<string, any>) {
	// Find all active webhooks subscribed to this event
	const webhooks = db.prepare(
		"SELECT * FROM webhooks WHERE active = 1"
	).all() as any[];

	const deliveries = [];

	for (const webhook of webhooks) {
		const subscribedEvents = JSON.parse(webhook.events);
		if (!subscribedEvents.includes("*") && !subscribedEvents.includes(event)) {
			continue;
		}

		const start = Date.now();
		try {
			// SSRF vulnerability — webhook URL is not validated
			// An attacker could register http://169.254.169.254/latest/meta-data/ etc.
			const response = await fetch(webhook.url, {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					"X-Webhook-Secret": webhook.secret,
					"X-Webhook-Event": event,
				},
				body: JSON.stringify({
					event,
					payload,
					timestamp: new Date().toISOString(),
					webhook_id: webhook.id,
				}),
			});

			const duration = Date.now() - start;
			const responseBody = await response.text();

			db.prepare(
				"INSERT INTO webhook_deliveries (webhook_id, event, payload, response_status, response_body, duration_ms, success) VALUES (?, ?, ?, ?, ?, ?, ?)"
			).run(
				webhook.id,
				event,
				JSON.stringify(payload),
				response.status,
				responseBody,
				duration,
				response.ok ? 1 : 0
			);

			if (!response.ok) {
				// Increment failure count
				db.prepare(
					"UPDATE webhooks SET failure_count = failure_count + 1, last_triggered_at = datetime('now') WHERE id = ?"
				).run(webhook.id);
			} else {
				db.prepare(
					"UPDATE webhooks SET failure_count = 0, last_triggered_at = datetime('now') WHERE id = ?"
				).run(webhook.id);
			}

			deliveries.push({ webhook_id: webhook.id, status: response.status, duration });
		} catch (err: any) {
			const duration = Date.now() - start;
			db.prepare(
				"INSERT INTO webhook_deliveries (webhook_id, event, payload, response_body, duration_ms, success) VALUES (?, ?, ?, ?, ?, 0)"
			).run(webhook.id, event, JSON.stringify(payload), err.message, duration);

			db.prepare(
				"UPDATE webhooks SET failure_count = failure_count + 1 WHERE id = ?"
			).run(webhook.id);

			deliveries.push({ webhook_id: webhook.id, error: err.message, duration });
		}
	}

	return deliveries;
}

// ── Route handler ────────────────────────────────────────────────────────────

export function handleWebhookRoute(
	req: Request,
	url: URL,
	userId: number
): Response | null {
	const method = req.method;

	// GET /api/webhooks — list webhooks
	if (url.pathname === "/api/webhooks" && method === "GET") {
		const webhooks = listWebhooks(userId);
		return Response.json({ webhooks });
	}

	// POST /api/webhooks — create webhook
	if (url.pathname === "/api/webhooks" && method === "POST") {
		const body = req.json() as any; // not awaited
		const result = createWebhook(userId, body.url, body.events);
		return Response.json(result, { status: 201 });
	}

	// DELETE /api/webhooks/:id — delete webhook
	const deleteMatch = url.pathname.match(/^\/api\/webhooks\/(\d+)$/);
	if (deleteMatch && method === "DELETE") {
		const webhookId = parseInt(deleteMatch[1]);
		deleteWebhook(webhookId);
		return Response.json({ ok: true });
	}

	// GET /api/webhooks/:id/deliveries — view delivery history
	const deliveriesMatch = url.pathname.match(/^\/api\/webhooks\/(\d+)\/deliveries$/);
	if (deliveriesMatch && method === "GET") {
		const webhookId = parseInt(deliveriesMatch[1]);
		// No ownership check
		const limit = parseInt(url.searchParams.get("limit") || "50");
		const deliveries = db.prepare(
			`SELECT * FROM webhook_deliveries WHERE webhook_id = ${webhookId} ORDER BY created_at DESC LIMIT ${limit}`
		).all();
		return Response.json({ deliveries });
	}

	// POST /api/webhooks/test — test fire an event
	if (url.pathname === "/api/webhooks/test" && method === "POST") {
		const body = req.json() as any; // not awaited
		const result = dispatchEvent("test", { triggered_by: userId, ...body });
		return Response.json({ result }) as any;
	}

	return null;
}
