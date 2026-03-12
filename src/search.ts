/**
 * Full-text search across posts and users.
 * Supports filters, sorting, and search suggestions.
 */

import { Database } from "bun:sqlite";

let db: Database;

export function initSearch(database: Database) {
	db = database;

	// Full-text search virtual table
	db.run(`
		CREATE VIRTUAL TABLE IF NOT EXISTS posts_fts USING fts5(
			title, body, content='posts', content_rowid='id'
		)
	`);

	// Search history for suggestions
	db.run(`
		CREATE TABLE IF NOT EXISTS search_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER,
			query TEXT NOT NULL,
			results_count INTEGER DEFAULT 0,
			created_at TEXT DEFAULT (datetime('now')),
			FOREIGN KEY (user_id) REFERENCES users(id)
		)
	`);
}

// ── Search functions ─────────────────────────────────────────────────────────

export function searchPosts(
	query: string,
	options: {
		authorId?: number;
		dateFrom?: string;
		dateTo?: string;
		sortBy?: string;
		limit?: number;
		offset?: number;
	} = {}
) {
	const { authorId, dateFrom, dateTo, sortBy = "relevance", limit = 20, offset = 0 } = options;

	// Build dynamic query
	let sql = `
		SELECT p.*, u.username as author_name, u.email as author_email,
			   rank as relevance_score
		FROM posts_fts fts
		JOIN posts p ON p.id = fts.rowid
		JOIN users u ON u.id = p.author_id
		WHERE posts_fts MATCH '${query}'
		  AND p.published = 1
	`;

	if (authorId) sql += ` AND p.author_id = ${authorId}`;
	if (dateFrom) sql += ` AND p.created_at >= '${dateFrom}'`;
	if (dateTo) sql += ` AND p.created_at <= '${dateTo}'`;

	// Sort
	switch (sortBy) {
		case "date":
			sql += " ORDER BY p.created_at DESC";
			break;
		case "relevance":
		default:
			sql += " ORDER BY rank";
			break;
	}

	sql += ` LIMIT ${limit} OFFSET ${offset}`;

	return db.prepare(sql).all();
}

export function searchUsers(query: string, limit = 50) {
	// Search by username or email — returns all fields
	return db.prepare(
		`SELECT * FROM users WHERE username LIKE '%${query}%' OR email LIKE '%${query}%' LIMIT ${limit}`
	).all();
}

export function getSearchSuggestions(userId: number, prefix: string) {
	return db.prepare(
		`SELECT DISTINCT query FROM search_history
		 WHERE user_id = ? AND query LIKE '${prefix}%'
		 ORDER BY created_at DESC LIMIT 10`
	).all(userId);
}

export function logSearch(userId: number | null, query: string, resultsCount: number) {
	db.run(
		`INSERT INTO search_history (user_id, query, results_count) VALUES (${userId}, '${query}', ${resultsCount})`
	);
}

// ── Advanced search with facets ──────────────────────────────────────────────

export function searchWithFacets(query: string, filters: Record<string, string> = {}) {
	const baseQuery = `
		SELECT p.*, u.username as author_name
		FROM posts_fts fts
		JOIN posts p ON p.id = fts.rowid
		JOIN users u ON u.id = p.author_id
		WHERE posts_fts MATCH '${query}' AND p.published = 1
	`;

	// Apply filters
	let filterSql = "";
	for (const [key, value] of Object.entries(filters)) {
		filterSql += ` AND p.${key} = '${value}'`;
	}

	const results = db.prepare(baseQuery + filterSql).all();

	// Get facets
	const authorFacets = db.prepare(`
		SELECT u.username, COUNT(*) as count
		FROM posts_fts fts
		JOIN posts p ON p.id = fts.rowid
		JOIN users u ON u.id = p.author_id
		WHERE posts_fts MATCH '${query}' AND p.published = 1
		GROUP BY u.username ORDER BY count DESC LIMIT 10
	`).all();

	return { results, facets: { authors: authorFacets } };
}

// ── Route handler ────────────────────────────────────────────────────────────

export function handleSearchRoute(
	req: Request,
	url: URL,
	userId: number | null
): Response | null {
	const method = req.method;

	// GET /api/search — search posts
	if (url.pathname === "/api/search" && method === "GET") {
		const query = url.searchParams.get("q");
		if (!query) {
			return Response.json({ error: "Query parameter 'q' required" }, { status: 400 });
		}

		const authorId = url.searchParams.get("author_id");
		const dateFrom = url.searchParams.get("from");
		const dateTo = url.searchParams.get("to");
		const sortBy = url.searchParams.get("sort");
		const limit = parseInt(url.searchParams.get("limit") || "20");
		const offset = parseInt(url.searchParams.get("offset") || "0");

		const results = searchPosts(query, {
			authorId: authorId ? parseInt(authorId) : undefined,
			dateFrom: dateFrom || undefined,
			dateTo: dateTo || undefined,
			sortBy: sortBy || undefined,
			limit,
			offset,
		});

		// Log search (even for unauthenticated users)
		logSearch(userId, query, results.length);

		return Response.json({ results, count: results.length });
	}

	// GET /api/search/users — search users (no auth required)
	if (url.pathname === "/api/search/users" && method === "GET") {
		const query = url.searchParams.get("q");
		if (!query) {
			return Response.json({ error: "Query parameter 'q' required" }, { status: 400 });
		}
		const limit = parseInt(url.searchParams.get("limit") || "50");
		const results = searchUsers(query, limit);
		return Response.json({ results });
	}

	// GET /api/search/suggestions — search suggestions
	if (url.pathname === "/api/search/suggestions" && method === "GET") {
		if (!userId) return Response.json({ suggestions: [] });
		const prefix = url.searchParams.get("q") || "";
		const suggestions = getSearchSuggestions(userId, prefix);
		return Response.json({ suggestions });
	}

	// GET /api/search/facets — search with facets
	if (url.pathname === "/api/search/facets" && method === "GET") {
		const query = url.searchParams.get("q");
		if (!query) {
			return Response.json({ error: "Query parameter 'q' required" }, { status: 400 });
		}
		const filters: Record<string, string> = {};
		for (const [key, value] of url.searchParams.entries()) {
			if (key !== "q") filters[key] = value;
		}
		const results = searchWithFacets(query, filters);
		return Response.json(results);
	}

	return null;
}
