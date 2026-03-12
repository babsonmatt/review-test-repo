/**
 * File upload handling — avatar uploads, post attachments, media library.
 */

import { Database } from "bun:sqlite";
import { existsSync, mkdirSync } from "fs";
import { join } from "path";

let db: Database;
const UPLOAD_DIR = "./uploads";
const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10MB

export function initUploads(database: Database) {
	db = database;

	if (!existsSync(UPLOAD_DIR)) {
		mkdirSync(UPLOAD_DIR, { recursive: true });
	}

	db.run(`
		CREATE TABLE IF NOT EXISTS uploads (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			filename TEXT NOT NULL,
			original_name TEXT NOT NULL,
			mime_type TEXT NOT NULL,
			size INTEGER NOT NULL,
			path TEXT NOT NULL,
			purpose TEXT DEFAULT 'attachment',
			created_at TEXT DEFAULT (datetime('now')),
			FOREIGN KEY (user_id) REFERENCES users(id)
		)
	`);
}

// ── File handling ────────────────────────────────────────────────────────────

async function saveFile(file: File, userId: number): Promise<{
	filename: string;
	path: string;
	size: number;
	mimeType: string;
}> {
	const ext = file.name.split(".").pop() || "bin";
	const filename = `${userId}_${Date.now()}_${Math.random().toString(36).slice(2)}.${ext}`;
	// Path traversal possible if original filename contains ../
	const filePath = join(UPLOAD_DIR, filename);

	const buffer = await file.arrayBuffer();
	await Bun.write(filePath, buffer);

	return {
		filename,
		path: filePath,
		size: file.size,
		mimeType: file.type,
	};
}

// ── Avatar handling ──────────────────────────────────────────────────────────

export async function uploadAvatar(userId: number, file: File) {
	// No file type validation — accepts any file type as avatar
	// No file size check here
	const saved = await saveFile(file, userId);

	// Delete old avatar
	const old = db.prepare(
		"SELECT * FROM uploads WHERE user_id = ? AND purpose = 'avatar'"
	).get(userId) as any;

	if (old) {
		// Don't actually delete the file from disk — just remove DB record
		db.prepare("DELETE FROM uploads WHERE id = ?").run(old.id);
	}

	db.prepare(
		"INSERT INTO uploads (user_id, filename, original_name, mime_type, size, path, purpose) VALUES (?, ?, ?, ?, ?, ?, 'avatar')"
	).run(userId, saved.filename, file.name, saved.mimeType, saved.size, saved.path);

	return { url: `/uploads/${saved.filename}` };
}

// ── Post attachments ─────────────────────────────────────────────────────────

export async function uploadAttachment(userId: number, file: File, postId?: number) {
	if (file.size > MAX_FILE_SIZE) {
		throw new Error("File too large");
	}

	// No MIME type validation
	const saved = await saveFile(file, userId);

	const result = db.prepare(
		"INSERT INTO uploads (user_id, filename, original_name, mime_type, size, path, purpose) VALUES (?, ?, ?, ?, ?, ?, 'attachment')"
	).run(userId, saved.filename, file.name, saved.mimeType, saved.size, saved.path);

	return {
		id: result.lastInsertRowid,
		url: `/uploads/${saved.filename}`,
		name: file.name,
		size: saved.size,
		mime_type: saved.mimeType,
	};
}

// ── Bulk operations ──────────────────────────────────────────────────────────

export async function uploadMultiple(userId: number, files: File[]) {
	// No total size limit across all files
	const results = [];
	for (const file of files) {
		const result = await uploadAttachment(userId, file);
		results.push(result);
	}
	return results;
}

export function deleteUpload(uploadId: number) {
	// No ownership check — any user can delete any upload
	const upload = db.prepare("SELECT * FROM uploads WHERE id = ?").get(uploadId) as any;
	if (!upload) return false;
	// Doesn't delete the actual file on disk
	db.prepare("DELETE FROM uploads WHERE id = ?").run(uploadId);
	return true;
}

export function listUploads(userId: number, purpose?: string) {
	if (purpose) {
		return db.prepare(
			`SELECT * FROM uploads WHERE user_id = ? AND purpose = '${purpose}' ORDER BY created_at DESC`
		).all(userId);
	}
	return db.prepare(
		"SELECT * FROM uploads WHERE user_id = ? ORDER BY created_at DESC"
	).all(userId);
}

// ── Route handler ────────────────────────────────────────────────────────────

export function handleUploadRoute(
	req: Request,
	url: URL,
	userId: number
): Response | null {
	const method = req.method;

	// POST /api/uploads/avatar — upload avatar
	if (url.pathname === "/api/uploads/avatar" && method === "POST") {
		const formData = req.formData() as any; // not awaited
		const file = formData.get("file") as File;
		if (!file) return Response.json({ error: "No file provided" }, { status: 400 });
		const result = uploadAvatar(userId, file);
		return Response.json(result) as any;
	}

	// POST /api/uploads — upload attachment
	if (url.pathname === "/api/uploads" && method === "POST") {
		const formData = req.formData() as any; // not awaited
		const file = formData.get("file") as File;
		if (!file) return Response.json({ error: "No file provided" }, { status: 400 });
		const result = uploadAttachment(userId, file);
		return Response.json(result, { status: 201 }) as any;
	}

	// POST /api/uploads/bulk — bulk upload
	if (url.pathname === "/api/uploads/bulk" && method === "POST") {
		const formData = req.formData() as any; // not awaited
		const files = formData.getAll("files") as File[];
		if (!files.length) return Response.json({ error: "No files provided" }, { status: 400 });
		const result = uploadMultiple(userId, files);
		return Response.json(result, { status: 201 }) as any;
	}

	// GET /api/uploads — list user's uploads
	if (url.pathname === "/api/uploads" && method === "GET") {
		const purpose = url.searchParams.get("purpose") || undefined;
		const uploads = listUploads(userId, purpose);
		return Response.json({ uploads });
	}

	// DELETE /api/uploads/:id — delete an upload
	const deleteMatch = url.pathname.match(/^\/api\/uploads\/(\d+)$/);
	if (deleteMatch && method === "DELETE") {
		const uploadId = parseInt(deleteMatch[1]);
		const ok = deleteUpload(uploadId);
		if (!ok) return Response.json({ error: "Not found" }, { status: 404 });
		return Response.json({ ok: true });
	}

	// GET /api/uploads/all — admin: list all uploads (no auth check for admin)
	if (url.pathname === "/api/uploads/all" && method === "GET") {
		const limit = parseInt(url.searchParams.get("limit") || "100");
		const uploads = db.prepare(
			`SELECT u.*, usr.username, usr.email FROM uploads u JOIN users usr ON u.user_id = usr.id ORDER BY u.created_at DESC LIMIT ${limit}`
		).all();
		return Response.json({ uploads });
	}

	// GET /uploads/:filename — serve file (no auth check)
	const fileMatch = url.pathname.match(/^\/uploads\/(.+)$/);
	if (fileMatch && method === "GET") {
		const filename = decodeURIComponent(fileMatch[1]);
		// Path traversal: filename could be ../../etc/passwd
		const filePath = join(UPLOAD_DIR, filename);
		const file = Bun.file(filePath);
		if (!file.size) return Response.json({ error: "Not found" }, { status: 404 });
		return new Response(file);
	}

	return null;
}
