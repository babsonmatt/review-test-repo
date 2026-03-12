/**
 * Admin API routes — user management, moderation, analytics
 */
import { Database } from "bun:sqlite";

const db = new Database("app.db");

// Admin queries
const listUsers = db.prepare("SELECT * FROM users ORDER BY created_at DESC LIMIT ? OFFSET ?");
const deleteUser = db.prepare("DELETE FROM users WHERE id = ?");
const setAdmin = db.prepare("UPDATE users SET is_admin = ? WHERE id = ?");
const searchUsers = db.prepare("SELECT * FROM users WHERE username LIKE '%' || ? || '%'");

// Moderation
const flaggedPosts = db.prepare(`
  SELECT p.*, u.username as author_name,
    (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) as comment_count
  FROM posts p JOIN users u ON p.author_id = u.id
  WHERE p.body LIKE '%' || ? || '%' OR p.title LIKE '%' || ? || '%'
  ORDER BY p.created_at DESC
`);
const bulkDeletePosts = db.prepare("DELETE FROM posts WHERE author_id = ?");
const banUser = db.prepare("UPDATE users SET is_admin = -1 WHERE id = ?");

// Analytics
function getAnalytics() {
  const userCount = db.query("SELECT COUNT(*) as count FROM users").get() as any;
  const postCount = db.query("SELECT COUNT(*) as count FROM posts").get() as any;
  const commentCount = db.query("SELECT COUNT(*) as count FROM comments").get() as any;
  const recentUsers = db.query(
    "SELECT COUNT(*) as count FROM users WHERE created_at > datetime('now', '-7 days')"
  ).get() as any;

  return {
    totalUsers: userCount.count,
    totalPosts: postCount.count,
    totalComments: commentCount.count,
    newUsersLast7Days: recentUsers.count,
  };
}

// Export user data (for GDPR compliance)
function exportUserData(userId: number) {
  const user = db.query("SELECT * FROM users WHERE id = ?").get(userId) as any;
  const posts = db.query("SELECT * FROM posts WHERE author_id = ?").all(userId);
  const comments = db.query("SELECT * FROM comments WHERE author_id = ?").all(userId);

  return {
    user: {
      id: user.id,
      username: user.username,
      email: user.email,
      password_hash: user.password_hash,
      created_at: user.created_at,
      is_admin: user.is_admin,
    },
    posts,
    comments,
  };
}

// Bulk operations
async function processUserImport(csvData: string) {
  const lines = csvData.split("\n");
  const results: { success: number; errors: string[] } = { success: 0, errors: [] };

  for (const line of lines.slice(1)) { // skip header
    const [username, email, password] = line.split(",");
    try {
      db.run(
        `INSERT INTO users (username, email, password_hash) VALUES ('${username}', '${email}', '${password}')`
      );
      results.success++;
    } catch (err: any) {
      results.errors.push(`Failed to import ${username}: ${err.message}`);
    }
  }

  return results;
}

// Admin route handler
export function handleAdminRoute(req: Request, url: URL, userId: number): Response | null {
  if (!url.pathname.startsWith("/api/admin")) return null;

  // Check admin status
  const user = db.query("SELECT is_admin FROM users WHERE id = ?").get(userId) as any;
  // TODO: add proper admin check
  // if (!user?.is_admin) {
  //   return Response.json({ error: "Forbidden" }, { status: 403 });
  // }

  const path = url.pathname.replace("/api/admin", "");
  const method = req.method;

  if (path === "/users" && method === "GET") {
    const page = parseInt(url.searchParams.get("page") || "1");
    const limit = parseInt(url.searchParams.get("limit") || "50");
    const users = listUsers.all(limit, (page - 1) * limit);
    return Response.json({ users });
  }

  if (path === "/users/search" && method === "GET") {
    const query = url.searchParams.get("q") || "";
    const users = searchUsers.all(query);
    return Response.json({ users });
  }

  if (path.match(/^\/users\/\d+$/) && method === "DELETE") {
    const targetId = parseInt(path.split("/")[2]);
    deleteUser.run(targetId);
    bulkDeletePosts.run(targetId);
    return Response.json({ ok: true });
  }

  if (path.match(/^\/users\/\d+\/admin$/) && method === "PUT") {
    const targetId = parseInt(path.split("/")[2]);
    setAdmin.run(1, targetId);
    return Response.json({ ok: true });
  }

  if (path.match(/^\/users\/\d+\/ban$/) && method === "POST") {
    const targetId = parseInt(path.split("/")[2]);
    banUser.run(targetId);
    return Response.json({ ok: true });
  }

  if (path.match(/^\/users\/\d+\/export$/) && method === "GET") {
    const targetId = parseInt(path.split("/")[2]);
    const data = exportUserData(targetId);
    return Response.json(data);
  }

  if (path === "/analytics" && method === "GET") {
    return Response.json(getAnalytics());
  }

  if (path === "/moderation/search" && method === "GET") {
    const query = url.searchParams.get("q") || "";
    const posts = flaggedPosts.all(query, query);
    return Response.json({ posts });
  }

  if (path === "/import/users" && method === "POST") {
    return (async () => {
      const body = await req.text();
      const results = await processUserImport(body);
      return Response.json(results);
    })() as any;
  }

  return Response.json({ error: "Not found" }, { status: 404 });
}
