const { MongoClient, ObjectId } = require("mongodb");
const crypto = require("crypto");

let clientPromise;
function client() {
  if (!clientPromise) {
    const c = new MongoClient(process.env.MONGODB_URI, { maxPoolSize: 5, serverSelectionTimeoutMS: 10000 });
    clientPromise = c.connect();
  }
  return clientPromise;
}
const dbName = process.env.MONGODB_DB || "harvestlink";
const cookieName = "hl_admin";
function sign(value) { return crypto.createHmac("sha256", process.env.ADMIN_SESSION_SECRET).update(value).digest("base64url"); }
function makeToken(email) {
  const payload = Buffer.from(JSON.stringify({ email, exp: Date.now() + 8 * 60 * 60 * 1000 })).toString("base64url");
  return payload + "." + sign(payload);
}
function verifyToken(req) {
  const raw = (req.headers.cookie || "").split(";").map(x => x.trim()).find(x => x.startsWith(cookieName + "="));
  if (!raw || !process.env.ADMIN_SESSION_SECRET) return null;
  const token = decodeURIComponent(raw.slice(cookieName.length + 1));
  const parts = token.split(".");
  if (parts.length !== 2 || sign(parts[0]) !== parts[1]) return null;
  try { const p = JSON.parse(Buffer.from(parts[0], "base64url").toString()); return p.exp > Date.now() ? p : null; } catch { return null; }
}
function send(res, status, body) { res.status(status).json(body); }
function idFilter(id) { return ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id }; }
function out(doc) { if (!doc) return doc; const { _id, ...rest } = doc; return { id: String(_id), ...rest }; }
async function audit(db, actor, action, entity, id, details = {}) {
  await db.collection("admin_audit_logs").insertOne({ actorEmail: actor, action, entity, entityId: String(id || ""), details, createdAt: new Date() });
}
module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const path = Array.isArray(req.query.path) ? req.query.path.join("/") : (req.query.path || "");
  const method = req.method;
  if (!process.env.MONGODB_URI) return send(res, 503, { error: "Database is not configured. Add MONGODB_URI in Vercel environment variables." });
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD || !process.env.ADMIN_SESSION_SECRET) return send(res, 503, { error: "Admin credentials are not configured in Vercel." });
  let db;
  try {
    const c = await client();
    db = c.db(dbName);
    if (path === "health" && method === "GET") { await db.command({ ping: 1 }); return send(res, 200, { status: "ok", database: dbName, mongo: "connected" }); }
    if (path === "admin/login" && method === "POST") {
      const { email, password } = req.body || {};
      const a = Buffer.from(String(email || "").trim().toLowerCase());
      const b = Buffer.from(String(process.env.ADMIN_EMAIL).trim().toLowerCase());
      const pa = Buffer.from(String(password || ""));
      const pb = Buffer.from(String(process.env.ADMIN_PASSWORD));
      const emailOK = a.length === b.length && crypto.timingSafeEqual(a, b);
      const passOK = pa.length === pb.length && crypto.timingSafeEqual(pa, pb);
      if (!emailOK || !passOK) return send(res, 401, { error: "Invalid email or password." });
      res.setHeader("Set-Cookie", cookieName + "=" + encodeURIComponent(makeToken(String(process.env.ADMIN_EMAIL).trim().toLowerCase())) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800");
      return send(res, 200, { ok: true, email: String(process.env.ADMIN_EMAIL).trim().toLowerCase() });
    }
    if (path === "admin/logout" && method === "POST") {
      res.setHeader("Set-Cookie", cookieName + "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
      return send(res, 200, { ok: true });
    }
    if (path === "admin/session" && method === "GET") {
      const session = verifyToken(req);
      return session ? send(res, 200, { authenticated: true, email: session.email }) : send(res, 401, { authenticated: false });
    }
    if (path === "listings" && method === "GET") {
      const rows = await db.collection("listings").find({ status: "active" }).sort({ createdAt: -1 }).limit(100).toArray();
      return send(res, 200, { listings: rows.map(out) });
    }
    if (path === "requests" && method === "POST") {
      const body = req.body || {};
      for (const k of ["crop", "quantity", "location"]) if (!String(body[k] || "").trim()) return send(res, 400, { error: "Crop, quantity and delivery location are required." });
      const row = { crop: String(body.crop).trim().slice(0, 120), quantity: String(body.quantity).trim().slice(0, 100), location: String(body.location).trim().slice(0, 160), notes: String(body.notes || "").trim().slice(0, 2000), status: "open", createdAt: new Date() };
      const result = await db.collection("buyer_requests").insertOne(row);
      return send(res, 201, { ok: true, id: String(result.insertedId) });
    }
    const session = verifyToken(req);
    if (!session) return send(res, 401, { error: "Administrator sign-in required." });
    if (path === "admin/dashboard" && method === "GET") {
      const [listings, users, orders, reports, requests, activity] = await Promise.all([
        db.collection("listings").find({}).sort({ createdAt: -1 }).limit(500).toArray(),
        db.collection("users").find({}).sort({ createdAt: -1 }).limit(500).toArray(),
        db.collection("orders").find({}).sort({ createdAt: -1 }).limit(500).toArray(),
        db.collection("reports").find({}).sort({ createdAt: -1 }).limit(500).toArray(),
        db.collection("buyer_requests").find({}).sort({ createdAt: -1 }).limit(500).toArray(),
        db.collection("admin_audit_logs").find({}).sort({ createdAt: -1 }).limit(500).toArray()
      ]);
      return send(res, 200, { listings: listings.map(out), users: users.map(out), orders: orders.map(out), reports: reports.map(out), requests: requests.map(out), activity: activity.map(out) });
    }
    const parts = path.split("/");
    if (parts[0] !== "admin" || !["listings", "users", "orders", "reports", "requests"].includes(parts[1])) return send(res, 404, { error: "Not found." });
    const entity = parts[1], id = parts[2], col = ({ listings: "listings", users: "users", orders: "orders", reports: "reports", requests: "buyer_requests" })[entity];
    if (method === "POST" && !id && entity === "listings") {
      const b = req.body || {};
      if (!String(b.name || "").trim() || !String(b.category || "").trim()) return send(res, 400, { error: "Listing name and category are required." });
      const row = { name: String(b.name).trim().slice(0, 160), category: String(b.category).trim().slice(0, 100), description: String(b.description || "").trim().slice(0, 4000), priceNgn: Number(b.priceNgn || 0), unit: String(b.unit || "kg").slice(0, 40), quantity: Number(b.quantity || 0), location: String(b.location || "").trim().slice(0, 200), imageUrl: String(b.imageUrl || "").trim().slice(0, 2000), status: ["active", "draft", "paused", "sold_out", "rejected"].includes(b.status) ? b.status : "draft", sellerName: String(b.sellerName || "").trim().slice(0, 160), harvestDate: String(b.harvestDate || "").slice(0, 30), createdAt: new Date(), updatedAt: new Date() };
      const r = await db.collection(col).insertOne(row); await audit(db, session.email, "created", entity, r.insertedId, { name: row.name }); return send(res, 201, { listing: out({ _id: r.insertedId, ...row }) });
    }
    if (id && method === "PATCH") {
      const b = req.body || {}, allowed = entity === "listings" ? ["name", "category", "description", "priceNgn", "unit", "quantity", "location", "imageUrl", "status", "sellerName", "harvestDate"] : entity === "users" ? ["status", "role", "name", "phone"] : entity === "orders" ? ["status", "paymentStatus", "adminNotes"] : entity === "reports" ? ["status", "adminNotes"] : ["status", "adminNotes"];
      const update = {};
      for (const k of allowed) if (Object.prototype.hasOwnProperty.call(b, k)) update[k] = b[k];
      update.updatedAt = new Date();
      const r = await db.collection(col).updateOne(idFilter(id), { $set: update });
      if (!r.matchedCount) return send(res, 404, { error: "Record not found." });
      await audit(db, session.email, "updated", entity, id, update);
      return send(res, 200, { ok: true });
    }
    if (id && method === "DELETE" && entity === "listings") {
      const r = await db.collection(col).deleteOne(idFilter(id));
      if (!r.deletedCount) return send(res, 404, { error: "Listing not found." });
      await audit(db, session.email, "deleted", entity, id);
      return send(res, 200, { ok: true });
    }
    return send(res, 405, { error: "Method not allowed." });
  } catch (e) {
    console.error("HarvestLink API error", e);
    return send(res, 500, { error: "A server error occurred. Check Vercel function logs for details." });
  }
};