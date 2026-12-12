require("dotenv").config();
const express = require("express");
const mysql = require("mysql2/promise");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const path = require("path");
const rateLimit = require("express-rate-limit");

const SECRET = process.env.SESSION_SECRET;
if (!SECRET || SECRET === "change-me") {
  console.error("Set a strong SESSION_SECRET in .env");
  process.exit(1);
}

const pool = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || "slipbox",
  waitForConnections: true,
  connectionLimit: 10,
});

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

// ---------- session cookie (HMAC-signed, no extra dependency) ----------
const WEEK = 7 * 24 * 3600 * 1000;
const sign = (v) => crypto.createHmac("sha256", SECRET).update(v).digest("hex");

function setSession(res, userId) {
  const payload = `${userId}.${Date.now() + WEEK}`;
  const value = `${payload}.${sign(payload)}`;
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  res.setHeader("Set-Cookie",
    `sid=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${WEEK / 1000}${secure}`);
}
function clearSession(res) {
  res.setHeader("Set-Cookie", "sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
}
function readSession(req) {
  const m = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie || "");
  if (!m) return null;
  const [id, exp, sig] = m[1].split(".");
  if (!id || !exp || !sig) return null;
  const good = sign(`${id}.${exp}`);
  const a = Buffer.from(sig), b = Buffer.from(good);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  if (Number(exp) < Date.now()) return null;
  return Number(id);
}
function requireAuth(req, res, next) {
  const id = readSession(req);
  if (!id) return res.status(401).json({ error: "Please log in." });
  req.userId = id;
  next();
}

// ---------- rate limits ----------
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 30, standardHeaders: true, legacyHeaders: false });
const sendLimiter = rateLimit({ windowMs: 60 * 1000, max: 8, standardHeaders: true, legacyHeaders: false,
  message: { error: "Slow down a little and try again." } });

const USERNAME_RE = /^[a-z0-9_]{3,20}$/;

// ---------- auth ----------
app.post("/api/register", authLimiter, async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!USERNAME_RE.test(username))
    return res.status(400).json({ error: "Username: 3-20 letters, numbers or underscores." });
  if (password.length < 8 || password.length > 72)
    return res.status(400).json({ error: "Password must be 8-72 characters." });
  try {
    const hash = await bcrypt.hash(password, 11);
    const [r] = await pool.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", [username, hash]);
    setSession(res, r.insertId);
    res.json({ username });
  } catch (e) {
    if (e.code === "ER_DUP_ENTRY") return res.status(409).json({ error: "That username is taken." });
    console.error(e);
    res.status(500).json({ error: "Something went wrong." });
  }
});

app.post("/api/login", authLimiter, async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  try {
    const [rows] = await pool.execute("SELECT id, password_hash FROM users WHERE username = ?", [username]);
    const ok = rows.length && await bcrypt.compare(password, rows[0].password_hash);
    if (!ok) return res.status(401).json({ error: "Wrong username or password." });
    setSession(res, rows[0].id);
    res.json({ username });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Something went wrong." });
  }
});

app.post("/api/logout", (req, res) => { clearSession(res); res.json({ ok: true }); });

app.get("/api/me", requireAuth, async (req, res) => {
  const [rows] = await pool.execute("SELECT username FROM users WHERE id = ?", [req.userId]);
  if (!rows.length) { clearSession(res); return res.status(401).json({ error: "Please log in." }); }
  res.json({ username: rows[0].username });
});

// ---------- messages ----------
// Public: anyone can send to a username. Nothing about the sender is stored.
app.post("/api/u/:username/messages", sendLimiter, async (req, res) => {
  const body = String(req.body.text || "").trim();
  if (!body) return res.status(400).json({ error: "The page is still blank." });
  if (body.length > 500) return res.status(400).json({ error: "Max 500 characters." });
  try {
    const [u] = await pool.execute("SELECT id FROM users WHERE username = ?", [req.params.username.toLowerCase()]);
    if (!u.length) return res.status(404).json({ error: "That box doesn't exist." });
    await pool.execute("INSERT INTO messages (user_id, body) VALUES (?, ?)", [u[0].id, body]);
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Something went wrong." });
  }
});

app.get("/api/u/:username", async (req, res) => {
  const [u] = await pool.execute("SELECT username FROM users WHERE username = ?", [req.params.username.toLowerCase()]);
  if (!u.length) return res.status(404).json({ error: "Not found" });
  res.json({ username: u[0].username });
});

// Private: only the owner reads or deletes.
app.get("/api/messages", requireAuth, async (req, res) => {
  const [rows] = await pool.execute(
    "SELECT id, body, created_at FROM messages WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 500",
    [req.userId]);
  res.json(rows);
});

app.delete("/api/messages/:id", requireAuth, async (req, res) => {
  await pool.execute("DELETE FROM messages WHERE id = ? AND user_id = ?", [Number(req.params.id), req.userId]);
  res.json({ ok: true });
});

app.delete("/api/messages", requireAuth, async (req, res) => {
  await pool.execute("DELETE FROM messages WHERE user_id = ?", [req.userId]);
  res.json({ ok: true });
});

// ---------- pages ----------
app.get("/u/:username", (req, res) => res.sendFile(path.join(__dirname, "public", "send.html")));

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Slip Box running at http://localhost:${port}`));
