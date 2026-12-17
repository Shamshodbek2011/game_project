const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const express = require("express");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const { Server } = require("socket.io");

const PORT = Number(process.env.PORT) || 3000;
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 14;
const COOKIE_NAME = "gv_session";
const ALLOWED_AVATARS = new Set(["🎮", "👾", "🦊", "🐼", "🚀", "🐲"]);

const dataDirectory = path.join(__dirname, ".data");
fs.mkdirSync(dataDirectory, { recursive: true });
const database = new Database(path.join(dataDirectory, "gameverse.sqlite"));
database.pragma("journal_mode = WAL");
database.pragma("foreign_keys = ON");
database.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    avatar TEXT NOT NULL DEFAULT '🎮',
    password_hash TEXT NOT NULL,
    score INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS chat_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    avatar TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS reaction_rounds (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ready_at INTEGER NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
  CREATE INDEX IF NOT EXISTS idx_chat_created ON chat_messages(created_at);
  CREATE INDEX IF NOT EXISTS idx_reaction_round_user ON reaction_rounds(user_id, ready_at);
`);

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const loginAttempts = new Map();
const onlineSockets = new Map();

app.disable("x-powered-by");
app.use(express.json({ limit: "16kb" }));
app.use((error, req, res, next) => {
  if (req.path.startsWith("/api") && error?.type === "entity.parse.failed") {
    return res.status(400).json({ error: "Noto‘g‘ri JSON so‘rov." });
  }
  if (req.path.startsWith("/api") && error?.type === "entity.too.large") {
    return res.status(413).json({ error: "So‘rov hajmi juda katta." });
  }
  next(error);
});

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function getPublicUser(user) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    avatar: user.avatar,
    score: user.score,
    level: Math.floor(user.score / 1500) + 1
  };
}

function sessionUser(token) {
  if (!token) return null;
  const session = database.prepare(`
    SELECT users.* FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
  `).get(hashToken(token), Date.now());
  return session || null;
}

function cookieToken(cookieHeader) {
  const match = new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`).exec(cookieHeader || "");
  if (!match) return null;
  try { return decodeURIComponent(match[1]); }
  catch { return null; }
}

function setSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_TTL_MS / 1000}${secure}`);
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0${secure}`);
}

function requireAuth(req, res, next) {
  const user = sessionUser(cookieToken(req.headers.cookie));
  if (!user) return res.status(401).json({ error: "Davom etish uchun tizimga kiring." });
  req.user = user;
  next();
}

function issueSession(userId, res) {
  const token = crypto.randomBytes(32).toString("base64url");
  database.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .run(hashToken(token), userId, Date.now() + SESSION_TTL_MS);
  setSessionCookie(res, token);
}

function loginRateLimit(req, res, next) {
  const now = Date.now();
  const key = req.ip;
  const attempt = loginAttempts.get(key);
  if (attempt && attempt.expiresAt > now && attempt.count >= 10) {
    return res.status(429).json({ error: "Urinishlar ko‘payib ketdi. Birozdan so‘ng qayta urinib ko‘ring." });
  }
  if (!attempt || attempt.expiresAt <= now) loginAttempts.set(key, { count: 1, expiresAt: now + 15 * 60 * 1000 });
  else attempt.count += 1;
  next();
}

function getLeaderboard() {
  return database.prepare(`
    SELECT id, name, avatar, score, created_at FROM users
    ORDER BY score DESC, created_at ASC LIMIT 20
  `).all().map((user, index) => ({ ...getPublicUser(user), rank: index + 1 }));
}

function sendPresence() {
  const players = [];
  for (const [userId, sockets] of onlineSockets) {
    const user = database.prepare("SELECT id, name, avatar FROM users WHERE id = ?").get(userId);
    if (user && sockets.size) players.push(user);
  }
  io.to("lobby").emit("lobby:presence", players);
  io.emit("stats:update", { onlinePlayers: onlineSockets.size });
}

app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));

app.get("/api/me", (req, res) => {
  const user = sessionUser(cookieToken(req.headers.cookie));
  res.json({ user: user ? getPublicUser(user) : null });
});

app.post("/api/auth/signup", loginRateLimit, async (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const name = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  const avatar = ALLOWED_AVATARS.has(req.body.avatar) ? req.body.avatar : "🎮";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return res.status(400).json({ error: "To‘g‘ri email manzilini kiriting." });
  }
  if (name.length < 2 || name.length > 20) {
    return res.status(400).json({ error: "O‘yinchi nomi 2–20 ta belgidan iborat bo‘lsin." });
  }
  if (password.length < 8 || Buffer.byteLength(password, "utf8") > 72) {
    return res.status(400).json({ error: "Parol kamida 8 ta belgidan iborat bo‘lishi kerak." });
  }
  if (database.prepare("SELECT 1 FROM users WHERE email = ?").get(email)) {
    return res.status(409).json({ error: "Bu email bilan hisob mavjud. Tizimga kiring." });
  }
  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const result = database.prepare(`
      INSERT INTO users (email, name, avatar, password_hash, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(email, name, avatar, passwordHash, Date.now());
    const user = database.prepare("SELECT * FROM users WHERE id = ?").get(result.lastInsertRowid);
    loginAttempts.delete(req.ip);
    issueSession(user.id, res);
    res.status(201).json({ user: getPublicUser(user) });
    io.emit("leaderboard:update", getLeaderboard());
  } catch (error) {
    if (error.code === "SQLITE_CONSTRAINT_UNIQUE") return res.status(409).json({ error: "Bu email bilan hisob mavjud." });
    console.error("Account creation failed:", error);
    res.status(500).json({ error: "Hisob yaratishda xatolik yuz berdi." });
  }
});

app.post("/api/auth/login", loginRateLimit, async (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  const user = database.prepare("SELECT * FROM users WHERE email = ?").get(email);
  const matches = user && password.length <= 72 ? await bcrypt.compare(password, user.password_hash) : false;
  if (!matches) return res.status(401).json({ error: "Email yoki parol noto‘g‘ri." });
  loginAttempts.delete(req.ip);
  issueSession(user.id, res);
  res.json({ user: getPublicUser(user) });
});

app.post("/api/auth/logout", (req, res) => {
  const token = cookieToken(req.headers.cookie);
  const user = sessionUser(token);
  if (token) database.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashToken(token));
  if (user) {
    const activeSockets = onlineSockets.get(user.id);
    if (activeSockets) {
      for (const socketId of activeSockets) {
        const socket = io.sockets.sockets.get(socketId);
        if (socket) socket.disconnect(true);
      }
    }
  }
  clearSessionCookie(res);
  res.json({ success: true });
});

app.patch("/api/profile", requireAuth, (req, res) => {
  const name = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const avatar = ALLOWED_AVATARS.has(req.body.avatar) ? req.body.avatar : null;
  if (name.length < 2 || name.length > 20 || !avatar) {
    return res.status(400).json({ error: "Ism yoki avatar noto‘g‘ri." });
  }
  database.prepare("UPDATE users SET name = ?, avatar = ? WHERE id = ?").run(name, avatar, req.user.id);
  res.json({ user: getPublicUser(database.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id)) });
});

app.get("/api/leaderboard", (req, res) => res.json({ players: getLeaderboard() }));
app.get("/api/stats", (req, res) => res.json({
  onlinePlayers: onlineSockets.size,
  registeredPlayers: database.prepare("SELECT COUNT(*) AS count FROM users").get().count
}));

app.post("/api/reaction/start", requireAuth, (req, res) => {
  const now = Date.now();
  database.prepare("DELETE FROM reaction_rounds WHERE completed = 1 OR ready_at < ?").run(now - 60_000);
  const id = crypto.randomBytes(18).toString("base64url");
  const waitMs = 1300 + Math.floor(Math.random() * 2600);
  database.prepare("INSERT INTO reaction_rounds (id, user_id, ready_at) VALUES (?, ?, ?)")
    .run(id, req.user.id, now + waitMs);
  res.json({ roundId: id, waitMs });
});

app.post("/api/reaction/result", requireAuth, (req, res) => {
  const roundId = typeof req.body.roundId === "string" ? req.body.roundId : "";
  const round = database.prepare("SELECT * FROM reaction_rounds WHERE id = ? AND user_id = ?")
    .get(roundId, req.user.id);
  if (!round || round.completed) return res.status(400).json({ error: "Bu raund yaroqsiz yoki allaqachon yakunlangan." });
  if (Date.now() < round.ready_at) {
    database.prepare("UPDATE reaction_rounds SET completed = 1 WHERE id = ?").run(roundId);
    return res.status(409).json({ error: "Juda erta bosdingiz. Yashil signalni kuting." });
  }
  const elapsedMs = Math.min(Date.now() - round.ready_at, 30_000);
  const points = Math.max(10, Math.round(500 - elapsedMs / 3));
  const update = database.transaction(() => {
    const completed = database.prepare("UPDATE reaction_rounds SET completed = 1 WHERE id = ? AND completed = 0").run(roundId);
    if (!completed.changes) return null;
    database.prepare("UPDATE users SET score = score + ? WHERE id = ?").run(points, req.user.id);
    return database.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
  });
  const user = update();
  if (!user) return res.status(409).json({ error: "Raund allaqachon yakunlangan." });
  const publicUser = getPublicUser(user);
  io.emit("leaderboard:update", getLeaderboard());
  res.json({ user: publicUser, points, elapsedMs });
});

app.use("/api", (req, res) => res.status(404).json({ error: "API manzili topilmadi." }));

io.use((socket, next) => {
  const user = sessionUser(cookieToken(socket.handshake.headers.cookie));
  if (!user) return next(new Error("Tizimga kirish talab qilinadi."));
  socket.data.user = getPublicUser(user);
  next();
});

io.on("connection", socket => {
  const user = socket.data.user;
  socket.join("lobby");
  const sockets = onlineSockets.get(user.id) || new Set();
  sockets.add(socket.id);
  onlineSockets.set(user.id, sockets);
  socket.emit("lobby:history", database.prepare(`
    SELECT id, name, avatar, message, created_at AS createdAt
    FROM chat_messages ORDER BY id DESC LIMIT 50
  `).all().reverse());
  sendPresence();
  const recentMessages = [];

  socket.on("chat:send", (rawMessage, acknowledge) => {
    const message = typeof rawMessage === "string" ? rawMessage.trim() : "";
    if (!message || message.length > 500) {
      if (typeof acknowledge === "function") acknowledge({ error: "Xabar 1–500 ta belgidan iborat bo‘lsin." });
      return;
    }
    const now = Date.now();
    while (recentMessages.length && now - recentMessages[0] > 5000) recentMessages.shift();
    if (recentMessages.length >= 5) {
      if (typeof acknowledge === "function") acknowledge({ error: "Juda tez-tez xabar yuboryapsiz. Biroz kuting." });
      return;
    }
    const currentUser = database.prepare("SELECT id, name, avatar FROM users WHERE id = ?").get(user.id);
    if (!currentUser) {
      if (typeof acknowledge === "function") acknowledge({ error: "Hisob topilmadi. Qayta kiring." });
      return;
    }
    recentMessages.push(now);
    const createdAt = now;
    const result = database.prepare(`
      INSERT INTO chat_messages (user_id, name, avatar, message, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(user.id, currentUser.name, currentUser.avatar, message, createdAt);
    const chatMessage = { id: result.lastInsertRowid, name: currentUser.name, avatar: currentUser.avatar, message, createdAt };
    io.to("lobby").emit("chat:message", chatMessage);
    if (typeof acknowledge === "function") acknowledge({ success: true });
  });

  socket.on("disconnect", () => {
    const activeSockets = onlineSockets.get(user.id);
    if (activeSockets) {
      activeSockets.delete(socket.id);
      if (!activeSockets.size) onlineSockets.delete(user.id);
    }
    sendPresence();
  });
});

const cleanupTimer = setInterval(() => {
  database.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(Date.now());
  database.prepare("DELETE FROM chat_messages WHERE id NOT IN (SELECT id FROM chat_messages ORDER BY id DESC LIMIT 500)").run();
}, 60 * 60 * 1000);
cleanupTimer.unref();

server.listen(PORT, () => {
  console.log(`GAMEVERSE is running at http://localhost:${PORT}`);
});

function shutdown() {
  io.close();
  server.close(() => {
    database.close();
    process.exit(0);
  });
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
