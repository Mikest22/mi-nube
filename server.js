const express = require("express");
const session = require("express-session");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

const UPLOAD_DIR = path.join(__dirname, "uploads");
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

const db = new Database("database.db");

db.prepare(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE,
  password TEXT
)
`).run();

db.prepare(`
CREATE TABLE IF NOT EXISTS files (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  original_name TEXT,
  saved_name TEXT,
  size INTEGER,
  created_at TEXT
)
`).run();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: "cambia-esta-clave-secreta",
  resave: false,
  saveUninitialized: false
}));

app.use(express.static("public"));

function requireLogin(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: "No has iniciado sesión" });
  }
  next();
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, UPLOAD_DIR);
  },
  filename: (req, file, cb) => {
    const safeName = Date.now() + "-" + file.originalname.replace(/[^\w.\-]/g, "_");
    cb(null, safeName);
  }
});

const upload = multer({
  storage,
  limits: {
    fileSize: 200 * 1024 * 1024
  }
});

app.post("/api/register", async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.json({ error: "Falta usuario o contraseña" });
  }

  const hash = await bcrypt.hash(password, 10);

  try {
    const info = db.prepare("INSERT INTO users (username, password) VALUES (?, ?)").run(username, hash);
    req.session.userId = info.lastInsertRowid;
    req.session.username = username;
    res.json({ ok: true });
  } catch {
    res.json({ error: "Ese usuario ya existe" });
  }
});

app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;

  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);

  if (!user) {
    return res.json({ error: "Usuario no encontrado" });
  }

  const valid = await bcrypt.compare(password, user.password);

  if (!valid) {
    return res.json({ error: "Contraseña incorrecta" });
  }

  req.session.userId = user.id;
  req.session.username = user.username;

  res.json({ ok: true });
});

app.post("/api/logout", (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

app.get("/api/me", (req, res) => {
  if (!req.session.userId) {
    return res.json({ logged: false });
  }

  res.json({
    logged: true,
    username: req.session.username
  });
});

app.post("/api/upload", requireLogin, upload.single("file"), (req, res) => {
  if (!req.file) {
    return res.json({ error: "No se subió ningún archivo" });
  }

  db.prepare(`
    INSERT INTO files (user_id, original_name, saved_name, size, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(
    req.session.userId,
    req.file.originalname,
    req.file.filename,
    req.file.size,
    new Date().toLocaleString()
  );

  res.json({ ok: true });
});

app.get("/api/files", requireLogin, (req, res) => {
  const files = db.prepare(`
    SELECT id, original_name, size, created_at 
    FROM files 
    WHERE user_id = ?
    ORDER BY id DESC
  `).all(req.session.userId);

  res.json(files);
});

app.get("/api/download/:id", requireLogin, (req, res) => {
  const file = db.prepare(`
    SELECT * FROM files 
    WHERE id = ? AND user_id = ?
  `).get(req.params.id, req.session.userId);

  if (!file) {
    return res.status(404).send("Archivo no encontrado");
  }

  res.download(path.join(UPLOAD_DIR, file.saved_name), file.original_name);
});

app.delete("/api/delete/:id", requireLogin, (req, res) => {
  const file = db.prepare(`
    SELECT * FROM files 
    WHERE id = ? AND user_id = ?
  `).get(req.params.id, req.session.userId);

  if (!file) {
    return res.json({ error: "Archivo no encontrado" });
  }

  const filePath = path.join(UPLOAD_DIR, file.saved_name);

  if (fs.existsSync(filePath)) {
    fs.unlinkSync(filePath);
  }

  db.prepare("DELETE FROM files WHERE id = ?").run(req.params.id);

  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log("Servidor iniciado en puerto " + PORT);
});