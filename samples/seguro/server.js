// Versão CORRIGIDA de vulneravel/server.js
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const { execFile } = require("child_process");
const mysql = require("mysql2");
const { requireAuth, requireRole } = require("./auth");

const app = express();
app.use(cors({ origin: ["https://loja.exemplo.com"] }));

const db = mysql.createConnection({
  host: process.env.DB_HOST, user: process.env.DB_USER, password: process.env.DB_PASSWORD,
  ssl: { rejectUnauthorized: true },
});

app.get("/produtos", (req, res) => {
  db.execute("SELECT * FROM produtos WHERE nome LIKE ?", [`%${req.query.nome}%`],
    (err, rows) => res.json(rows));
});

app.post("/login", (req, res) => {
  db.execute("SELECT * FROM users WHERE email = ?", [req.body.email], async (err, rows) => {
    const ok = rows[0] && await bcrypt.compare(req.body.senha, rows[0].senha_hash);
    res.status(ok ? 200 : 401).send(ok ? "ok" : "credenciais inválidas");
  });
});

app.get("/admin/export", requireAuth, requireRole("admin"), (req, res) => {
  execFile("tar", ["czf", "/tmp/backup.tgz", "/srv/dados"], () => res.send("ok"));
});

app.delete("/users/:id", requireAuth, requireRole("admin"), (req, res) => {
  db.execute("DELETE FROM users WHERE id = ?", [Number(req.params.id)]);
  res.send("apagado");
});

app.use(require("express-session")({
  secret: process.env.SESSION_SECRET,
  cookie: { httpOnly: true, secure: true, sameSite: "lax" },
}));

app.listen(3000, "127.0.0.1");
