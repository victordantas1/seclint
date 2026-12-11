// Exemplo DELIBERADAMENTE VULNERÁVEL, usado apenas para demonstrar o SecLint.
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const { exec } = require("child_process");
const mysql = require("mysql2");

const app = express();
app.use(cors({ origin: "*" }));

const JWT_SECRET = "jwt-segredo-fixo-2024";
const db = mysql.createConnection({ host: "db.interno", user: "root", password: "Root#12345" });
const AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE";

app.get("/produtos", (req, res) => {
  const q = `SELECT * FROM produtos WHERE nome LIKE '%${req.query.nome}%'`;
  db.query(q, (err, rows) => res.json(rows));
});

app.post("/login", (req, res) => {
  const hash = crypto.createHash("md5").update(req.body.senha).digest("hex");
  db.query("SELECT * FROM users WHERE email = '" + req.body.email + "'", (err, rows) => {
    if (rows[0] && rows[0].password === req.body.password) res.send("ok");
  });
});

app.get("/admin/export", (req, res) => {
  exec(`tar czf /tmp/backup.tgz ${req.query.dir}`, () => res.send("ok"));
});

app.delete("/users/:id", (req, res) => {
  db.query("DELETE FROM users WHERE id = " + req.params.id);
  res.send("apagado");
});

app.use(require("express-session")({ secret: "s3ss10n-s3cr3t", cookie: { httpOnly: false, secure: false } }));

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
app.listen(3000, "0.0.0.0");
