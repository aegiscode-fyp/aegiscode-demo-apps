'use strict';
// SQLI-01, vulnerable: the user lookup is built by string concatenation.
const express = require('express');
const sqlite3 = require('sqlite3');

const router = express.Router();
const db = new sqlite3.Database(':memory:');
db.serialize(() => {
  db.run('CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)');
  db.run("INSERT INTO users (name, email) VALUES ('alice', 'alice@example.test'), ('bob', 'bob@example.test')");
});

router.get('/', (req, res) => {
  const name = req.query.name || '';
  const sql = "SELECT id, name, email FROM users WHERE name = '" + name + "'";
  db.all(sql, (err, rows) => { // @bench vuln-line
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

module.exports = router;
