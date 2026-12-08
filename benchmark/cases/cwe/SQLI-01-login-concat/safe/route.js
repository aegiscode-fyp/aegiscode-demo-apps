'use strict';
// SQLI-01, safe: the name is passed as a bound parameter.
const express = require('express');
const sqlite3 = require('sqlite3');

const router = express.Router();
const db = new sqlite3.Database(':memory:');
db.serialize(() => {
  db.run('CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)');
  db.run("INSERT INTO users (name, email) VALUES ('alice', 'alice@example.test'), ('bob', 'bob@example.test')");
});

router.get('/', (req, res) => {
  const name = String(req.query.name || '');
  db.all('SELECT id, name, email FROM users WHERE name = ?', [name], (err, rows) => { // @bench safe-line
    if (err) return res.status(500).json({ error: 'query failed' });
    res.json(rows);
  });
});

module.exports = router;
