'use strict';
// SQLI-02, vulnerable: the sort column comes straight from the query string into ORDER BY,
// where bound parameters cannot be used.
const express = require('express');
const sqlite3 = require('sqlite3');

const router = express.Router();
const db = new sqlite3.Database(':memory:');
db.serialize(() => {
  db.run('CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)');
  db.run("INSERT INTO products (name, price) VALUES ('Mug', 8.5), ('Hat', 15), ('Pen', 2)");
});

router.get('/', (req, res) => {
  const sort = req.query.sort || 'name';
  db.all(`SELECT id, name, price FROM products ORDER BY ${sort}`, (err, rows) => { // @bench vuln-line
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

module.exports = router;
