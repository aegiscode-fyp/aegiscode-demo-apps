'use strict';
// SQLI-02, safe: the sort column is looked up in an allow-list of known columns.
const express = require('express');
const sqlite3 = require('sqlite3');

const router = express.Router();
const db = new sqlite3.Database(':memory:');
db.serialize(() => {
  db.run('CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)');
  db.run("INSERT INTO products (name, price) VALUES ('Mug', 8.5), ('Hat', 15), ('Pen', 2)");
});
const SORT_COLUMNS = { name: 'name', price: 'price', newest: 'id DESC' };

router.get('/', (req, res) => {
  const column = SORT_COLUMNS[String(req.query.sort)] || 'name';
  db.all('SELECT id, name, price FROM products ORDER BY ' + column, (err, rows) => { // @bench safe-line
    if (err) return res.status(500).json({ error: 'query failed' });
    res.json(rows);
  });
});

module.exports = router;
