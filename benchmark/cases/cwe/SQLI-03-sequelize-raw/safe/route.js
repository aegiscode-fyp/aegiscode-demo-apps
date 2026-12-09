'use strict';
// SQLI-03, safe: the raw query uses Sequelize replacements, which are escaped.
const express = require('express');
const { Sequelize, QueryTypes } = require('sequelize');

const router = express.Router();
const sequelize = new Sequelize({ dialect: 'sqlite', storage: ':memory:', logging: false });
const ready = sequelize
  .query('CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, total REAL)')
  .then(() => sequelize.query("INSERT INTO orders (customer, total) VALUES ('alice', 20), ('bob', 35)"));

router.post('/', express.json(), async (req, res) => {
  await ready;
  try {
    const customer = String(req.body.customer || '');
    const rows = await sequelize.query('SELECT id, total FROM orders WHERE customer = :customer', { // @bench safe-line
      replacements: { customer },
      type: QueryTypes.SELECT,
    });
    res.json(rows);
  } catch {
    res.status(500).json({ error: 'query failed' });
  }
});

module.exports = router;
