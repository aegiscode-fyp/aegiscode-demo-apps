'use strict';
// CODE-02, vulnerable: a report filter written by the visitor is compiled with new Function().
const express = require('express');

const router = express.Router();
const ROWS = [{ name: 'Mug', price: 8.5 }, { name: 'Hat', price: 15 }, { name: 'Pen', price: 2 }];

router.get('/', (req, res) => {
  const condition = req.query.where || 'true';
  try {
    const keep = new Function('row', 'return ' + condition); // @bench vuln-line
    res.json(ROWS.filter((row) => keep(row)));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

module.exports = router;
