'use strict';
// CODE-02, safe: the filter is a field, an operator from a fixed list and a value.
const express = require('express');

const router = express.Router();
const ROWS = [{ name: 'Mug', price: 8.5 }, { name: 'Hat', price: 15 }, { name: 'Pen', price: 2 }];
const FIELDS = new Set(['name', 'price']);
const COMPARE = { eq: (a, b) => a == b, lt: (a, b) => a < b, gt: (a, b) => a > b };

router.get('/', (req, res) => {
  const { field = 'price', op = 'gt', value = '0' } = req.query;
  if (!FIELDS.has(field) || !Object.hasOwn(COMPARE, op)) return res.status(400).json({ error: 'bad filter' });
  const target = field === 'price' ? Number(value) : String(value);
  res.json(ROWS.filter((row) => COMPARE[op](row[field], target))); // @bench safe-line
});

module.exports = router;
