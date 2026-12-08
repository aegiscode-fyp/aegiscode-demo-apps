'use strict';
// NOSQL-02, safe: a plain equality filter on a string, no server-side JavaScript.
const express = require('express');
const { collection } = require('../../../../lib/mongo');

const router = express.Router();

router.get('/', async (req, res) => {
  try {
    const products = await collection('NOSQL-02-safe', [{ name: 'Mug', stock: 4 }, { name: 'Hat', stock: 0 }]);
    const name = String(req.query.name || '');
    const rows = await products.find({ name: { $eq: name } }).toArray(); // @bench safe-line
    res.json(rows);
  } catch (err) {
    res.status(503).json({ error: err.message });
  }
});

module.exports = router;
