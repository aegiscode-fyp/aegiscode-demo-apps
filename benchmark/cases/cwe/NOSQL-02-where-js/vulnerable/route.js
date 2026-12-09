'use strict';
// NOSQL-02, vulnerable: the search term is pasted into a $where JavaScript expression.
const express = require('express');
const { collection } = require('../../../../lib/mongo');

const router = express.Router();

router.get('/', async (req, res) => {
  try {
    const products = await collection('NOSQL-02-vulnerable', [{ name: 'Mug', stock: 4 }, { name: 'Hat', stock: 0 }]);
    const name = req.query.name || '';
    const rows = await products.find({ $where: "this.name == '" + name + "'" }).toArray(); // @bench vuln-line
    res.json(rows);
  } catch (err) {
    res.status(503).json({ error: err.message });
  }
});

module.exports = router;
