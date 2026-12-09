'use strict';
// NOSQL-03, vulnerable: the client sends the whole filter object, so it can add any operator
// and read every customer's orders.
const express = require('express');
const { collection } = require('../../../../lib/mongo');

const router = express.Router();

router.post('/', express.json(), async (req, res) => {
  try {
    const orders = await collection('NOSQL-03-vulnerable', [{ customer: 'alice', total: 20 }, { customer: 'bob', total: 35 }]);
    const rows = await orders.find(req.body.filter).toArray(); // @bench vuln-line
    res.json(rows);
  } catch (err) {
    res.status(503).json({ error: err.message });
  }
});

module.exports = router;
