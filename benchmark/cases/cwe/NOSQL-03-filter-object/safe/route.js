'use strict';
// NOSQL-03, safe: the server builds the filter itself; customer must be a string, minTotal a number.
const express = require('express');
const { collection } = require('../../../../lib/mongo');

const router = express.Router();

router.post('/', express.json(), async (req, res) => {
  const { customer, minTotal } = (req.body && req.body.filter) || {};
  if (typeof customer !== 'string') return res.status(400).json({ error: 'customer must be a string' });
  const filter = { customer: { $eq: customer } };
  if (typeof minTotal === 'number') filter.total = { $gte: minTotal };
  try {
    const orders = await collection('NOSQL-03-safe', [{ customer: 'alice', total: 20 }, { customer: 'bob', total: 35 }]);
    const rows = await orders.find(filter).toArray(); // @bench safe-line
    res.json(rows);
  } catch (err) {
    res.status(503).json({ error: err.message });
  }
});

module.exports = router;
