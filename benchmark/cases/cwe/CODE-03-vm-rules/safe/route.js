'use strict';
// CODE-03, safe: a discount rule is data (a threshold and a percentage), never code.
const express = require('express');

const router = express.Router();

router.post('/', express.json(), (req, res) => {
  const cart = { total: 120, items: 3 };
  const { minTotal, percent } = (req.body && req.body.rule) || {};
  if (typeof minTotal !== 'number' || typeof percent !== 'number' || percent < 0 || percent > 50) {
    return res.status(400).json({ error: 'rule must be { minTotal: number, percent: 0..50 }' });
  }
  const discount = cart.total >= minTotal ? (cart.total * percent) / 100 : 0; // @bench safe-line
  res.json({ total: cart.total - discount });
});

module.exports = router;
