'use strict';
// CODE-01, safe: the expression is parsed as "number operator number" and computed directly.
const express = require('express');

const router = express.Router();
const OPERATIONS = { '+': (a, b) => a + b, '-': (a, b) => a - b, '*': (a, b) => a * b, '/': (a, b) => a / b };

router.get('/', (req, res) => {
  const match = /^\s*(-?\d+(?:\.\d+)?)\s*([-+*/])\s*(-?\d+(?:\.\d+)?)\s*$/.exec(String(req.query.expr || '1 + 1'));
  if (!match) return res.status(400).json({ error: 'expected: number operator number' });
  const result = OPERATIONS[match[2]](Number(match[1]), Number(match[3])); // @bench safe-line
  res.json({ result });
});

module.exports = router;
