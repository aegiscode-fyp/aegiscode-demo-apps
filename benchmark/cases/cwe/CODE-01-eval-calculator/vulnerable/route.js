'use strict';
// CODE-01, vulnerable: a calculator evaluates the visitor's expression with eval().
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  const expression = req.query.expr || '1 + 1';
  try {
    const result = eval(expression); // @bench vuln-line
    res.json({ result });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

module.exports = router;
