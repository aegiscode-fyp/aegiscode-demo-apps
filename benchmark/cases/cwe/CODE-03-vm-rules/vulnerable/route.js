'use strict';
// CODE-03, vulnerable: a discount rule sent by the client runs in node:vm. The Node.js docs say
// vm is not a security mechanism; "this.constructor.constructor('return process')()" escapes it.
const express = require('express');
const vm = require('vm');

const router = express.Router();

router.post('/', express.json(), (req, res) => {
  const cart = { total: 120, items: 3 };
  try {
    const discount = vm.runInNewContext(req.body.rule, { cart }, { timeout: 100 }); // @bench vuln-line
    res.json({ total: cart.total - Number(discount || 0) });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

module.exports = router;
