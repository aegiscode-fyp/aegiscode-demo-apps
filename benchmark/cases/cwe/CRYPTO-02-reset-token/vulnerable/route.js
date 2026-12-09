'use strict';
// CRYPTO-02, vulnerable: password-reset tokens come from Math.random(), which is predictable.
const express = require('express');

const router = express.Router();
const resetTokens = new Map();

router.post('/', express.json(), (req, res) => {
  const email = String((req.body && req.body.email) || '');
  const token = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2); // @bench vuln-line
  resetTokens.set(token, email);
  res.json({ sent: true });
});

module.exports = router;
