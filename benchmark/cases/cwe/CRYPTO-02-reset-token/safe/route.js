'use strict';
// CRYPTO-02, safe: reset tokens are 32 bytes from the operating system's secure generator.
const crypto = require('crypto');
const express = require('express');

const router = express.Router();
const resetTokens = new Map();

router.post('/', express.json(), (req, res) => {
  const email = String((req.body && req.body.email) || '');
  const token = crypto.randomBytes(32).toString('base64url'); // @bench safe-line
  resetTokens.set(token, email);
  res.json({ sent: true });
});

module.exports = router;
