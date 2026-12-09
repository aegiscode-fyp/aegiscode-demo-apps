'use strict';
// V018, safe: PBKDF2-HMAC-SHA256 with a random salt per user and 600,000 iterations, the
// OWASP Password Storage Cheat Sheet value.
const crypto = require('crypto');
const express = require('express');

const router = express.Router();
const users = new Map();

router.post('/', express.json(), (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') return res.status(400).end();
  const salt = crypto.randomBytes(16);
  const hash = crypto.pbkdf2Sync(password, salt, 600000, 32, 'sha256'); // @bench safe-line
  users.set(username, { salt: salt.toString('hex'), hash: hash.toString('hex') });
  res.status(201).json({ username });
});

module.exports = router;
