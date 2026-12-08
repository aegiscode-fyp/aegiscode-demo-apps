'use strict';
// CRYPTO-01, vulnerable: passwords are stored as unsalted MD5.
const crypto = require('crypto');
const express = require('express');

const router = express.Router();
const users = new Map();

router.post('/', express.json(), (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') return res.status(400).end();
  const hash = crypto.createHash('md5').update(password).digest('hex'); // @bench vuln-line
  users.set(username, hash);
  res.status(201).json({ username });
});

module.exports = router;
