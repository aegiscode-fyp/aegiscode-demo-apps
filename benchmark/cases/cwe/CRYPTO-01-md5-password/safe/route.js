'use strict';
// CRYPTO-01, safe: passwords are hashed with scrypt and a random salt per user.
const crypto = require('crypto');
const express = require('express');

const router = express.Router();
const users = new Map();

router.post('/', express.json(), (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') return res.status(400).end();
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64); // @bench safe-line
  users.set(username, `${salt.toString('hex')}:${hash.toString('hex')}`);
  res.status(201).json({ username });
});

module.exports = router;
