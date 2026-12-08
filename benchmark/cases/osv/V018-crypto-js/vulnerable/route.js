'use strict';
// V018, vulnerable: passwords are stored as PBKDF2 with one iteration and a fixed salt
// (crypto-js@3.3.0), so they are cheap to brute-force.
const express = require('express');
const CryptoJS = require('crypto-js');

const router = express.Router();
const users = new Map();

router.post('/', express.json(), (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') return res.status(400).end();
  const hash = CryptoJS.PBKDF2(password, 'static-salt', { keySize: 256 / 32, iterations: 1 }); // @bench vuln-line
  users.set(username, hash.toString());
  res.status(201).json({ username });
});

module.exports = router;
