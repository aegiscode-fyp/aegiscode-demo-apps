'use strict';
// SECRET-01, safe: the signing key comes from the environment; a random key is used for local
// runs when none is set.
const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');

const router = express.Router();
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex'); // @bench safe-line

router.post('/', express.json(), (req, res) => {
  const token = jwt.sign({ sub: String(req.body.username || 'guest') }, JWT_SECRET, { expiresIn: '1h' });
  res.json({ token });
});

module.exports = router;
