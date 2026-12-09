'use strict';
// AUTH-01, safe: the token is verified with the key and a fixed algorithm.
const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');

const router = express.Router();
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

router.get('/', (req, res) => {
  const token = String(req.get('authorization') || '').replace(/^Bearer /, '');
  try {
    const claims = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] }); // @bench safe-line
    res.json({ user: claims.sub, admin: claims.role === 'admin' });
  } catch {
    res.status(401).json({ error: 'invalid token' });
  }
});

module.exports = router;
