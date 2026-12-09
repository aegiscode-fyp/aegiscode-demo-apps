'use strict';
// AUTH-01, vulnerable: the token is decoded but its signature is never checked, so any
// hand-made token is trusted.
const express = require('express');
const jwt = require('jsonwebtoken');

const router = express.Router();

router.get('/', (req, res) => {
  const token = String(req.get('authorization') || '').replace(/^Bearer /, '');
  const claims = jwt.decode(token); // @bench vuln-line
  if (!claims) return res.status(401).json({ error: 'no token' });
  res.json({ user: claims.sub, admin: claims.role === 'admin' });
});

module.exports = router;
