'use strict';
// SECRET-01, vulnerable: the JWT signing key is written in the source, so anyone with the code
// can mint tokens. (Fake value, made for this benchmark.)
const express = require('express');
const jwt = require('jsonwebtoken');

const router = express.Router();
const JWT_SECRET = 'shop-jwt-signing-key-2026-do-not-share'; // @bench vuln-line

router.post('/', express.json(), (req, res) => {
  const token = jwt.sign({ sub: String(req.body.username || 'guest') }, JWT_SECRET, { expiresIn: '1h' });
  res.json({ token });
});

module.exports = router;
