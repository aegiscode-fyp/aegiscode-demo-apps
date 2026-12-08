'use strict';
// AUTH-02, vulnerable: the session cookie is readable by page scripts and sent over plain HTTP.
const crypto = require('crypto');
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  const sessionId = crypto.randomBytes(16).toString('hex');
  res.cookie('sid', sessionId, { httpOnly: false, secure: false }); // @bench vuln-line
  res.json({ loggedIn: true });
});

module.exports = router;
