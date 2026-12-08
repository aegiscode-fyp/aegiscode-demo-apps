'use strict';
// AUTH-02, safe: HttpOnly, Secure and SameSite are set on the session cookie.
const crypto = require('crypto');
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  const sessionId = crypto.randomBytes(16).toString('hex');
  res.cookie('sid', sessionId, { httpOnly: true, secure: true, sameSite: 'lax' }); // @bench safe-line
  res.json({ loggedIn: true });
});

module.exports = router;
