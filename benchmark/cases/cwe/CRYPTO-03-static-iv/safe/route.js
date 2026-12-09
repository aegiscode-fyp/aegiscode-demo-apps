'use strict';
// CRYPTO-03, safe: AES-256-GCM with a fresh random IV for every note, plus the auth tag.
const crypto = require('crypto');
const express = require('express');

const router = express.Router();
const KEY = crypto.randomBytes(32);

router.post('/', express.json(), (req, res) => {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv); // @bench safe-line
  const data = Buffer.concat([cipher.update(String(req.body.note || ''), 'utf8'), cipher.final()]);
  res.json({ iv: iv.toString('base64'), ciphertext: data.toString('base64'), tag: cipher.getAuthTag().toString('base64') });
});

module.exports = router;
