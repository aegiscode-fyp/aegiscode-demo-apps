'use strict';
// CRYPTO-03, vulnerable: notes are encrypted with AES-CBC and the same all-zero IV every time,
// so equal notes give equal ciphertext.
const crypto = require('crypto');
const express = require('express');

const router = express.Router();
const KEY = crypto.randomBytes(32);

router.post('/', express.json(), (req, res) => {
  const cipher = crypto.createCipheriv('aes-256-cbc', KEY, Buffer.alloc(16, 0)); // @bench vuln-line
  const data = Buffer.concat([cipher.update(String(req.body.note || ''), 'utf8'), cipher.final()]);
  res.json({ ciphertext: data.toString('base64') });
});

module.exports = router;
