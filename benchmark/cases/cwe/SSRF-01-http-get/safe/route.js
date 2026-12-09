'use strict';
// SSRF-01, safe: only HTTPS URLs on an allow-listed host are fetched.
const https = require('https');
const express = require('express');

const router = express.Router();
const ALLOWED_HOSTS = new Set(['example.com', 'www.example.com']);

router.get('/', (req, res) => {
  let target;
  try {
    target = new URL(String(req.query.url || ''));
  } catch {
    return res.status(400).json({ error: 'invalid URL' });
  }
  if (target.protocol !== 'https:' || !ALLOWED_HOSTS.has(target.hostname)) {
    return res.status(400).json({ error: 'host not allowed' });
  }
  const request = https.get(target, { timeout: 3000 }, (upstream) => { // @bench safe-line
    res.json({ status: upstream.statusCode, type: upstream.headers['content-type'] || null });
    upstream.resume();
  });
  request.on('error', () => res.status(502).json({ error: 'fetch failed' }));
});

module.exports = router;
