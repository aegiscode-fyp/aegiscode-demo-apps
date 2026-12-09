'use strict';
// SSRF-03, safe: callbacks must be HTTPS on an allow-listed domain, and redirects are refused.
const express = require('express');
const axios = require('axios');

const router = express.Router();
const ALLOWED_DOMAINS = ['hooks.slack.com', 'example.com'];

router.post('/', express.json(), async (req, res) => {
  let target;
  try {
    target = new URL(String(req.body && req.body.callbackUrl));
  } catch {
    return res.status(400).json({ error: 'invalid URL' });
  }
  const allowed = ALLOWED_DOMAINS.some((d) => target.hostname === d || target.hostname.endsWith('.' + d));
  if (target.protocol !== 'https:' || !allowed) return res.status(400).json({ error: 'domain not allowed' });
  try {
    const response = await axios.post(target.href, { event: 'test' }, { timeout: 3000, maxRedirects: 0 }); // @bench safe-line
    res.json({ delivered: true, status: response.status });
  } catch {
    res.status(502).json({ delivered: false });
  }
});

module.exports = router;
