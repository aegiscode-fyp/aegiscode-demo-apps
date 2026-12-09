'use strict';
// V041, safe: axios@1.22.0, only HTTPS hosts on an allow-list, and no redirects.
const express = require('express');
const axios = require('axios');

const router = express.Router();
const ALLOWED_HOSTS = new Set(['avatars.githubusercontent.com', 'www.gravatar.com']);

router.get('/', async (req, res) => {
  let target;
  try {
    target = new URL(String(req.query.url));
  } catch {
    return res.status(400).json({ error: 'invalid URL' });
  }
  if (target.protocol !== 'https:' || !ALLOWED_HOSTS.has(target.hostname)) {
    return res.status(400).json({ error: 'host not allowed' });
  }
  try {
    const response = await axios.get(target.href, { timeout: 3000, maxRedirects: 0 }); // @bench safe-line
    res.json({ status: response.status, bytes: String(response.data).length });
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

module.exports = router;
