'use strict';
// V040, safe: node-fetch@2.6.7, only HTTPS hosts on an allow-list, and redirects are not
// followed.
const express = require('express');
const fetch = require('node-fetch');

const router = express.Router();
const ALLOWED_HOSTS = new Set(['api.github.com', 'registry.npmjs.org']);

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
    const response = await fetch(target.href, { redirect: 'manual', timeout: 3000 }); // @bench safe-line
    res.json({ status: response.status });
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

module.exports = router;
