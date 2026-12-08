'use strict';
// SSRF-02, safe: the visitor picks a service name; the server owns the URLs.
const express = require('express');

const router = express.Router();
const SERVICES = new Map([
  ['benchmark', 'http://127.0.0.1:4000/'],
  ['example', 'https://example.com/'],
]);

router.get('/', async (req, res) => {
  const url = SERVICES.get(String(req.query.service));
  if (!url) return res.status(400).json({ error: 'unknown service' });
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(3000), redirect: 'manual' }); // @bench safe-line
    res.json({ status: response.status });
  } catch {
    res.status(502).json({ error: 'fetch failed' });
  }
});

module.exports = router;
