'use strict';
// SSRF-02, vulnerable: a status page asks a "service" host taken from the query string.
const express = require('express');

const router = express.Router();

router.get('/', async (req, res) => {
  const service = req.query.service || 'localhost:4000';
  try {
    const response = await fetch(`http://${service}/health`, { signal: AbortSignal.timeout(3000) }); // @bench vuln-line
    res.json({ service, status: response.status });
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

module.exports = router;
