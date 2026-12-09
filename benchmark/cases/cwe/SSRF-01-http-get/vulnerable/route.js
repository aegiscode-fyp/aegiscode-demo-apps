'use strict';
// SSRF-01, vulnerable: a link preview fetches any URL with node:http, including internal
// addresses such as http://169.254.169.254/ (cloud metadata).
const http = require('http');
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  const url = String(req.query.url || '');
  const request = http.get(url, { timeout: 3000 }, (upstream) => { // @bench vuln-line
    res.json({ status: upstream.statusCode, type: upstream.headers['content-type'] || null });
    upstream.resume();
  });
  request.on('error', (err) => res.status(502).json({ error: err.message }));
});

module.exports = router;
