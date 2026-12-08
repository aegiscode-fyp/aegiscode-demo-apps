'use strict';
// XSS-01, safe: the search term is HTML-encoded before it is written into the page.
const express = require('express');
const escapeHtml = require('escape-html');

const router = express.Router();

router.get('/', (req, res) => {
  const q = String(req.query.q || '');
  res.send('<h1>Results for ' + escapeHtml(q) + '</h1><p>No products found.</p>'); // @bench safe-line
});

module.exports = router;
