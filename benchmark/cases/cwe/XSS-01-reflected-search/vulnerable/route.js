'use strict';
// XSS-01, vulnerable: the search term is echoed into HTML without encoding.
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  const q = req.query.q || '';
  res.send('<h1>Results for ' + q + '</h1><p>No products found.</p>'); // @bench vuln-line
});

module.exports = router;
