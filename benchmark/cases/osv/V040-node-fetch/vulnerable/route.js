'use strict';
// V040, vulnerable: the server fetches any URL the visitor gives (SSRF), with an internal token
// attached; node-fetch@2.6.0 also forwards that header across redirects.
const express = require('express');
const fetch = require('node-fetch');

const router = express.Router();

router.get('/', async (req, res) => {
  try {
    const response = await fetch(String(req.query.url), { // @bench vuln-line
      headers: { authorization: `Bearer ${process.env.INTERNAL_TOKEN || ''}` },
      timeout: 3000,
    });
    res.json({ status: response.status });
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

module.exports = router;
