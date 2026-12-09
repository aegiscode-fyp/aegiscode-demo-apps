'use strict';
// SSRF-03, vulnerable: a "test webhook" button posts to any callback URL the user saved.
const express = require('express');
const axios = require('axios');

const router = express.Router();

router.post('/', express.json(), async (req, res) => {
  try {
    const response = await axios.post(req.body.callbackUrl, { event: 'test' }, { timeout: 3000 }); // @bench vuln-line
    res.json({ delivered: true, status: response.status });
  } catch (err) {
    res.status(502).json({ delivered: false, error: err.message });
  }
});

module.exports = router;
