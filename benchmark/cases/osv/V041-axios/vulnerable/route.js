'use strict';
// V041, vulnerable: an avatar is downloaded from any URL the visitor gives (SSRF), with
// axios@0.21.0.
const express = require('express');
const axios = require('axios');

const router = express.Router();

router.get('/', async (req, res) => {
  try {
    const response = await axios.get(String(req.query.url), { timeout: 3000 }); // @bench vuln-line
    res.json({ status: response.status, bytes: String(response.data).length });
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

module.exports = router;
