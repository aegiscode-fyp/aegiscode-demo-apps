'use strict';
// PROTO-02, vulnerable: section and key both come from the request, so section "__proto__"
// writes into Object.prototype.
const express = require('express');

const router = express.Router();
const preferences = {};

router.post('/', express.json(), (req, res) => {
  const { section, key, value } = req.body || {};
  if (!preferences[section]) preferences[section] = {};
  preferences[section][key] = value; // @bench vuln-line
  res.json({ preferences, polluted: {}.isAdmin !== undefined });
});

module.exports = router;
