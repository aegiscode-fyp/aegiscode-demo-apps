'use strict';
// V026, vulnerable: a visitor-supplied version string is checked with semver@5.7.0, whose
// regular expression backtracks badly on crafted input (ReDoS).
const express = require('express');
const semver = require('semver');

const router = express.Router();

router.get('/', (req, res) => {
  const version = String(req.query.v || '1.0.0');
  res.json({ valid: semver.valid(version) }); // @bench vuln-line
});

module.exports = router;
