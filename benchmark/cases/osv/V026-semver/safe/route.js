'use strict';
// V026, safe: semver@5.7.2 (fixed regex), and the input length is capped first.
const express = require('express');
const semver = require('semver');

const router = express.Router();

router.get('/', (req, res) => {
  const version = String(req.query.v || '1.0.0');
  if (version.length > 256) return res.status(400).json({ error: 'too long' });
  res.json({ valid: semver.valid(version) }); // @bench safe-line
});

module.exports = router;
