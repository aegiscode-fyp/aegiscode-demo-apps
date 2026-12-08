'use strict';
// V002, safe: options are read from known keys only, into an object with no prototype.
const express = require('express');

const router = express.Router();
const ALLOWED = new Set(['verbose', 'limit', 'sort']);

router.get('/', (req, res) => {
  const args = String(req.query.args || '').split(' ');
  const options = Object.create(null);
  for (const arg of args) {
    const match = /^--([a-z]+)=(.*)$/.exec(arg); // @bench safe-line
    if (match && ALLOWED.has(match[1])) options[match[1]] = match[2];
  }
  res.json({ options, polluted: {}.isAdmin !== undefined });
});

module.exports = router;
