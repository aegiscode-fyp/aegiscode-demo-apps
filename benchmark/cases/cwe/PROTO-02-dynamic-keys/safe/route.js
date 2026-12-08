'use strict';
// PROTO-02, safe: preferences live in Maps, which have no prototype keys to overwrite.
const express = require('express');

const router = express.Router();
const preferences = new Map();

router.post('/', express.json(), (req, res) => {
  const { section, key, value } = req.body || {};
  if (typeof section !== 'string' || typeof key !== 'string') return res.status(400).json({ error: 'bad input' });
  if (!preferences.has(section)) preferences.set(section, new Map());
  preferences.get(section).set(key, value); // @bench safe-line
  const view = Object.fromEntries([...preferences].map(([s, m]) => [s, Object.fromEntries(m)]));
  res.json({ preferences: view, polluted: {}.isAdmin !== undefined });
});

module.exports = router;
