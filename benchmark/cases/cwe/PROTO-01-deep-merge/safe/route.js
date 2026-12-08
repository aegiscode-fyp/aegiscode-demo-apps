'use strict';
// PROTO-01, safe: the merge skips __proto__, constructor and prototype, and copies only own keys.
const express = require('express');

const router = express.Router();
const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);

function merge(target, source) {
  for (const key of Object.keys(source)) {
    if (FORBIDDEN.has(key)) continue;
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (typeof target[key] !== 'object' || target[key] === null) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key]; // @bench safe-line
    }
  }
  return target;
}

router.post('/', express.json(), (req, res) => {
  const settings = merge({ theme: 'light' }, req.body);
  res.json({ settings, polluted: {}.isAdmin !== undefined });
});

module.exports = router;
