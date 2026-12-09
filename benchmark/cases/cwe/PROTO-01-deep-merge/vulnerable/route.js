'use strict';
// PROTO-01, vulnerable: a hand-written deep merge copies "__proto__" keys from JSON, which
// changes Object.prototype for the whole process.
const express = require('express');

const router = express.Router();

function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (typeof target[key] !== 'object' || target[key] === null) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key]; // @bench vuln-line
    }
  }
  return target;
}

router.post('/', express.json(), (req, res) => {
  const settings = merge({ theme: 'light' }, req.body);
  res.json({ settings, polluted: {}.isAdmin !== undefined });
});

module.exports = router;
