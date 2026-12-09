'use strict';
// V002, vulnerable: request text is handed to minimist@1.2.0, which lets "--__proto__.x=y"
// write into Object.prototype.
const express = require('express');
const minimist = require('minimist');

const router = express.Router();

router.get('/', (req, res) => {
  const args = String(req.query.args || '').split(' ');
  const options = minimist(args); // @bench vuln-line
  res.json({ options, polluted: {}.isAdmin !== undefined });
});

module.exports = router;
