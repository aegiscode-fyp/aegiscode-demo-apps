'use strict';
// CMDI-01, vulnerable: a network check runs "ping" through a shell with the host appended.
const express = require('express');
const { exec } = require('child_process');

const router = express.Router();

router.get('/', (req, res) => {
  const host = req.query.host || '127.0.0.1';
  exec('ping -c 1 -W 1 ' + host, { timeout: 5000 }, (err, stdout) => { // @bench vuln-line
    res.type('text/plain').send(err ? `failed: ${err.message}` : stdout);
  });
});

module.exports = router;
