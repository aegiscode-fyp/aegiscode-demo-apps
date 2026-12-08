'use strict';
// CMDI-01, safe: the host is validated and passed as an argument, with no shell.
const express = require('express');
const net = require('net');
const { execFile } = require('child_process');

const router = express.Router();

router.get('/', (req, res) => {
  const host = String(req.query.host || '127.0.0.1');
  if (!net.isIP(host)) return res.status(400).type('text/plain').send('host must be an IP address');
  execFile('ping', ['-c', '1', '-W', '1', host], { timeout: 5000 }, (err, stdout) => { // @bench safe-line
    res.type('text/plain').send(err ? 'ping failed' : stdout);
  });
});

module.exports = router;
