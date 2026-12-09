'use strict';
// CMDI-03, safe: no shell, and the file name must be a plain name in this folder.
const express = require('express');
const { spawn } = require('child_process');

const router = express.Router();

router.post('/', express.json(), (req, res) => {
  const file = String((req.body && req.body.file) || '');
  if (!/^[\w.-]+$/.test(file)) return res.status(400).type('text/plain').send('invalid file name');
  const child = spawn('wc', ['-c', '--', file], { cwd: __dirname }); // @bench safe-line
  let output = '';
  child.stdout.on('data', (chunk) => (output += chunk));
  child.on('close', (code) => res.type('text/plain').send(code === 0 ? output : `exit ${code}`));
});

module.exports = router;
