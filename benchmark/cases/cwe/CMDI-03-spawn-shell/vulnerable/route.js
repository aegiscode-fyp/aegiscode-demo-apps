'use strict';
// CMDI-03, vulnerable: spawn() with shell: true joins the arguments into one shell command, so a
// file name like "a; id" runs a second command.
const express = require('express');
const { spawn } = require('child_process');

const router = express.Router();

router.post('/', express.json(), (req, res) => {
  const child = spawn('wc', ['-c', req.body.file], { shell: true, cwd: __dirname }); // @bench vuln-line
  let output = '';
  child.stdout.on('data', (chunk) => (output += chunk));
  child.on('close', (code) => res.type('text/plain').send(code === 0 ? output : `exit ${code}`));
});

module.exports = router;
