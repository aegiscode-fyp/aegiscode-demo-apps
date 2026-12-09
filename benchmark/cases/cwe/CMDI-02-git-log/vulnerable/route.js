'use strict';
// CMDI-02, vulnerable: the number of commits is interpolated into a shell command.
const express = require('express');
const { execSync } = require('child_process');

const router = express.Router();

router.get('/', (req, res) => {
  try {
    const count = req.query.count || '5';
    const output = execSync(`git log --oneline -n ${count}`, { cwd: __dirname, timeout: 5000 }); // @bench vuln-line
    res.type('text/plain').send(output.toString());
  } catch (err) {
    res.status(500).type('text/plain').send(err.message);
  }
});

module.exports = router;
