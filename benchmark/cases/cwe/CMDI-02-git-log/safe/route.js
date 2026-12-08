'use strict';
// CMDI-02, safe: the count is parsed as a bounded integer and git runs without a shell.
const express = require('express');
const { execFileSync } = require('child_process');

const router = express.Router();

router.get('/', (req, res) => {
  const count = Math.min(Math.max(Number.parseInt(req.query.count, 10) || 5, 1), 50);
  try {
    const output = execFileSync('git', ['log', '--oneline', '-n', String(count)], { cwd: __dirname, timeout: 5000 }); // @bench safe-line
    res.type('text/plain').send(output.toString());
  } catch {
    res.status(500).type('text/plain').send('git failed');
  }
});

module.exports = router;
