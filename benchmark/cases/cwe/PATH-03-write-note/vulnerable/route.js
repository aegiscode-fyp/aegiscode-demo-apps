'use strict';
// PATH-03, vulnerable: a note is saved under a file name taken from its title.
const fs = require('fs');
const os = require('os');
const path = require('path');
const express = require('express');

const router = express.Router();
const NOTES = path.join(os.tmpdir(), 'aegiscode-bench', 'PATH-03', 'vulnerable', 'notes');
fs.mkdirSync(NOTES, { recursive: true });

router.post('/', express.json(), (req, res) => {
  const { title, body } = req.body || {};
  fs.writeFile(path.join(NOTES, title + '.txt'), String(body || ''), (err) => { // @bench vuln-line
    if (err) return res.status(500).json({ error: err.message });
    res.status(201).json({ saved: title });
  });
});

module.exports = router;
