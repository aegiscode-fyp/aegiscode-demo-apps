'use strict';
// PATH-01, safe: the resolved path must stay inside the docs folder.
const fs = require('fs');
const path = require('path');
const express = require('express');

const router = express.Router();
const DOCS = path.resolve(__dirname, 'docs');

router.get('/', (req, res) => {
  const target = path.resolve(DOCS, String(req.query.page || 'shipping.txt'));
  if (!target.startsWith(DOCS + path.sep)) return res.status(400).type('text/plain').send('bad page');
  fs.readFile(target, 'utf8', (err, text) => { // @bench safe-line
    if (err) return res.status(404).type('text/plain').send('not found');
    res.type('text/plain').send(text);
  });
});

module.exports = router;
