'use strict';
// PATH-01, vulnerable: a help page reads the file named in the query string, so "../" walks out
// of the docs folder.
const fs = require('fs');
const path = require('path');
const express = require('express');

const router = express.Router();
const DOCS = path.join(__dirname, 'docs');

router.get('/', (req, res) => {
  const page = req.query.page || 'shipping.txt';
  fs.readFile(path.join(DOCS, page), 'utf8', (err, text) => { // @bench vuln-line
    if (err) return res.status(404).type('text/plain').send('not found');
    res.type('text/plain').send(text);
  });
});

module.exports = router;
