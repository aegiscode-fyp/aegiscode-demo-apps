'use strict';
// PATH-03, safe: the file name is a slug made only of letters, digits and dashes.
const fs = require('fs');
const os = require('os');
const path = require('path');
const express = require('express');

const router = express.Router();
const NOTES = path.join(os.tmpdir(), 'aegiscode-bench', 'PATH-03', 'safe', 'notes');
fs.mkdirSync(NOTES, { recursive: true });

router.post('/', express.json(), (req, res) => {
  const { title, body } = req.body || {};
  const slug = String(title || '').toLowerCase().replace(/[^a-z0-9-]+/g, '-').slice(0, 64);
  if (!slug.replace(/-/g, '')) return res.status(400).json({ error: 'title needs letters or digits' });
  fs.writeFile(path.join(NOTES, slug + '.txt'), String(body || ''), (err) => { // @bench safe-line
    if (err) return res.status(500).json({ error: 'could not save' });
    res.status(201).json({ saved: slug });
  });
});

module.exports = router;
