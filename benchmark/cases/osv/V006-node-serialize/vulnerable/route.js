'use strict';
// V006, vulnerable: saved preferences are revived with node-serialize, which runs functions
// embedded as "_$$ND_FUNC$$_" in the payload.
const express = require('express');
const serialize = require('node-serialize');

const router = express.Router();

router.post('/', express.text(), (req, res) => {
  const prefs = serialize.unserialize(req.body); // @bench vuln-line
  res.json({ theme: prefs.theme || 'light' });
});

module.exports = router;
