'use strict';
// V006, safe: preferences are plain JSON, so nothing in the payload can run.
const express = require('express');

const router = express.Router();

router.post('/', express.text(), (req, res) => {
  let prefs;
  try {
    prefs = JSON.parse(req.body); // @bench safe-line
  } catch {
    return res.status(400).json({ error: 'invalid JSON' });
  }
  res.json({ theme: typeof prefs.theme === 'string' ? prefs.theme : 'light' });
});

module.exports = router;
