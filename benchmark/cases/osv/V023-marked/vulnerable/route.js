'use strict';
// V023, vulnerable: visitor markdown is rendered with marked@0.3.5 and sent as HTML, so raw
// HTML such as <img onerror=...> reaches the page.
const express = require('express');
const marked = require('marked');

const router = express.Router();

router.get('/', (req, res) => {
  const markdown = String(req.query.md || '# Preview');
  res.send(marked(markdown)); // @bench vuln-line
});

module.exports = router;
