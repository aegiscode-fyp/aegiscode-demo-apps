'use strict';
// V023, safe: marked@4.0.10, and the HTML is cleaned with sanitize-html before it is sent.
const express = require('express');
const { marked } = require('marked');
const sanitizeHtml = require('sanitize-html');

const router = express.Router();

router.get('/', (req, res) => {
  const markdown = String(req.query.md || '# Preview');
  res.send(sanitizeHtml(marked.parse(markdown))); // @bench safe-line
});

module.exports = router;
