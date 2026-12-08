'use strict';
// V009, safe: the template is fixed; the visitor's text is only data, escaped by <%= %>.
const express = require('express');
const ejs = require('ejs');

const router = express.Router();
const TEMPLATE = '<p>Hello <%= name %></p>';

router.get('/', (req, res) => {
  const name = String(req.query.greeting || 'guest');
  const html = ejs.render(TEMPLATE, { name }); // @bench safe-line
  res.send(html);
});

module.exports = router;
