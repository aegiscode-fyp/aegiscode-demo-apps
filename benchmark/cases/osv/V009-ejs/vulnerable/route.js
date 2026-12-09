'use strict';
// V009, vulnerable: the visitor's text is used as the EJS template itself (server-side template
// injection), with ejs@3.1.6.
const express = require('express');
const ejs = require('ejs');

const router = express.Router();

router.get('/', (req, res) => {
  const greeting = String(req.query.greeting || 'Hello <%= name %>');
  const html = ejs.render(greeting, { name: 'guest' }); // @bench vuln-line
  res.send(html);
});

module.exports = router;
