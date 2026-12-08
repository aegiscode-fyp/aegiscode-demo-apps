'use strict';
// REDIR-03, vulnerable: a click tracker redirects with writeHead() to the "url" parameter.
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  const url = String(req.query.url || '/');
  res.writeHead(302, { Location: url }); // @bench vuln-line
  res.end();
});

module.exports = router;
