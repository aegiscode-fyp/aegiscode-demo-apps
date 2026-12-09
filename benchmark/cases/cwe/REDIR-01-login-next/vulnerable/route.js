'use strict';
// REDIR-01, vulnerable: after login the user is sent to whatever "next" says, including
// https://evil.example/.
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  const next = req.query.next || '/';
  res.redirect(next); // @bench vuln-line
});

module.exports = router;
