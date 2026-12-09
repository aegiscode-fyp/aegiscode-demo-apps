'use strict';
// REDIR-02, vulnerable: a logout link sets the Location header from "returnTo".
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  res.location(req.query.returnTo || '/'); // @bench vuln-line
  res.status(302).end();
});

module.exports = router;
