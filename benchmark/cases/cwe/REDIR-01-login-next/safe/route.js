'use strict';
// REDIR-01, safe: only same-site paths are accepted; "//host" and "/\host" are refused.
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  const next = String(req.query.next || '/');
  const isLocalPath = next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/\\');
  res.redirect(isLocalPath ? next : '/'); // @bench safe-line
});

module.exports = router;
