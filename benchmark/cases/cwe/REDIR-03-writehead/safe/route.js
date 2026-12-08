'use strict';
// REDIR-03, safe: the target must be on this site's own host after URL parsing.
const express = require('express');

const router = express.Router();

router.get('/', (req, res) => {
  const base = `${req.protocol}://${req.get('host')}`;
  let target;
  try {
    target = new URL(String(req.query.url || '/'), base);
  } catch {
    target = new URL('/', base);
  }
  const location = target.origin === base ? target.pathname + target.search : '/';
  res.writeHead(302, { Location: location }); // @bench safe-line
  res.end();
});

module.exports = router;
