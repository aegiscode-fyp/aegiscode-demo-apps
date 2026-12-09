'use strict';
// REDIR-02, safe: "returnTo" is a key into a fixed map of pages.
const express = require('express');

const router = express.Router();
const PAGES = { home: '/', cart: '/cart', account: '/account' };

router.get('/', (req, res) => {
  const page = Object.hasOwn(PAGES, req.query.returnTo) ? PAGES[req.query.returnTo] : '/';
  res.location(page); // @bench safe-line
  res.status(302).end();
});

module.exports = router;
