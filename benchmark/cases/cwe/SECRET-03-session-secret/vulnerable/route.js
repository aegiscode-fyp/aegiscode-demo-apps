'use strict';
// SECRET-03, vulnerable: the session cookie is signed with a fixed secret copied from a
// tutorial, so session cookies can be forged.
const express = require('express');
const session = require('express-session');

const router = express.Router();

router.use(
  session({
    secret: 'keyboard cat', // @bench vuln-line
    resave: false,
    saveUninitialized: true,
    cookie: { httpOnly: true, sameSite: 'lax' },
  }),
);
router.get('/', (req, res) => {
  req.session.views = (req.session.views || 0) + 1;
  res.json({ views: req.session.views });
});

module.exports = router;
