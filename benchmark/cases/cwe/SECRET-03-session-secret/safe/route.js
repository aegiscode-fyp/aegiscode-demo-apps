'use strict';
// SECRET-03, safe: the session secret comes from the environment, or a random value for local
// runs.
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');

const router = express.Router();

router.use(
  session({
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'), // @bench safe-line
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
