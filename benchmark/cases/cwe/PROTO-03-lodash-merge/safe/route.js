'use strict';
// PROTO-03, safe: lodash@4.17.21, and only known profile fields are taken from the body.
const express = require('express');
const _ = require('lodash');

const router = express.Router();

router.post('/', express.json(), (req, res) => {
  const update = _.pick(req.body || {}, ['name', 'newsletter']);
  const profile = _.merge({ name: 'guest', newsletter: false }, update); // @bench safe-line
  res.json({ profile, polluted: {}.isAdmin !== undefined });
});

module.exports = router;
