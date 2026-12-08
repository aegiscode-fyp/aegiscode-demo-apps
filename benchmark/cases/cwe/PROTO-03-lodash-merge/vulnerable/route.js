'use strict';
// PROTO-03, vulnerable: a profile update is merged with lodash@4.17.4, whose merge() follows
// "__proto__" (CVE-2018-3721).
const express = require('express');
const _ = require('lodash');

const router = express.Router();

router.post('/', express.json(), (req, res) => {
  const profile = _.merge({ name: 'guest', newsletter: false }, req.body); // @bench vuln-line
  res.json({ profile, polluted: {}.isAdmin !== undefined });
});

module.exports = router;
