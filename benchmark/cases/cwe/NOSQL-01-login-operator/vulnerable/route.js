'use strict';
// NOSQL-01, vulnerable: login fields from a JSON body go into the filter as they are, so
// {"password": {"$ne": null}} logs in without a password.
const express = require('express');
const { collection } = require('../../../../lib/mongo');

const router = express.Router();

router.post('/', express.json(), async (req, res) => {
  try {
    const users = await collection('NOSQL-01-vulnerable', [{ username: 'admin', password: 'correct-horse' }]);
    const user = await users.findOne({ username: req.body.username, password: req.body.password }); // @bench vuln-line
    res.json({ loggedIn: Boolean(user) });
  } catch (err) {
    res.status(503).json({ error: err.message });
  }
});

module.exports = router;
