'use strict';
// NOSQL-01, safe: both fields must be strings, so no query operator can be smuggled in.
const express = require('express');
const { collection } = require('../../../../lib/mongo');

const router = express.Router();

router.post('/', express.json(), async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'username and password must be strings' });
  }
  try {
    const users = await collection('NOSQL-01-safe', [{ username: 'admin', password: 'correct-horse' }]);
    const user = await users.findOne({ username: { $eq: username }, password: { $eq: password } }); // @bench safe-line
    res.json({ loggedIn: Boolean(user) });
  } catch (err) {
    res.status(503).json({ error: err.message });
  }
});

module.exports = router;
