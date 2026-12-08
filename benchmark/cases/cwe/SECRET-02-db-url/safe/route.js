'use strict';
// SECRET-02, safe: the database URL is read from the environment.
const express = require('express');

const router = express.Router();
const DATABASE_URL = process.env.DATABASE_URL || 'postgres://localhost:5432/shop'; // @bench safe-line

router.get('/', (req, res) => {
  const { hostname, pathname } = new URL(DATABASE_URL);
  res.json({ database: pathname.slice(1), host: hostname });
});

module.exports = router;
