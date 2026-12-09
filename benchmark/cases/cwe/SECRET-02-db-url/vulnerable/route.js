'use strict';
// SECRET-02, vulnerable: the database URL, password included, is in the source. (Fake value.)
const express = require('express');

const router = express.Router();
const DATABASE_URL = 'postgres://shop_admin:Tr0ub4dor-and-3@db.internal:5432/shop'; // @bench vuln-line

router.get('/', (req, res) => {
  const { hostname, pathname } = new URL(DATABASE_URL);
  res.json({ database: pathname.slice(1), host: hostname });
});

module.exports = router;
