'use strict';
// AUTH-03, safe: only the shop's own front-end origin may make credentialed requests.
const express = require('express');
const cors = require('cors');

const router = express.Router();

router.use(cors({ origin: ['https://shop.example.test'], credentials: true })); // @bench safe-line
router.get('/', (req, res) => res.json({ email: 'alice@example.test', orders: 3 }));

module.exports = router;
