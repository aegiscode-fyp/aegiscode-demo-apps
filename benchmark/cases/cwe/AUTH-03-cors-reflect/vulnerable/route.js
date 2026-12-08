'use strict';
// AUTH-03, vulnerable: CORS reflects any Origin and allows credentials, so any website can read
// a logged-in user's data.
const express = require('express');
const cors = require('cors');

const router = express.Router();

router.use(cors({ origin: true, credentials: true })); // @bench vuln-line
router.get('/', (req, res) => res.json({ email: 'alice@example.test', orders: 3 }));

module.exports = router;
