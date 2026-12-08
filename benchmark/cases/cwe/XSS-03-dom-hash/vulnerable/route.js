'use strict';
// XSS-03, vulnerable: serves a page whose script shows the URL fragment as a welcome message.
// The labelled line is in public/welcome.js.
const path = require('path');
const express = require('express');

const router = express.Router();

router.use(express.static(path.join(__dirname, 'public')));

module.exports = router;
