'use strict';
// XSS-02, vulnerable: guestbook entries are printed with <%- %>, which does not escape.
// The labelled line is in views/guestbook.ejs.
const path = require('path');
const express = require('express');
const ejs = require('ejs');

const router = express.Router();
const entries = ['Great shop!'];

router.get('/', (req, res) => {
  if (req.query.entry) entries.push(String(req.query.entry));
  ejs.renderFile(path.join(__dirname, 'views', 'guestbook.ejs'), { entries }, (err, html) => {
    if (err) return res.status(500).send('render failed');
    res.send(html);
  });
});

module.exports = router;
