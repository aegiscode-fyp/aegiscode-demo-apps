'use strict';
// PATH-02, vulnerable: an invoice download builds the path from a route parameter. An encoded
// "..%2F" in the parameter reaches res.download() as "../".
const express = require('express');

const router = express.Router();

router.get('/:name', (req, res) => {
  res.download(__dirname + '/invoices/' + req.params.name); // @bench vuln-line
});
router.get('/', (req, res) => res.redirect(req.baseUrl + '/1001.txt'));

module.exports = router;
