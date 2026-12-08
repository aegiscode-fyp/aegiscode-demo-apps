'use strict';
// PATH-02, safe: res.download() gets a root folder, which rejects paths that leave it, and the
// name is reduced to its base name first.
const path = require('path');
const express = require('express');

const router = express.Router();

router.get('/:name', (req, res) => {
  res.download(path.basename(req.params.name), { root: path.join(__dirname, 'invoices') }); // @bench safe-line
});
router.get('/', (req, res) => res.redirect(req.baseUrl + '/1001.txt'));

module.exports = router;
