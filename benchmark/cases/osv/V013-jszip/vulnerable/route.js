'use strict';
// V013, vulnerable: an uploaded zip is extracted with each entry's own name ("Zip Slip"), with
// jszip@3.7.0, so "../" entries are written outside the upload folder.
const fs = require('fs');
const os = require('os');
const path = require('path');
const express = require('express');
const JSZip = require('jszip');

const router = express.Router();
const UPLOAD_DIR = path.join(os.tmpdir(), 'aegiscode-bench', 'V013', 'uploads', 'vulnerable');

router.post('/', express.raw({ type: 'application/zip', limit: '1mb' }), async (req, res) => {
  const zip = await JSZip.loadAsync(req.body);
  const written = [];
  for (const entry of Object.values(zip.files)) {
    if (entry.dir) continue;
    const target = path.join(UPLOAD_DIR, entry.name); // @bench vuln-line
    await fs.promises.mkdir(path.dirname(target), { recursive: true });
    await fs.promises.writeFile(target, await entry.async('nodebuffer'));
    written.push(entry.name);
  }
  res.json({ written });
});

module.exports = router;
