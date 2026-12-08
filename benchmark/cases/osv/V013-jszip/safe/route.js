'use strict';
// V013, safe: jszip@3.8.0, and every target path is resolved and must stay inside the upload
// folder.
const fs = require('fs');
const os = require('os');
const path = require('path');
const express = require('express');
const JSZip = require('jszip');

const router = express.Router();
const UPLOAD_DIR = path.resolve(os.tmpdir(), 'aegiscode-bench', 'V013', 'uploads', 'safe');

router.post('/', express.raw({ type: 'application/zip', limit: '1mb' }), async (req, res) => {
  const zip = await JSZip.loadAsync(req.body);
  const written = [];
  for (const entry of Object.values(zip.files)) {
    if (entry.dir) continue;
    const target = path.resolve(UPLOAD_DIR, entry.name); // @bench safe-line
    if (!target.startsWith(UPLOAD_DIR + path.sep)) continue;
    await fs.promises.mkdir(path.dirname(target), { recursive: true });
    await fs.promises.writeFile(target, await entry.async('nodebuffer'));
    written.push(entry.name);
  }
  res.json({ written });
});

module.exports = router;
