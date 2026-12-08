'use strict';
// Serves every benchmark case at /<set>/<case>/<variant>, for example /osv/V043/vulnerable.
// Each variant has its own package.json, so require() inside a route resolves that variant's
// library version (vulnerable or fixed).
//
// Deliberately insecure. It listens on 127.0.0.1 only; never expose it.
const fs = require('fs');
const path = require('path');
const express = require('express');

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT) || 4000;
const CASES = path.join(__dirname, 'cases');

const app = express();
const routes = [];

for (const set of fs.readdirSync(CASES).sort()) {
  for (const dir of fs.readdirSync(path.join(CASES, set)).sort()) {
    const meta = JSON.parse(fs.readFileSync(path.join(CASES, set, dir, 'case.json'), 'utf8'));
    for (const variant of ['vulnerable', 'safe']) {
      const mount = `/${set}/${meta.id}/${variant}`;
      app.use(mount, require(path.join(CASES, set, dir, variant, 'route.js')));
      routes.push({ mount, title: meta.title, class: meta.class, variant });
    }
  }
}

// An index page with a link to every route, so a DAST spider can find them all.
app.get('/', (req, res) => {
  const items = routes
    .map((r) => `<li><a href="${r.mount}">${r.mount}</a> (${r.variant}, ${r.class})</li>`)
    .join('\n');
  res.send(`<!doctype html><title>AegisCode Benchmark</title><h1>AegisCode Benchmark</h1><ul>\n${items}\n</ul>`);
});

app.listen(PORT, HOST, () => {
  console.log(`AegisCode Benchmark: ${routes.length} routes on http://${HOST}:${PORT}`);
});
