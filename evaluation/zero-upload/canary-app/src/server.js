'use strict';
// Canary app for the zero-upload proof. It is deliberately vulnerable, and it carries unique
// "canary" strings in places a leak would expose: a secret value, a comment, and the text of a
// vulnerable line. If any canary appears in the network capture or in the uploaded payload,
// source code left the machine.
const http = require('http');
const fs = require('fs');
const path = require('path');

// AEGISCANARY-COMMENT-3d8a1f: internal note, must never leave this computer
const PAYMENT_API_KEY = 'AEGISCANARY-SECRET-9f2c4e71b8d6';

const server = http.createServer((req, res) => {
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch {
    res.statusCode = 400;
    res.end('bad request');
    return;
  }
  if (url.pathname === '/search') {
    const q = url.searchParams.get('q') || '';
    res.setHeader('Content-Type', 'text/html');
    res.end('<h1>Results for ' + q + '</h1>'); // AEGISCANARY-LINE-5b7e0c
    return;
  }
  if (url.pathname === '/file') {
    const name = url.searchParams.get('name') || 'readme.txt';
    fs.readFile(path.join(__dirname, 'files', name), (err, data) => {
      res.end(err ? 'not found' : data);
    });
    return;
  }
  res.setHeader('Content-Type', 'text/html');
  res.end('<a href="/search?q=mug">search</a> <a href="/file?name=readme.txt">file</a>');
});

void PAYMENT_API_KEY;
server.listen(Number(process.env.PORT) || 3555, process.env.HOST || '127.0.0.1');
