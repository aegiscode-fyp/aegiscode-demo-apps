// A stand-in for the AegisCode platform on 127.0.0.1:8099. It saves every request exactly as
// received (headers without the API key, raw body) and answers like the real ingest API.
import fs from 'node:fs';
import http from 'node:http';

const out = process.argv[2];
const requests = [];
http
  .createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const headers = { ...req.headers, authorization: req.headers.authorization ? '<redacted>' : undefined };
      requests.push({ method: req.method, url: req.url, headers, body });
      fs.writeFileSync(out, JSON.stringify(requests, null, 2) + '\n');
      let submissionId = 'unknown';
      let received = 0;
      try {
        const data = JSON.parse(body);
        submissionId = data.submissionId ?? submissionId;
        received = (data.findings ?? []).length;
      } catch {}
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ submissionId, received, new: received, fixed: 0, reopened: 0 }));
    });
  })
  .listen(8099, '127.0.0.1', () => console.log('fake platform on 127.0.0.1:8099'));
