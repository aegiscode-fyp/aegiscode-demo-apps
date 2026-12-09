// Part 2: a DAST scan of the canary app with AegisCode's DAST engine. ZAP is started on its own
// Docker bridge network (the engine's Docker Desktop mode), so a sidecar can capture every packet
// ZAP sends, and nothing from other programs on this computer.
//
//   node dast-proof.mjs <aegiscode dir> <target url> <output json>
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [aegis, target, out] = process.argv.slice(2);
const dast = await import(pathToFileURL(path.join(aegis, 'packages/engine-dast/dist/index.js')).href);
const runner = new dast.DockerZapRunner(undefined, undefined, 'darwin');
const engine = new dast.DastEngine({ runner });
const started = Date.now();
const result = await engine.scan(target, { seedUrls: [new URL('/search?q=mug', target).href, new URL('/file?name=readme.txt', target).href] });
const summary = {
  target,
  durationMs: Date.now() - started,
  warnings: result.warnings,
  findings: result.findings.map((f) => ({ type: f.vulnerabilityType, severity: f.severity, url: f.location.url, param: f.location.param ?? null })),
};
fs.writeFileSync(out, JSON.stringify(summary, null, 2) + '\n');
console.log(`DAST: ${summary.findings.length} findings in ${Math.round(summary.durationMs / 1000)}s`);
