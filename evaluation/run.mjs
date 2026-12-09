// Runs AegisCode's engines on the benchmark and the public apps and saves the raw findings to
// evaluation/results/raw/. Scoring is a separate step (score.mjs), so results can be re-scored
// without scanning again.
//
//   node evaluation/run.mjs --aegiscode ../aegiscode            SAST on everything
//   node evaluation/run.mjs --aegiscode ../aegiscode --dast http://127.0.0.1:4000/
//                                                               also DAST on the running benchmark
//
// --aegiscode points at a built checkout of https://github.com/aegiscode-fyp/aegiscode.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const RAW = path.join(HERE, 'results', 'raw');

const { values } = parseArgs({
  options: {
    aegiscode: { type: 'string' },
    dast: { type: 'string' },
    'skip-sast': { type: 'boolean', default: false },
    holdout: { type: 'boolean', default: false },
    holdout2: { type: 'boolean', default: false },
  },
});
if (!values.aegiscode) {
  console.error('Usage: node evaluation/run.mjs --aegiscode <path to aegiscode checkout> [--dast <benchmark URL>]');
  process.exit(2);
}
const AEGIS = path.resolve(values.aegiscode);

function aegiscodeInfo() {
  const commit = execFileSync('git', ['-C', AEGIS, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const dirty = execFileSync('git', ['-C', AEGIS, 'status', '--porcelain', '--', 'packages'], { encoding: 'utf8' }).trim() !== '';
  const rulesDir = path.join(AEGIS, 'packages', 'engine-sast', 'rules');
  const rules = fs
    .readdirSync(rulesDir, { recursive: true })
    .filter((f) => f.endsWith('.yaml'))
    .reduce((n, f) => n + (fs.readFileSync(path.join(rulesDir, f), 'utf8').match(/^\s*- id: /gm) || []).length, 0);
  return { commit, dirty, rules, rulesDir };
}

async function load(pkg) {
  return import(pathToFileURL(path.join(AEGIS, 'packages', pkg, 'dist', 'index.js')).href);
}

function save(name, engine, target, meta, startedAt, result) {
  fs.mkdirSync(RAW, { recursive: true });
  const out = {
    engine,
    target,
    aegiscode: { commit: meta.commit, dirty: meta.dirty, sastRules: meta.rules },
    startedAt: new Date(startedAt).toISOString(),
    durationMs: Date.now() - startedAt,
    warnings: result.warnings ?? [],
    findings: result.findings,
  };
  fs.writeFileSync(path.join(RAW, `${name}.${engine.toLowerCase()}.json`), JSON.stringify(out, null, 2) + '\n');
  console.log(`${name} ${engine}: ${result.findings.length} findings in ${(out.durationMs / 1000).toFixed(1)}s`);
}

const meta = aegiscodeInfo();
console.log(`AegisCode ${meta.commit.slice(0, 7)}${meta.dirty ? ' (uncommitted changes)' : ''}, ${meta.rules} SAST rules`);

if (!values['skip-sast']) {
  const { SastEngine } = await load('engine-sast');
  const sast = new SastEngine({ rulesDir: meta.rulesDir });
  await sast.checkPrerequisites();
  // --holdout scans only the held-out apps (holdout/README.md), which were not used while the
  // rules were changed.
  const H2 = path.join(HERE, 'holdout2', 'apps');
  const targets = values.holdout2
    ? ['dvws-node', 'DVSA', 'vuln-nodejs-app'].map((app) => [`holdout2-${app}`, path.join(H2, app)])
    : values.holdout
    ? [
        ['holdout-vulnerable-node', path.join(HERE, 'holdout', 'apps', 'vulnerable-node')],
        ['holdout-vulnerable-node-seeds', path.join(HERE, 'holdout', 'apps', 'vulnerable-node', 'sast', 'seeds')],
        ['holdout-nodejs-goof', path.join(HERE, 'holdout', 'apps', 'nodejs-goof')],
      ]
    : [
        ['benchmark', path.join(ROOT, 'benchmark')],
        ['juice-shop', path.join(HERE, 'apps', 'juice-shop')],
        ['nodegoat', path.join(HERE, 'apps', 'NodeGoat')],
        ['dvna', path.join(HERE, 'apps', 'dvna')],
      ];
  for (const [name, dir] of targets) {
    if (!fs.existsSync(dir)) throw new Error(`${dir} is missing. Run evaluation/fetch-apps.sh (or evaluation/holdout/fetch-apps.sh) first.`);
    const startedAt = Date.now();
    save(name, 'SAST', path.relative(ROOT, dir), meta, startedAt, await sast.scan(dir));
  }
}

if (values.dast) {
  const { DastEngine } = await load('engine-dast');
  const dast = new DastEngine();
  await dast.checkPrerequisites();
  // Every GET entry point is given as a seed, the way an API description would list them, so
  // the score measures detection rather than crawling.
  const truth = JSON.parse(fs.readFileSync(path.join(ROOT, 'benchmark', 'ground-truth.json'), 'utf8'));
  const base = new URL(values.dast);
  const seeds = truth.cases.filter((c) => c.dastEntry).map((c) => new URL(c.dastEntry, base).href);
  const startedAt = Date.now();
  save('benchmark', 'DAST', base.origin, meta, startedAt, await dast.scan(base.href, { seedUrls: seeds }));
}
