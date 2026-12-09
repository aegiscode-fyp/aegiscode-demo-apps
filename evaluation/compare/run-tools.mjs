// Runs other SAST tools on the same targets as evaluation/run.mjs and saves their findings, in
// AegisCode's finding shape, to evaluation/results/raw/<target>.<tool>.json, so score.mjs scores
// every tool the same way.
//
//   node evaluation/compare/run-tools.mjs                     all tools, all targets
//   node evaluation/compare/run-tools.mjs --tool semgrep-default
//
// Tools (all in Docker, with no network access during the scan):
//   semgrep-default  Semgrep's recommended "p/default" ruleset, on the same Semgrep image and
//                    flags AegisCode uses, so only the rules differ. The ruleset is downloaded
//                    once into compare/.cache/ (not committed); its SHA-256 is recorded.
//   njsscan          njsscan, a SAST tool for Node.js (opensecurity/njsscan image).
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EVAL = path.resolve(HERE, '..');
const ROOT = path.resolve(EVAL, '..');
const RAW = path.join(EVAL, 'results', 'raw');
const CACHE = path.join(HERE, '.cache');

const SEMGREP_IMAGE = 'semgrep/semgrep:1.185.0'; // the image AegisCode's SAST engine uses
const SEMGREP_RULESET_URL = 'https://semgrep.dev/c/p/default';
const NJSSCAN_IMAGE = 'opensecurity/njsscan:latest';

const TARGETS = {
  benchmark: path.join(ROOT, 'benchmark'),
  'juice-shop': path.join(EVAL, 'apps', 'juice-shop'),
  nodegoat: path.join(EVAL, 'apps', 'NodeGoat'),
  dvna: path.join(EVAL, 'apps', 'dvna'),
};

const HOLDOUT_TARGETS = {
  'holdout-vulnerable-node': path.join(EVAL, 'holdout', 'apps', 'vulnerable-node'),
  'holdout-vulnerable-node-seeds': path.join(EVAL, 'holdout', 'apps', 'vulnerable-node', 'sast', 'seeds'),
  'holdout-nodejs-goof': path.join(EVAL, 'holdout', 'apps', 'nodejs-goof'),
};
Object.assign(TARGETS, HOLDOUT_TARGETS);
for (const app of ['dvws-node', 'DVSA', 'vuln-nodejs-app']) TARGETS[`holdout2-${app}`] = path.join(EVAL, 'holdout2', 'apps', app);
const { values } = parseArgs({
  options: { tool: { type: 'string' }, target: { type: 'string' }, holdout: { type: 'boolean', default: false }, holdout2: { type: 'boolean', default: false } },
});
const tools = values.tool ? [values.tool] : ['semgrep-default', 'njsscan'];
const targets = values.target
  ? [values.target]
  : Object.keys(TARGETS).filter((t) =>
      values.holdout2 ? t.startsWith('holdout2-') : values.holdout ? t.startsWith('holdout-') : !t.startsWith('holdout'),
    );

// ---------- CWE -> AegisCode class ----------
const mapping = JSON.parse(fs.readFileSync(path.join(HERE, 'cwe-classes.json'), 'utf8'));
const cweToClass = new Map();
for (const [klass, ids] of Object.entries(mapping.classes)) {
  for (const id of ids) cweToClass.set(id, klass);
}
const overrides = Object.entries(mapping.ruleOverrides).filter(([k]) => k !== 'description');
function classOf(cwes, ruleId) {
  const name = ruleId.split('.').pop();
  for (const [klass, parts] of overrides) {
    if (parts.some((part) => name.includes(part))) {
      const m = /CWE-(\d+)/i.exec([cwes].flat().filter(Boolean).join(' '));
      return { klass, cwe: m ? `CWE-${m[1]}` : null };
    }
  }
  const list = (Array.isArray(cwes) ? cwes : [cwes]).filter(Boolean).map(String);
  for (const text of list) {
    const m = /CWE-(\d+)/i.exec(text);
    if (m && cweToClass.has(Number(m[1]))) return { klass: cweToClass.get(Number(m[1])), cwe: `CWE-${m[1]}` };
  }
  const first = list.map((t) => /CWE-(\d+)/i.exec(t)).find(Boolean);
  return { klass: 'other', cwe: first ? `CWE-${first[1]}` : null };
}

const finding = (tool, ruleId, file, line, cwes, message) => {
  const { klass, cwe } = classOf(cwes, ruleId);
  const id = createHash('sha256').update(`${tool}|${ruleId}|${file}|${line}`).digest('hex').slice(0, 16);
  return { findingId: id, engine: tool, vulnerabilityType: klass, location: { file, line }, ruleId, cwe, message };
};

function docker(args) {
  const res = spawnSync('docker', args, { encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 });
  if (res.error) throw res.error;
  return res;
}

// ---------- Semgrep p/default ----------
function semgrepRuleset() {
  const file = path.join(CACHE, 'semgrep-p-default.yaml');
  if (!fs.existsSync(file)) {
    fs.mkdirSync(CACHE, { recursive: true });
    execFileSync('curl', ['-sSfL', '-o', file, SEMGREP_RULESET_URL]);
  }
  const text = fs.readFileSync(file);
  return { file, sha256: createHash('sha256').update(text).digest('hex'), downloadedAt: fs.statSync(file).mtime.toISOString() };
}

function runSemgrep(dir, ruleset) {
  const res = docker([
    'run', '--rm', '--network', 'none',
    '-v', `${dir}:/src:ro`,
    '-v', `${path.dirname(ruleset.file)}:/rules:ro`,
    '-w', '/src',
    SEMGREP_IMAGE,
    'semgrep', 'scan', '--config', `/rules/${path.basename(ruleset.file)}`,
    '--json', '--metrics=off', '--disable-version-check', '--quiet', '.',
  ]);
  const out = JSON.parse(res.stdout);
  return out.results.map((r) =>
    finding('semgrep-default', r.check_id, r.path.replace(/^\.\//, ''), r.start.line, r.extra?.metadata?.cwe, r.extra?.message),
  );
}

// ---------- njsscan ----------
function runNjsscan(dir) {
  const res = docker(['run', '--rm', '--network', 'none', '-v', `${dir}:/src:ro`, NJSSCAN_IMAGE, '--json', '/src']);
  const out = JSON.parse(res.stdout.slice(res.stdout.indexOf('{')));
  const findings = [];
  for (const section of ['nodejs', 'templates']) {
    for (const [ruleId, hit] of Object.entries(out[section] ?? {})) {
      for (const f of hit.files ?? []) {
        const file = f.file_path.replace(/^\/src\//, '');
        const line = Array.isArray(f.match_lines) ? f.match_lines[0] : f.match_lines;
        findings.push(finding('njsscan', ruleId, file, line, hit.metadata?.cwe, hit.metadata?.description));
      }
    }
  }
  return findings;
}

function imageDigest(image) {
  const res = docker(['image', 'inspect', image, '--format', '{{index .RepoDigests 0}}']);
  return res.stdout.trim() || image;
}

// ---------- Run ----------
fs.mkdirSync(RAW, { recursive: true });
for (const tool of tools) {
  const ruleset = tool === 'semgrep-default' ? semgrepRuleset() : null;
  const meta =
    tool === 'semgrep-default'
      ? { image: imageDigest(SEMGREP_IMAGE), ruleset: { url: SEMGREP_RULESET_URL, sha256: ruleset.sha256, downloadedAt: ruleset.downloadedAt } }
      : { image: imageDigest(NJSSCAN_IMAGE) };
  for (const target of targets) {
    const dir = TARGETS[target];
    if (!fs.existsSync(dir)) throw new Error(`${dir} is missing. Run evaluation/fetch-apps.sh first.`);
    const startedAt = Date.now();
    const findings = tool === 'semgrep-default' ? runSemgrep(dir, ruleset) : runNjsscan(dir);
    const out = { engine: tool, target: path.relative(ROOT, dir), tool: meta, startedAt: new Date(startedAt).toISOString(), durationMs: Date.now() - startedAt, findings };
    fs.writeFileSync(path.join(RAW, `${target}.${tool}.json`), JSON.stringify(out, null, 2) + '\n');
    const other = findings.filter((f) => f.vulnerabilityType === 'other').length;
    console.log(`${target} ${tool}: ${findings.length} findings (${other} outside the 12 classes) in ${(out.durationMs / 1000).toFixed(1)}s`);
  }
}
