// Scores the raw findings in evaluation/results/raw/ against the ground truth and writes
// evaluation/results/summary.json and evaluation/results/RESULTS.md.
//
//   node evaluation/score.mjs
//
// Benchmark (OSV + CWE sets), as in the OWASP Benchmark Project:
//   vulnerable variant: TP if a finding of the case class is in the labelled file within ±2
//                       lines (SAST), or on the case route (DAST); otherwise FN.
//   safe twin:          FP if any finding of the case class is in its folder (SAST) or on its
//                       route (DAST); otherwise TN.
// Public apps: recall against the official list; precision over in-scope findings, using the
// hand triage in evaluation/triage/ for findings the official list does not name.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const RAW = path.join(HERE, 'results', 'raw');
const TOLERANCE = 2;
// The classes AegisCode's DAST engine attacks (TARGETED_RULES in engine-dast).
const DAST_CLASSES = new Set(['sql-injection', 'xss', 'path-traversal', 'command-injection', 'code-injection', 'open-redirect']);

const readJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));
const raw = (name, engine) => {
  const p = path.join(RAW, `${name}.${engine}.json`);
  return fs.existsSync(p) ? readJson(p) : null;
};

function metrics({ tp, fn, fp, tn }) {
  const div = (a, b) => (b === 0 ? null : a / b);
  const recall = div(tp, tp + fn);
  const precision = div(tp, tp + fp);
  const fpr = tn === undefined ? null : div(fp, fp + tn);
  const f1 = recall !== null && precision !== null && recall + precision > 0 ? (2 * precision * recall) / (precision + recall) : null;
  const youden = recall !== null && fpr !== null ? recall - fpr : null;
  return { tp, fn, fp, ...(tn === undefined ? {} : { tn }), recall, precision, f1, ...(tn === undefined ? {} : { fpr, youden }) };
}

const add = (map, key, field) => {
  map[key] ??= { tp: 0, fn: 0, fp: 0, tn: 0 };
  map[key][field] += 1;
};

// ---------- Benchmark ----------
function scoreBenchmark(run, engine) {
  const truth = readJson(path.join(ROOT, 'benchmark', 'ground-truth.json')).cases.filter((c) => c.inScope);
  const findings = run.findings;
  const pathOf = (f) => {
    try {
      return new URL(f.location.url).pathname;
    } catch {
      return null;
    }
  };
  const onRoute = (f, c) => {
    const p = pathOf(f);
    return p !== null && (p === c.route || p.startsWith(c.route + '/'));
  };
  const cases = engine === 'SAST' ? truth : truth.filter((c) => c.dastEntry && DAST_CLASSES.has(c.class));
  const perCase = {};
  const total = { tp: 0, fn: 0, fp: 0, tn: 0 };
  const bySet = {};
  const byClass = {};
  for (const c of cases) {
    const folder = c.file.split('/').slice(0, 4).join('/') + '/';
    const sameClass = findings.filter((f) => f.vulnerabilityType === c.class);
    let hit;
    if (engine === 'SAST') {
      hit = c.vulnerable
        ? sameClass.some((f) => f.location.file === c.file && Math.abs(f.location.line - c.line) <= TOLERANCE)
        : sameClass.some((f) => f.location.file?.startsWith(folder));
    } else {
      hit = sameClass.some((f) => onRoute(f, c));
    }
    const field = c.vulnerable ? (hit ? 'tp' : 'fn') : hit ? 'fp' : 'tn';
    perCase[c.id] = field;
    total[field] += 1;
    add(bySet, c.set, field);
    add(byClass, c.class, field);
  }
  const m = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, metrics(v)]));
  // DAST findings of an attacked class that no scored case explains, for example a path
  // traversal alert on an open redirect route. Listed so nothing is hidden.
  const unexplained =
    engine === 'DAST'
      ? findings
          .filter((f) => DAST_CLASSES.has(f.vulnerabilityType))
          .filter((f) => !cases.some((c) => c.class === f.vulnerabilityType && onRoute(f, c)))
          .map((f) => {
            const owner = truth.find((c) => onRoute(f, c));
            return {
              class: f.vulnerabilityType,
              url: pathOf(f),
              param: f.location.param ?? null,
              routeCase: owner ? `${owner.id} (${owner.class})` : null,
            };
          })
      : undefined;
  return { cases: cases.length, overall: metrics(total), bySet: m(bySet), byClass: m(byClass), perCase, ...(unexplained ? { unexplained } : {}) };
}

// Either engine: a case is found if SAST or DAST found it (DAST-scored cases only).
function scoreUnion(sast, dast) {
  const total = { tp: 0, fn: 0, fp: 0, tn: 0 };
  for (const [id, d] of Object.entries(dast.perCase)) {
    const s = sast.perCase[id];
    if (d === 'tp' || d === 'fn') total[s === 'tp' || d === 'tp' ? 'tp' : 'fn'] += 1;
    else total[s === 'fp' || d === 'fp' ? 'fp' : 'tn'] += 1;
  }
  return { cases: Object.keys(dast.perCase).length, overall: metrics(total) };
}

// ---------- Public apps ----------
const scope = readJson(path.join(HERE, 'scope.json'));
const triageKey = (f) => `${f.ruleId}|${f.location.file}|${f.location.line}`;

function scoreApp(app, run, base = HERE) {
  const truth = readJson(path.join(base, 'ground-truth', `${app}.json`));
  const rules = [...scope.excludeEverywhere, ...scope.apps[app].exclude].map((r) => new RegExp(r));
  const inScope = run.findings.filter((f) => !rules.some((r) => r.test(f.location.file)));
  const triagePath = path.join(base, 'triage', `${app}.json`);
  const triage = fs.existsSync(triagePath) ? readJson(triagePath).findings : {};

  const matched = new Map(); // findingId -> vulnerability id
  const vulns = [];
  for (const v of truth.vulnerabilities) {
    const hits = inScope.filter(
      (f) =>
        f.vulnerabilityType === v.class &&
        v.locations.some((l) => l.file === f.location.file && l.lines.some((n) => Math.abs(n - f.location.line) <= TOLERANCE)),
    );
    hits.forEach((f) => matched.set(f.findingId, v.id));
    vulns.push({ id: v.id, class: v.class, inScope: v.inScope, found: hits.length > 0, findings: hits.length });
  }
  const scored = vulns.filter((v) => v.inScope);
  const found = scored.filter((v) => v.found).length;

  const extra = inScope.filter((f) => !matched.has(f.findingId));
  const verdicts = { real: 0, 'false-positive': 0 };
  const untriaged = [];
  for (const f of extra) {
    const t = triage[triageKey(f)];
    if (t && t.verdict in verdicts) verdicts[t.verdict] += 1;
    else untriaged.push(triageKey(f));
  }
  const tpFindings = matched.size + verdicts.real;
  const byClass = {};
  for (const v of scored) add(byClass, v.class, v.found ? 'tp' : 'fn');
  return {
    commit: truth.commit,
    officialList: { inScope: scored.length, found, missed: scored.length - found, recall: found / scored.length },
    findings: {
      total: run.findings.length,
      outsideScope: run.findings.length - inScope.length,
      inScope: inScope.length,
      matchingOfficialList: matched.size,
      realButUnlisted: verdicts.real,
      falsePositive: verdicts['false-positive'],
      untriaged: untriaged.length,
      precision: untriaged.length ? null : tpFindings / inScope.length,
    },
    byClass: Object.fromEntries(Object.entries(byClass).map(([k, v]) => [k, { found: v.tp, missed: v.fn }])),
    vulnerabilities: vulns,
    untriaged,
  };
}

// ---------- Run ----------
const summary = { generatedAt: new Date().toISOString(), aegiscode: null, benchmark: {}, apps: {}, holdout: null, timings: {} };
const benchSast = raw('benchmark', 'sast');
const benchDast = raw('benchmark', 'dast');
if (benchSast) {
  summary.aegiscode = benchSast.aegiscode;
  summary.benchmark.sast = scoreBenchmark(benchSast, 'SAST');
  summary.timings['benchmark SAST'] = benchSast.durationMs;
}
if (benchDast) {
  summary.benchmark.dast = scoreBenchmark(benchDast, 'DAST');
  summary.timings['benchmark DAST'] = benchDast.durationMs;
  if (benchSast) summary.benchmark.either = scoreUnion(summary.benchmark.sast, summary.benchmark.dast);
}
for (const app of ['juice-shop', 'nodegoat', 'dvna']) {
  const run = raw(app, 'sast');
  if (!run) continue;
  summary.apps[app] = scoreApp(app, run);
  summary.timings[`${app} SAST`] = run.durationMs;
}

// ---------- Held-out apps (holdout/) ----------
// Scored like the public apps, plus the vulnerable-node authors' own seed benchmark.
const HOLDOUT = path.join(HERE, 'holdout');
function scoreSeeds(run) {
  const truth = readJson(path.join(HOLDOUT, 'ground-truth', 'vulnerable-node-seeds.json'));
  const rel = (f) => 'sast/seeds/' + f; // the seeds folder itself was scanned
  const inClasses = run.findings.filter((f) => f.vulnerabilityType !== 'other');
  const seeds = truth.seeds.filter((s) => s.inScope).map((s) => ({
    file: s.file,
    class: s.class,
    found: inClasses.some((f) => rel(f.location.file) === s.file && f.vulnerabilityType === s.class),
  }));
  const clean = truth.cleanSeeds.map((file) => ({ file, findings: inClasses.filter((f) => rel(f.location.file) === file).length }));
  const tp = seeds.filter((s) => s.found).length;
  const fp = clean.filter((c) => c.findings > 0).length;
  return { inScope: seeds.length, found: tp, recall: tp / seeds.length, cleanSeedsWithFindings: fp, cleanSeeds: clean.length, seeds, clean };
}
function scoreHoldout(engine) {
  const out = {};
  for (const app of ['vulnerable-node', 'nodejs-goof']) {
    const run = raw(`holdout-${app}`, engine);
    if (run) out[app] = scoreApp(app, run, HOLDOUT);
  }
  const seedsRun = raw('holdout-vulnerable-node-seeds', engine);
  if (seedsRun) out['vulnerable-node seeds'] = scoreSeeds(seedsRun);
  return Object.keys(out).length ? out : null;
}
summary.holdout = scoreHoldout('sast');
// Held-out set 2 (holdout2/), scored like the public apps.
const HOLDOUT2 = path.join(HERE, 'holdout2');
const H2_APPS = ['dvws-node', 'DVSA', 'vuln-nodejs-app'];
function scoreHoldout2(engine) {
  const out = {};
  for (const app of H2_APPS) {
    const run = raw(`holdout2-${app}`, engine);
    if (run) out[app] = scoreApp(app, run, HOLDOUT2);
  }
  return Object.keys(out).length ? out : null;
}
summary.holdout2 = scoreHoldout2('sast');
summary.holdout2Tools = {};
for (const [engine, label] of Object.entries({ 'semgrep-default': 'Semgrep p/default', njsscan: 'njsscan' })) {
  const h = scoreHoldout2(engine);
  if (h) summary.holdout2Tools[label] = h;
}
const h2Run = raw('holdout2-dvws-node', 'sast');
if (h2Run) summary.holdout2Aegiscode = h2Run.aegiscode;
summary.holdoutTools = {};
for (const [engine, label] of Object.entries({ 'semgrep-default': 'Semgrep p/default', njsscan: 'njsscan' })) {
  const h = scoreHoldout(engine);
  if (h) summary.holdoutTools[label] = h;
}
const holdoutRun = raw('holdout-vulnerable-node', 'sast');
if (holdoutRun) summary.holdoutAegiscode = holdoutRun.aegiscode;

// ---------- Comparison with other SAST tools (compare/run-tools.mjs) ----------
// Every tool is scored with the same ground truth, scope and matching. On the public apps only
// recall against the official list is compared: the other tools' extra findings are not triaged.
const TOOLS = { sast: 'AegisCode', 'semgrep-default': 'Semgrep p/default', njsscan: 'njsscan' };
const compare = { benchmark: {}, apps: {}, timings: {} };
for (const [tool, label] of Object.entries(TOOLS)) {
  const bench = raw('benchmark', tool);
  if (bench) {
    const b = scoreBenchmark(bench, 'SAST');
    compare.benchmark[label] = { overall: b.overall, bySet: b.bySet, byClass: b.byClass, perCase: b.perCase };
    compare.timings[label] = { benchmark: bench.durationMs };
  }
  for (const app of ['juice-shop', 'nodegoat', 'dvna']) {
    const run = raw(app, tool);
    if (!run) continue;
    const a = scoreApp(app, run);
    compare.apps[app] ??= {};
    compare.apps[app][label] = {
      found: a.officialList.found,
      inScope: a.officialList.inScope,
      recall: a.officialList.recall,
      findingsInScope: a.findings.inScope,
      findingsInClasses: run.findings.filter((f) => f.vulnerabilityType !== 'other').length,
      vulnerabilities: Object.fromEntries(a.vulnerabilities.map((v) => [v.id, v.inScope ? v.found : null])),
    };
    (compare.timings[label] ??= {})[app] = run.durationMs;
  }
}
if (Object.keys(compare.benchmark).length > 1) summary.compare = compare;

fs.writeFileSync(path.join(HERE, 'results', 'summary.json'), JSON.stringify(summary, null, 2) + '\n');
fs.writeFileSync(path.join(HERE, 'results', 'RESULTS.md'), renderMarkdown(summary));
const pending = [
  ...Object.entries(summary.apps),
  ...Object.entries(summary.holdout ?? {}).filter(([k]) => !k.includes('seeds')),
  ...Object.entries(summary.holdout2 ?? {}),
].filter(([, a]) => a.untriaged?.length);
for (const [app, a] of pending) console.log(`${app}: ${a.untriaged.length} findings still need triage (see summary.json)`);
console.log('Wrote evaluation/results/summary.json and RESULTS.md');

// ---------- Markdown ----------
function renderMarkdown(s) {
  const pct = (x) => (x === null || x === undefined ? 'n/a' : `${(x * 100).toFixed(1)}%`);
  const num = (x) => (x === null || x === undefined ? 'n/a' : x.toFixed(2));
  const row = (name, m) =>
    `| ${name} | ${m.tp} | ${m.fn} | ${m.fp} | ${m.tn ?? ''} | ${pct(m.recall)} | ${pct(m.precision)} | ${num(m.f1)} | ${pct(m.fpr)} | ${num(m.youden)} |`;
  const head =
    '| | TP | FN | FP | TN | Recall (TPR) | Precision | F1 | FPR | Score (TPR−FPR) |\n|---|---|---|---|---|---|---|---|---|---|';
  const out = [];
  out.push('# Evaluation results', '');
  out.push(`Generated by \`evaluation/score.mjs\` on ${s.generatedAt.slice(0, 10)}.`);
  if (s.aegiscode) {
    out.push(
      `AegisCode commit \`${s.aegiscode.commit.slice(0, 7)}\`${s.aegiscode.dirty ? ' (with uncommitted changes)' : ''}, ${s.aegiscode.sastRules} SAST rules.`,
    );
  }
  out.push('');
  if (s.benchmark.sast) {
    const b = s.benchmark.sast;
    out.push('## AegisCode Benchmark: SAST', '', `${b.cases} in-scope cases (vulnerable variants and safe twins).`, '', head);
    out.push(row('**All**', b.overall));
    for (const [k, m] of Object.entries(b.bySet)) out.push(row(`${k.toUpperCase()} set`, m));
    out.push('', '### By class', '', head);
    for (const [k, m] of Object.entries(b.byClass).sort()) out.push(row(k, m));
    out.push('');
  }
  if (s.benchmark.dast) {
    const d = s.benchmark.dast;
    out.push(
      '## AegisCode Benchmark: DAST',
      '',
      `${d.cases} cases: the GET routes in the classes the DAST engine attacks (${[...DAST_CLASSES].join(', ')}).`,
      '',
      head,
      row('**DAST**', d.overall),
    );
    if (s.benchmark.either) {
      out.push(row('SAST on the same cases', metrics(countOf(s.benchmark.sast.perCase, d.perCase))));
      out.push(row('SAST or DAST', s.benchmark.either.overall));
    }
    out.push('', '| Case | DAST result |', '|---|---|');
    for (const [id, r] of Object.entries(d.perCase)) out.push(`| ${id} | ${r.toUpperCase()} |`);
    if (d.unexplained?.length) {
      out.push('', 'DAST findings that no scored case explains:', '', '| Class reported | Route | Parameter | Case on that route |', '|---|---|---|---|');
      for (const u of d.unexplained) out.push(`| ${u.class} | ${u.url} | ${u.param ?? ''} | ${u.routeCase ?? ''} |`);
    }
    out.push('');
  }
  if (Object.keys(s.apps).length) {
    out.push('## Public apps: SAST', '');
    out.push('| App | Official vulnerabilities in scope | Found | Recall | In-scope findings | Real (listed + unlisted) | False positives | Precision | Outside scope |');
    out.push('|---|---|---|---|---|---|---|---|---|');
    for (const [app, a] of Object.entries(s.apps)) {
      const f = a.findings;
      out.push(
        `| ${app} | ${a.officialList.inScope} | ${a.officialList.found} | ${pct(a.officialList.recall)} | ${f.inScope} | ${f.matchingOfficialList} + ${f.realButUnlisted} | ${f.falsePositive}${f.untriaged ? ` (+${f.untriaged} untriaged)` : ''} | ${pct(f.precision)} | ${f.outsideScope} |`,
      );
    }
    out.push('', '### Official vulnerabilities', '', '| App | Id | Class | Found |', '|---|---|---|---|');
    for (const [app, a] of Object.entries(s.apps)) {
      for (const v of a.vulnerabilities) out.push(`| ${app} | ${v.id} | ${v.class} | ${v.inScope ? (v.found ? 'yes' : '**no**') : 'out of scope'} |`);
    }
    out.push('');
  }
  if (s.compare) {
    const c = s.compare;
    out.push('## Comparison with other SAST tools', '');
    out.push('Same ground truth, scope and matching for every tool. Other tools\' findings get a class from their CWE (`compare/cwe-classes.json`).', '');
    out.push('### Benchmark (OSV + CWE sets)', '', head);
    for (const [tool, b] of Object.entries(c.benchmark)) out.push(row(`**${tool}**`, b.overall));
    for (const set of ['osv', 'cwe']) {
      out.push('', `${set.toUpperCase()} set:`, '', head);
      for (const [tool, b] of Object.entries(c.benchmark)) if (b.bySet[set]) out.push(row(tool, b.bySet[set]));
    }
    const classes = [...new Set(Object.values(c.benchmark).flatMap((b) => Object.keys(b.byClass)))].sort();
    const tools = Object.keys(c.benchmark);
    out.push('', 'Recall / FPR by class:', '', `| Class | ${tools.join(' | ')} |`, `|---|${tools.map(() => '---').join('|')}|`);
    for (const k of classes) {
      out.push(`| ${k} | ${tools.map((t) => { const m = c.benchmark[t].byClass[k]; return m ? `${pct(m.recall)} / ${pct(m.fpr)}` : 'n/a'; }).join(' | ')} |`);
    }
    out.push('', '### Public apps: official vulnerabilities found', '');
    for (const [app, byTool] of Object.entries(c.apps)) {
      const ts = Object.keys(byTool);
      out.push(`**${app}**`, '', `| | ${ts.join(' | ')} |`, `|---|${ts.map(() => '---').join('|')}|`);
      out.push(`| Found | ${ts.map((t) => `${byTool[t].found} / ${byTool[t].inScope} (${pct(byTool[t].recall)})`).join(' | ')} |`);
      out.push(`| Findings in the 12 classes | ${ts.map((t) => byTool[t].findingsInClasses).join(' | ')} |`);
      for (const id of Object.keys(byTool[ts[0]].vulnerabilities)) {
        if (byTool[ts[0]].vulnerabilities[id] === null) continue;
        out.push(`| ${id} | ${ts.map((t) => (byTool[t].vulnerabilities[id] ? 'yes' : '—')).join(' | ')} |`);
      }
      out.push('');
    }
  }
  if (s.holdout) {
    const h = s.holdout;
    const tools = { AegisCode: h, ...s.holdoutTools };
    out.push('## Held-out apps (not used while changing the rules)', '');
    if (s.holdoutAegiscode) out.push(`Scanned with AegisCode \`${s.holdoutAegiscode.commit.slice(0, 7)}\`${s.holdoutAegiscode.dirty ? ' (with uncommitted changes)' : ''}. Protocol: holdout/README.md.`, '');
    out.push('| Set | ' + Object.keys(tools).join(' | ') + ' |', '|---|' + Object.keys(tools).map(() => '---').join('|') + '|');
    for (const app of ['vulnerable-node', 'nodejs-goof']) {
      if (!h[app]) continue;
      out.push(`| ${app}: official items found | ${Object.values(tools).map((t) => (t[app] ? `${t[app].officialList.found} / ${t[app].officialList.inScope} (${pct(t[app].officialList.recall)})` : 'n/a')).join(' | ')} |`);
    }
    const sd = 'vulnerable-node seeds';
    if (h[sd]) {
      out.push(`| vulnerable-node seed benchmark: seeds found | ${Object.values(tools).map((t) => (t[sd] ? `${t[sd].found} / ${t[sd].inScope} (${pct(t[sd].recall)})` : 'n/a')).join(' | ')} |`);
      out.push(`| clean seeds with a finding | ${Object.values(tools).map((t) => (t[sd] ? `${t[sd].cleanSeedsWithFindings} / ${t[sd].cleanSeeds}` : 'n/a')).join(' | ')} |`);
    }
    out.push('');
    for (const app of ['vulnerable-node', 'nodejs-goof']) {
      const a = h[app];
      if (!a) continue;
      const f = a.findings;
      out.push(`**${app} (AegisCode):** ${f.inScope} in-scope findings, ${f.matchingOfficialList} on official items, ${f.realButUnlisted} real but unlisted, ${f.falsePositive} false positives${f.untriaged ? `, ${f.untriaged} not yet triaged` : ''}; precision ${pct(f.precision)}.`, '');
      out.push('| Id | Class | Found |', '|---|---|---|');
      for (const v of a.vulnerabilities) out.push(`| ${v.id} | ${v.class} | ${v.found ? 'yes' : '**no**'} |`);
      out.push('');
    }
    if (h[sd]) {
      out.push('| Seed | Class | Found |', '|---|---|---|');
      for (const x of h[sd].seeds) out.push(`| ${x.file.replace('sast/seeds/', '')} | ${x.class} | ${x.found ? 'yes' : '**no**'} |`);
      for (const c of h[sd].clean) out.push(`| ${c.file.replace('sast/seeds/', '')} | clean | ${c.findings ? `**${c.findings} finding(s)**` : 'no findings'} |`);
      out.push('');
    }
  }
  if (s.holdout2) {
    const h = s.holdout2;
    const tools = { AegisCode: h, ...s.holdout2Tools };
    out.push('## Held-out apps, set 2 (not used while generalising the engines)', '');
    if (s.holdout2Aegiscode) out.push(`Scanned with AegisCode \`${s.holdout2Aegiscode.commit.slice(0, 7)}\`${s.holdout2Aegiscode.dirty ? ' (with uncommitted changes)' : ''}. Protocol: holdout2/README.md.`, '');
    out.push('| App: official items found | ' + Object.keys(tools).join(' | ') + ' |', '|---|' + Object.keys(tools).map(() => '---').join('|') + '|');
    const tot = Object.fromEntries(Object.keys(tools).map((t) => [t, [0, 0]]));
    for (const app of H2_APPS) {
      if (!h[app]) continue;
      out.push(`| ${app} | ${Object.entries(tools).map(([t, x]) => { const a = x[app]; if (!a) return 'n/a'; tot[t][0] += a.officialList.found; tot[t][1] += a.officialList.inScope; return `${a.officialList.found} / ${a.officialList.inScope} (${pct(a.officialList.recall)})`; }).join(' | ')} |`);
    }
    out.push(`| **All** | ${Object.values(tot).map(([f, n]) => `**${f} / ${n} (${pct(n ? f / n : null)})**`).join(' | ')} |`, '');
    for (const app of H2_APPS) {
      const a = h[app];
      if (!a) continue;
      const f = a.findings;
      out.push(`**${app} (AegisCode):** ${f.inScope} in-scope findings, ${f.matchingOfficialList} on official items, ${f.realButUnlisted} real but unlisted, ${f.falsePositive} false positives${f.untriaged ? `, ${f.untriaged} not yet triaged` : ''}; precision ${pct(f.precision)}.`, '');
      out.push('| Id | Class | Found |', '|---|---|---|');
      for (const v of a.vulnerabilities) out.push(`| ${v.id} | ${v.class} | ${v.found ? 'yes' : '**no**'} |`);
      out.push('');
    }
  }
  const base = baseline();
  if (base && s.benchmark.sast && base.benchmark.sast) {
    out.push(`## Before and after the rule changes (baseline \`${base.aegiscode.commit.slice(0, 7)}\`)`, '');
    out.push('The rules were changed after the baseline results were seen; both are shown so the effect stays visible. See README.md.', '');
    out.push(head);
    out.push(row(`Benchmark, baseline`, base.benchmark.sast.overall), row('Benchmark, now', s.benchmark.sast.overall));
    for (const set of ['osv', 'cwe']) {
      out.push(row(`${set.toUpperCase()} set, baseline`, base.benchmark.sast.bySet[set]), row(`${set.toUpperCase()} set, now`, s.benchmark.sast.bySet[set]));
    }
    out.push('', '| App | Official found, baseline → now | In-scope findings | False positives | Real but unlisted | Precision |', '|---|---|---|---|---|---|');
    for (const [app, a] of Object.entries(s.apps)) {
      const b = base.apps[app];
      if (!b) continue;
      out.push(
        `| ${app} | ${b.officialList.found} → ${a.officialList.found} of ${a.officialList.inScope} | ${b.findings.inScope} → ${a.findings.inScope} | ${b.findings.falsePositive} → ${a.findings.falsePositive} | ${b.findings.realButUnlisted} → ${a.findings.realButUnlisted} | ${pct(b.findings.precision)} → ${pct(a.findings.precision)} |`,
      );
    }
    out.push('');
  }
  out.push('## Scan time', '', '| Scan | Seconds |', '|---|---|');
  for (const [k, ms] of Object.entries(s.timings)) out.push(`| ${k} | ${(ms / 1000).toFixed(1)} |`);
  if (s.compare) {
    for (const [tool, t] of Object.entries(s.compare.timings)) {
      if (tool === 'AegisCode') continue;
      for (const [target, ms] of Object.entries(t)) out.push(`| ${target} ${tool} | ${(ms / 1000).toFixed(1)} |`);
    }
  }
  out.push('');
  return out.join('\n');
}

// The scores from before the rule changes, kept in results/baseline-490aa9a/.
function baseline() {
  const p = path.join(HERE, 'results', 'baseline-490aa9a', 'summary.json');
  return fs.existsSync(p) ? readJson(p) : null;
}

function countOf(perCase, only) {
  const t = { tp: 0, fn: 0, fp: 0, tn: 0 };
  for (const id of Object.keys(only)) t[perCase[id]] += 1;
  return t;
}
