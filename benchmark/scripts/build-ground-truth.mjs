// Builds ground-truth.json from every case.json and the "@bench vuln-line" / "@bench safe-line"
// markers in the route files, so line numbers never drift from the code.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CASES = path.join(ROOT, 'cases');
const MARKER = { vulnerable: '@bench vuln-line', safe: '@bench safe-line' };

// Every source file of a variant except installed packages: the marker may sit in a view or a
// browser script rather than in route.js.
function sourceFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === 'node_modules') return [];
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(abs);
    return /\.(js|mjs|cjs|ts|ejs|hbs|pug|html)$/.test(entry.name) ? [abs] : [];
  });
}

const entries = [];
for (const set of fs.readdirSync(CASES).sort()) {
  for (const dir of fs.readdirSync(path.join(CASES, set)).sort()) {
    const meta = JSON.parse(fs.readFileSync(path.join(CASES, set, dir, 'case.json'), 'utf8'));
    for (const variant of ['vulnerable', 'safe']) {
      const variantDir = path.join('cases', set, dir, variant);
      const hits = sourceFiles(path.join(ROOT, variantDir)).flatMap((abs) =>
        fs
          .readFileSync(abs, 'utf8')
          .split('\n')
          .flatMap((text, i) => (text.includes(MARKER[variant]) ? [{ abs, line: i + 1 }] : [])),
      );
      if (hits.length !== 1) throw new Error(`${variantDir}: expected one "${MARKER[variant]}" marker, found ${hits.length}`);
      const file = path.relative(ROOT, hits[0].abs);
      entries.push({
        id: `${meta.id}-${variant}`,
        caseId: meta.id,
        set,
        variant,
        vulnerable: variant === 'vulnerable',
        class: meta.class,
        cwe: meta.cwe,
        owasp2021: meta.owasp2021,
        inScope: meta.inScope,
        file: file.split(path.sep).join('/'),
        line: hits[0].line,
        route: `/${set}/${meta.id}/${variant}`,
        dastEntry: meta.dast ? `/${set}/${meta.id}/${variant}${meta.dast.example[variant]}` : null,
      });
    }
  }
}

const out = {
  schemaVersion: 1,
  matching: {
    vulnerable: 'true positive when a finding has the same file and class, within 2 lines of the labelled line',
    safe: 'false positive when any finding in the file has the case class',
    lineTolerance: 2,
  },
  cases: entries,
};
fs.writeFileSync(path.join(ROOT, 'ground-truth.json'), JSON.stringify(out, null, 2) + '\n');
console.log(`ground-truth.json: ${entries.length} entries`);
