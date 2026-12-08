// Builds ground-truth.json from every case.json and the "@bench vuln-line" / "@bench safe-line"
// markers in the route files, so line numbers never drift from the code.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CASES = path.join(ROOT, 'cases');
const MARKER = { vulnerable: '@bench vuln-line', safe: '@bench safe-line' };

const entries = [];
for (const set of fs.readdirSync(CASES).sort()) {
  for (const dir of fs.readdirSync(path.join(CASES, set)).sort()) {
    const meta = JSON.parse(fs.readFileSync(path.join(CASES, set, dir, 'case.json'), 'utf8'));
    for (const variant of ['vulnerable', 'safe']) {
      const file = path.join('cases', set, dir, variant, 'route.js');
      const lines = fs.readFileSync(path.join(ROOT, file), 'utf8').split('\n');
      const hits = lines.flatMap((text, i) => (text.includes(MARKER[variant]) ? [i + 1] : []));
      if (hits.length !== 1) throw new Error(`${file}: expected one "${MARKER[variant]}" marker, found ${hits.length}`);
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
        line: hits[0],
        route: `/${set}/${meta.id}/${variant}`,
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
