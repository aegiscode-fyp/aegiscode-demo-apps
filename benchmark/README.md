# AegisCode Benchmark

A labelled set of small Express routes for measuring how accurately AegisCode's SAST and DAST engines
find vulnerabilities. Every vulnerable route has a **safe twin**: the same feature, written safely.
A scanner that reports the vulnerable route scores a true positive. A scanner that reports the safe
twin scores a false positive.

> This code is deliberately insecure. Run it only on localhost, never deploy it.

## Why this design

The design follows the **OWASP Benchmark Project**, the standard way to score security scanners:

- Each test case is one small, runnable unit (there a servlet, here an Express router) with a
  known label: *real vulnerability* or *not a vulnerability*.
- Each case is tagged with a CWE id.
- Scores are the true positive rate (TPR), the false positive rate (FPR), and the Benchmark
  score `TPR − FPR` (Youden's index). Precision, recall and F1 are reported as well.

OWASP Benchmark itself covers Java and Python only, so we apply its method to JavaScript.

## Case sources

| Set | Folder | Where the cases come from |
|---|---|---|
| OSV | `cases/osv/` | Real npm advisories from OSV.dev and the GitHub Advisory Database (GHSA ids), rewritten as Express routes |
| CWE | `cases/cwe/` | One case per AegisCode class, based on the CWE entry and the OWASP Cheat Sheet for that weakness |

Public apps (OWASP Juice Shop, OWASP NodeGoat, DVNA) are scored separately against their own
published vulnerability lists. See `../evaluation/`.

## Layout

```
cases/<set>/<case>/
  case.json            id, class, CWE, OWASP, advisories, in scope or not
  vulnerable/route.js  the vulnerable route; the sink line ends with "// @bench vuln-line"
  vulnerable/package.json   the vulnerable library version
  safe/route.js        the safe twin; the matching line ends with "// @bench safe-line"
  safe/package.json    the fixed library version, if the twin still uses the library
```

Each variant has its own `package.json`, so `require('marked')` in the vulnerable route loads
`marked@0.3.5` while the safe route loads `marked@4.0.10`. The code keeps the plain package
names, exactly as a real app would.

## Running it

```bash
npm install
npm install-scripts approve sqlite3   # npm 11 only: allows the sqlite3 native build for V043
npm start                             # http://127.0.0.1:4000, localhost only
```

The index page links every route, so a DAST spider can find them. Routes are mounted at
`/<set>/<case>/<variant>`, for example `/osv/V043/vulnerable`.

## Ground truth

`npm run ground-truth` rebuilds `ground-truth.json` from the `case.json` files and the line
markers, so the labelled lines always match the code.

- **Vulnerable variant:** a finding is a true positive when it has the same **file** and
  **class**, and its line is within **±2** of the labelled line. No such finding is a false
  negative.
- **Safe twin:** any finding in the file with the case's class is a false positive.
- Cases with `"inScope": false` are flaws inside a library (for example a ReDoS in a regex the
  library owns). A dependency scanner such as `npm audit` or OSV-Scanner finds those; a code
  scanner should not. They are reported separately and left out of the main score.

## Rules are frozen before scoring

The baseline score is taken with AegisCode at commit `490aa9a` (56 SAST rules), before any case
was scanned. If a rule is changed after seeing the results, the report shows the scores before
and after the change, so tuning to the test set stays visible.

## OSV set

| Case | Library (vulnerable → fixed) | Class | CWE | In scope |
|---|---|---|---|---|
| V002 | minimist 1.2.0 → safe parsing, no library | prototype-pollution | CWE-1321 | yes |
| V006 | node-serialize 0.0.4 → `JSON.parse` | code-injection | CWE-502 | yes |
| V009 | ejs 3.1.6 → 3.1.10 | code-injection | CWE-94 | yes |
| V013 | jszip 3.7.0 → 3.8.0 | path-traversal | CWE-22 | yes |
| V018 | crypto-js 3.3.0 → Node crypto | weak-crypto | CWE-916 | yes |
| V023 | marked 0.3.5 → 4.0.10 + sanitize-html | xss | CWE-79 | yes |
| V026 | semver 5.7.0 → 5.7.2 | redos | CWE-1333 | no |
| V040 | node-fetch 2.6.0 → 2.6.7 | ssrf | CWE-918 | yes |
| V041 | axios 0.21.0 → 1.22.0 | ssrf | CWE-918 | yes |
| V043 | sequelize 6.19.0 → 6.37.8 | sql-injection | CWE-89 | yes |

Each vulnerable route was checked by hand against the running server: V006 runs the embedded
function, V009 renders `<%= 7*7 %>` as `49`, V013 writes `../../escaped.txt` outside the upload
folder, V023 passes `<img onerror>` through, V002 sets `Object.prototype.isAdmin`, and V040 and
V041 fetch an internal URL. The safe twins block each of these. V018 (one PBKDF2 iteration) is
visible in the code itself. V043 is labelled from the advisories (a visitor-built where clause on
a JSON column); no working exploit was built for it.

## References

1. OWASP Benchmark Project. https://owasp.org/www-project-benchmark/
2. MITRE CWE, Common Weakness Enumeration. https://cwe.mitre.org/
3. OSV.dev, Open Source Vulnerabilities database (OpenSSF). https://osv.dev/
4. GitHub Advisory Database. https://github.com/advisories
5. OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/
6. OWASP Top 10:2021. https://owasp.org/Top10/
