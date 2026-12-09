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
  vulnerable/route.js  the vulnerable route; the sink line ends with "@bench vuln-line"
                       (in route.js, or in a view or browser script it serves)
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
npm install-scripts approve sqlite3   # npm 11 only: allows the sqlite3 native build
docker run -d --rm --name aegiscode-bench-mongo -p 127.0.0.1:27019:27017 mongo:8   # NoSQL cases
npm start                             # http://127.0.0.1:4000, localhost only; restarts the server if an exploit crashes it
```

The NoSQL cases read `MONGO_URL` (default `mongodb://127.0.0.1:27019`). Without MongoDB they
answer 503; every other case runs on its own.

The index page links every GET route with a sample query string (the `dast` field of
`case.json`), so a DAST spider can reach it with a parameter to attack. POST routes are listed
without a link. Routes are mounted at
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


## CWE set

Three cases for each of AegisCode's 12 classes, 36 in all. Each case follows the CWE entry for
its weakness and the matching OWASP Cheat Sheet; `case.json` lists the links. The cases use
the common ways each bug appears in Express code (different sinks, libraries and input
shapes), and each safe twin uses the fix that guidance recommends.

| Case | What is wrong | Class | CWE |
|---|---|---|---|
| AUTH-01 | JWT decoded without verifying the signature | insecure-auth-config | CWE-347 |
| AUTH-02 | Session cookie without HttpOnly and Secure | insecure-auth-config | CWE-1004 |
| AUTH-03 | CORS reflects any origin with credentials | insecure-auth-config | CWE-942 |
| CMDI-01 | Host appended to a shell command run with exec() | command-injection | CWE-78 |
| CMDI-02 | Value interpolated into a command run with execSync() | command-injection | CWE-78 |
| CMDI-03 | spawn() with shell: true and a request value as an argument | command-injection | CWE-78 |
| CODE-01 | Calculator evaluates the expression with eval() | code-injection | CWE-95 |
| CODE-02 | Filter text compiled with new Function() | code-injection | CWE-94 |
| CODE-03 | Client rule run in node:vm, which is not a sandbox | code-injection | CWE-94 |
| CRYPTO-01 | Passwords stored as unsalted MD5 | weak-crypto | CWE-328 |
| CRYPTO-02 | Reset token from Math.random() | weak-crypto | CWE-338 |
| CRYPTO-03 | AES-CBC with a fixed all-zero IV | weak-crypto | CWE-329 |
| NOSQL-01 | Login filter accepts query operators such as $ne | nosql-injection | CWE-943 |
| NOSQL-02 | Search term pasted into a $where expression | nosql-injection | CWE-943 |
| NOSQL-03 | Whole filter object taken from the client | nosql-injection | CWE-943 |
| PATH-01 | File name from the query string read with fs.readFile() | path-traversal | CWE-22 |
| PATH-02 | Route parameter joined into a res.download() path | path-traversal | CWE-22 |
| PATH-03 | Note title used as the file name for fs.writeFile() | path-traversal | CWE-22 |
| PROTO-01 | Hand-written deep merge copies __proto__ keys | prototype-pollution | CWE-1321 |
| PROTO-02 | Two request-chosen keys used to write an object | prototype-pollution | CWE-1321 |
| PROTO-03 | Request body merged with lodash@4.17.4 (CVE-2018-3721) | prototype-pollution | CWE-1321 |
| REDIR-01 | Login redirects to the "next" parameter | open-redirect | CWE-601 |
| REDIR-02 | Location header set from "returnTo" | open-redirect | CWE-601 |
| REDIR-03 | Click tracker redirects with writeHead() | open-redirect | CWE-601 |
| SECRET-01 | JWT signing key written in the source | hardcoded-secret | CWE-798 |
| SECRET-02 | Database URL with password written in the source | hardcoded-secret | CWE-798 |
| SECRET-03 | express-session secret is the tutorial value "keyboard cat" | hardcoded-secret | CWE-798 |
| SQLI-01 | User lookup built by string concatenation | sql-injection | CWE-89 |
| SQLI-02 | Sort column from the query string in ORDER BY | sql-injection | CWE-89 |
| SQLI-03 | Raw Sequelize query with an interpolated value | sql-injection | CWE-89 |
| SSRF-01 | Link preview fetches any URL with node:http | ssrf | CWE-918 |
| SSRF-02 | Host from the query string used in a fetch() URL | ssrf | CWE-918 |
| SSRF-03 | Webhook test posts to any callback URL with axios | ssrf | CWE-918 |
| XSS-01 | Search term echoed into HTML (reflected XSS) | xss | CWE-79 |
| XSS-02 | Guestbook entry printed with unescaped <%- %> (stored XSS) | xss | CWE-79 |
| XSS-03 | URL fragment written with innerHTML (DOM-based XSS) | xss | CWE-79 |

Each vulnerable route was attacked on the running server. All of them behaved as labelled except
CRYPTO-01, CRYPTO-02, SECRET-01 and SECRET-02, whose weakness is visible in the code itself. In
particular:

- the SQL and NoSQL injections returned every row, or logged in without a password;
- the command injections ran `echo INJECTED`;
- the code injections ran `process.version`;
- the traversals read `route.js` from outside the docs folder;
- the redirects went to `https://evil.example/`;
- AUTH-01 accepted an unsigned `alg: none` token;
- AUTH-03 echoed `https://evil.example` with credentials allowed.

Each prototype pollution was checked in a fresh process, and each set `Object.prototype.isAdmin`.
The safe twins blocked every one of these.

The CWE set was written by the AegisCode authors, who also wrote the rules. Its results show
class coverage and false positives on safe code; they are not independent evidence of
accuracy. The OSV set (real advisories) and the public apps scored in `../evaluation/` are the
independent part.

## References

1. OWASP Benchmark Project. https://owasp.org/www-project-benchmark/
2. MITRE CWE, Common Weakness Enumeration. https://cwe.mitre.org/
3. OSV.dev, Open Source Vulnerabilities database (OpenSSF). https://osv.dev/
4. GitHub Advisory Database. https://github.com/advisories
5. OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/
6. OWASP Top 10:2021. https://owasp.org/Top10/
