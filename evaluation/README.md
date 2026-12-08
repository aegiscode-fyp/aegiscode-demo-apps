# Public app evaluation

AegisCode is scored on three well-known, deliberately vulnerable Node.js applications. The
ground truth comes from each project's **own published list of vulnerabilities**, not from us.

| App | Maintainer | Commit | Official list used | In-scope vulnerabilities |
|---|---|---|---|---|
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) v20.5.0 | OWASP | `bbcf269` | `data/static/challenges.yml` and the `vuln-code-snippet vuln-line` markers in its source | 20 |
| [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | OWASP | `c5cb68a` | the tutorial in `app/views/tutorial/` | 6 |
| [DVNA](https://github.com/appsecco/dvna) | Appsecco | `9ba473a` | the solutions guide in `docs/solution/` | 8 |

## Getting the apps

```bash
./fetch-apps.sh
```

The script downloads each app at the commit above into `evaluation/apps/`, which is not
committed. Their code stays under their own licenses (MIT, Apache-2.0, MIT).

## Running the evaluation

You need a built checkout of [aegiscode](https://github.com/aegiscode-fyp/aegiscode) and Docker
(for Semgrep and ZAP).

```bash
./evaluation/fetch-apps.sh
node evaluation/run.mjs --aegiscode ../aegiscode          # SAST: benchmark and the three apps
```

For DAST, start the benchmark (and MongoDB) first; see `benchmark/README.md`. Then run:

```bash
node evaluation/run.mjs --aegiscode ../aegiscode --skip-sast --dast http://127.0.0.1:4000/
node evaluation/score.mjs                                 # writes results/summary.json and RESULTS.md
```

`run.mjs` saves the raw findings, with the AegisCode commit and rule count, to
`results/raw/`. `score.mjs` only reads files, so anyone can re-score without scanning again.

## Scope

`scope.json` lists what counts as application code. The same rules apply to every app: tests,
build and setup tooling, and Juice Shop's `data/static/codefixes/` are left out. That folder
holds the answer options of its coding challenges; the app reads them as text and never runs
them. Findings in excluded paths are counted under "Outside scope" and not scored.

## DAST

The DAST engine attacks three classes: SQL injection, XSS and path traversal. It is scored on
the benchmark routes in those classes that answer GET requests. Every GET route is given to ZAP
as a seed URL with a sample query string, the way an API description would list them, so the
score measures detection rather than crawling. POST routes with JSON bodies are not scored for
DAST. A crawler cannot find them without an API description.

## Triage

`triage/<app>.json` records a verdict for every in-scope finding that matches no official
item:

- `real`: a genuine weakness the official list does not name.
- `false-positive`: the flagged code is not exploitable, with the reason.

The decisions were made by reading the code at the pinned commit. Each one states its reason so
it can be checked.

## How the ground truth was built

1. Start from the official list. For Juice Shop this is the challenge list plus the
   `vuln-code-snippet vuln-line` comments the Juice Shop team placed on the vulnerable lines for
   its coding challenges. For NodeGoat it is the tutorial; for DVNA, the solutions guide.
2. Keep only the items in AegisCode's 12 classes: SQL, NoSQL, command and code injection, XSS,
   path traversal, SSRF, open redirect, prototype pollution, hard-coded secrets, weak crypto and
   insecure auth configuration. Items such as broken access control, CSRF, XXE, weak security
   questions and missing logging are left out.
3. For each item, record the line the official source points to. Where the source names a
   function or page, the line was found by reading the code, and the
   official link is kept next to it.
4. Mark an item as out of scope when the official source files it under *Vulnerable Components*
   and the flaw sits in an old library version (Juice Shop's unsigned JWT, DVNA's mathjs). A
   dependency scanner finds those, not a code scanner.

Each file in `ground-truth/` lists the vulnerabilities with their class, CWE, official source
(with a link pinned to the commit), and locations.

## Matching

A vulnerability counts as **found** when a finding of the same class lies within 2 lines of any
of its locations. A vulnerability counts once, however many lines it covers. For example,
NodeGoat's three `eval()` calls in `contributions.js` count as one vulnerability, and DVNA's five
unescaped product fields count as one.

A location can be the official line, the sink where the data is used, or the root cause. For
Juice Shop's open redirect, the official line is the faulty allow-list check in
`lib/insecurity.ts`, and the sink is `res.redirect()` in `routes/redirect.ts`.

Official lists are not complete, so some findings will not match any listed item. Each such
finding is checked by hand and recorded as a real issue missing from the list, or as a false
positive. The triage lives next to the results, so anyone can review the decisions.

## Comparison with other tools

`compare/run-tools.mjs` runs two other SAST tools on the same benchmark and apps:

| Tool | What it is | How it runs |
|---|---|---|
| Semgrep `p/default` | Semgrep's own recommended ruleset (1,073 rules, 252 for JavaScript) | Same Semgrep image (1.185.0) and flags as AegisCode, offline, so only the rules differ. The ruleset is downloaded once into `compare/.cache/` (not committed, under the Semgrep Rules License); its SHA-256 is recorded with the results. |
| [njsscan](https://github.com/ajinabraham/njsscan) 1.0.2 | A SAST tool for Node.js, built on Semgrep and regex rules | Official `opensecurity/njsscan` Docker image, offline. Its image digest is recorded. |

```bash
node evaluation/compare/run-tools.mjs
node evaluation/score.mjs
```

Every tool is scored with the same ground truth, scope and matching. Other tools name their
findings by CWE, so `compare/cwe-classes.json` maps CWE ids to AegisCode's 12 classes. A few
rules are mapped by name, because their CWE is too broad: cookie-flag rules filed under CWE-522,
and Semgrep's JWT decode rule under CWE-345. Findings with no mapped class are counted as
"other" and not scored. On the public apps only recall against the official list is compared,
because the other tools' extra findings were not triaged.

Known limits of the comparison:

- njsscan scans `.js` files only, so it finds nothing in Juice Shop, which is TypeScript.
- AegisCode's CWE set was written by the same people who wrote AegisCode's rules. The OSV set and
  the public apps are the fairer comparison.

## Rule changes after the baseline

The first scores (AegisCode `490aa9a`) are kept in `results/baseline-490aa9a/`, with their raw
findings. After seeing them, the engines were changed in two rounds. Each change targets a cause
the triage found, not a single case.

**SAST, round 1:**

- Validation is recognised: allow-list lookups (`SORT_COLUMNS[key]`), host and origin checks on
  parsed URLs, base-folder checks on paths, `"//"` checks on redirect paths, `typeof` and
  `{ $eq: ... }` before NoSQL queries, and `_.pick`.
- The NoSQL filter rule skips Sequelize calls (`where:` / `include:`).
- Handlers that destructure the request (`({ query }, res) => ...`) are taint sources.
- New rules: a dynamic value inside a `<script>` element; `express-session` without
  `cookie.secure`.

**SAST, round 2:**

- New rules: Angular `bypassSecurityTrust*()` with a non-constant value; archive entry names
  written to disk ("Zip Slip" through string concatenation); request data parsed with
  `minimist`-style argument parsers; PBKDF2 or bcrypt with a low work factor; a Sequelize `where`
  clause built from `JSON.parse` of request data.
- The NoSQL rule covers legacy `update(filter, { $set })`, and treats `req.params` as strings.
- Responses declared as JSON, plain text, CSV or an event stream are not XSS sinks.
- A `$where` value converted with `Number()` is not code injection.

**DAST:**

- URL path segments are attacked too (ZAP `activeScan-config` input vectors), so route
  parameters are tested.
- The DOM XSS rule (40026) runs in ZAP's headless Firefox.
- The scan uses two threads, which keeps the browsers within a laptop's memory. With the default
  thread count, an 8 GB machine ran out of memory.

`RESULTS.md` shows the baseline and the new scores side by side. The SAST changes were also run
on two real codebases (the AegisCode platform front end and the AegisCode packages): nothing new
was reported, and two false positives on JSON and plain-text responses went away.

Costs, reported as they are:

- Skipping Sequelize drops two real DVNA findings. That app runs Sequelize v4, which still
  accepts string operators.
- The DAST scan now takes about 5 minutes (its cap) instead of under 30 seconds, mostly because
  of the browser-based DOM XSS rule.
- Because the changes were made after seeing these sets, their new scores are not blind. The
  held-out apps in `holdout/` are the blind test.

## Results

The latest scores are in [results/RESULTS.md](results/RESULTS.md); the full numbers, with every
case and finding, are in `results/summary.json`.
