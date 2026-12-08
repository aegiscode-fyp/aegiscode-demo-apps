# Held-out apps, set 2

After the blind test on set 1 (`../holdout/`), the engines were generalised (taint through
same-file helpers, more DAST rules, routes seeded from the code). Set 1 had then been seen, so
this second set measures whether the changes generalise to apps nobody looked at while making
them.

| App | Maintainer | Commit | Official list used | In-scope items |
|---|---|---|---|---|
| [dvws-node](https://github.com/snoopysecurity/dvws-node) | snoopysecurity | `4221c04` | `CHALLENGES.md` (endpoint, flaw and solution per challenge) | 17 |
| [DVSA](https://github.com/OWASP/DVSA) (serverless, AWS Lambda) | OWASP | `c04e0a5` | `CONTENT/AWS/LESSONS/` | 2 |
| [vuln-nodejs-app](https://github.com/payatu/vuln-nodejs-app) | Payatu | `bc3c909` | `solutions/solutions.md` ("Vulnerable Code" per exercise) | 16 |

## Protocol

The same protocol as set 1:

1. The engines are frozen at a merged commit, which every raw result records.
2. The ground truth in `ground-truth/` is written from the official lists only, and committed
   before the first scan.
3. The apps are scanned once with AegisCode and the two comparison tools.
4. Unlisted findings are triaged by hand into `triage/`.
5. No rule changes because of these results.

Each ground-truth file lists the items left out, with the reason, under `leftOut`. Examples:
DVSA's command injection is in a Python function, and dvws-node's MIME-sniffing XSS relies on a
browser behaviour that current browsers do not have.

## Running

```bash
./evaluation/holdout2/fetch-apps.sh
node evaluation/run.mjs --aegiscode ../aegiscode --holdout2
node evaluation/compare/run-tools.mjs --holdout2
node evaluation/score.mjs
```
