# Held-out apps

AegisCode's rules were improved after seeing the first results on the benchmark, Juice Shop,
NodeGoat and DVNA, so those scores are no longer blind. These apps were set aside for a blind
check: nobody looked at AegisCode's output on them while the rules were changed.

| App | Maintainer | Commit | Official list used | In-scope items |
|---|---|---|---|---|
| [vulnerable-node](https://github.com/cr0hn/vulnerable-node) (NodeBazaar) | cr0hn / D. Alfocea | `d68f2a3` | README "Vulnerability map", `docs/labs/`, and the `VULN:` comments in the code | 15 |
| vulnerable-node `sast/seeds/` | same | `d68f2a3` | `sast/ground-truth.yaml`, written by the authors to score SAST tools | 11 (+2 clean seeds) |
| [nodejs-goof](https://github.com/snyk-labs/nodejs-goof) | Snyk | `add14ba` | README "Vulnerabilities in code" | 6 |

## Protocol

1. The rules were frozen first. The AegisCode commit used is recorded in every raw result.
2. The ground truth in `ground-truth/` was written from the official lists only, then
   committed before the first scan. Git history shows the order.
3. The apps were then scanned once, with AegisCode and with the two comparison tools.
4. Findings that match no official item are triaged by hand into `triage/`, the same way as for
   the public apps.
5. No rule is changed because of these results. A fix found here goes into a later version
   and is measured on new apps.

Items left out of scope, with the reason, are listed under `leftOut` in each ground-truth file.
For example, vulnerable-node's contact-page XSS is left out because the page renders nothing at
this commit.

## Running

```bash
./evaluation/holdout/fetch-apps.sh
node evaluation/run.mjs --aegiscode ../aegiscode --holdout
node evaluation/compare/run-tools.mjs --holdout
node evaluation/score.mjs
```

The vulnerable-node seeds follow their authors' method. A seed counts as found when a finding of
its class is reported in that file. A clean seed with any finding counts as a false positive.
