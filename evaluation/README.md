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
