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

## Ground truth

`ground-truth.json` lists every case. A finding matches a case when the **file** is the same, the
**line** is within ±2 of the labelled line, and the **class** is the same.

## References

1. OWASP Benchmark Project. https://owasp.org/www-project-benchmark/
2. MITRE CWE, Common Weakness Enumeration. https://cwe.mitre.org/
3. OSV.dev, Open Source Vulnerabilities database (OpenSSF). https://osv.dev/
4. GitHub Advisory Database. https://github.com/advisories
5. OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/
6. OWASP Top 10:2021. https://owasp.org/Top10/
