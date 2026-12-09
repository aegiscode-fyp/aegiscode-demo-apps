# Zero-upload proof: results

Generated 2026-12-09T07:18:59Z by evaluation/zero-upload/analyse.mjs, AegisCode `31b6da7`.

## Part 1: MCP server (scan_static, get_findings, preview_upload, upload_findings)

- Container network mode: `none` (loopback only).
- Tools run: ping, scan_static, get_findings, preview_upload, upload_findings.
- Packets captured in the MCP server's network namespace: 10; every address is loopback: **yes**.
- Semgrep containers started: 1; all with `--network none`: **yes**.
- Upload requests received by the stand-in platform: POST /api/v1/ingest (1334 bytes).
- Findings uploaded: 3; fields per finding: `confidenceScore`, `cwe`, `fingerprint`, `location`, `owasp`, `reportingEngines`, `ruleIds`, `severity`, `vulnerabilityType`.

| Canary | Line | Findings AegisCode reported there | In the upload body | In the preview | In any captured packet |
|---|---|---|---|---|---|
| `AEGISCANARY-SECRET-9f2c4e71b8d6` | 11 | hardcoded-secret | 0 | 0 | 0 |
| `AEGISCANARY-COMMENT-3d8a1f` | 10 | hardcoded-secret | 0 | 0 | 0 |
| `AEGISCANARY-LINE-5b7e0c` | 25 | xss | 0 | 0 | 0 |

Connections in the capture:

- 127.0.0.1 <-> 127.0.0.1:8099: 10 packets

## Part 2: DAST scan (OWASP ZAP)

- ZAP container: `bridge ["-cmd","-silent","-autorun","/zap/wrk/plan.yaml"]`
- Packets captured in ZAP's network namespace: 5354.
- DAST findings: 4.
- Destinations outside this computer and private networks: none.
- DNS names looked up: none.

Connections in the capture:

- 172.17.0.2 <-> 172.17.0.1:3555: 2557 packets
- 127.0.0.1 <-> 127.0.0.1:43783: 627 packets
- 127.0.0.1 <-> 127.0.0.1:27481: 592 packets
- 127.0.0.1 <-> 127.0.0.1:9795: 590 packets
- 127.0.0.1 <-> 127.0.0.1:39217: 370 packets
- 127.0.0.1 <-> 127.0.0.1:35199: 370 packets
- 127.0.0.1 <-> 127.0.0.1:443: 112 packets
- 127.0.0.1 <-> 127.0.0.1:43632: 35 packets
- 127.0.0.1 <-> 127.0.0.1:43588: 19 packets
- 127.0.0.1 <-> 127.0.0.1:43600: 19 packets
- 127.0.0.1 <-> 127.0.0.1:43606: 19 packets
- 127.0.0.1 <-> 127.0.0.1:38452: 17 packets
- 127.0.0.1 <-> 127.0.0.1:34095: 17 packets
- 127.0.0.1 <-> 127.0.0.1:8080: 10 packets
