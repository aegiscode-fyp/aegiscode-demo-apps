# Zero-upload proof (evaluation step F)

AegisCode claims that source code never leaves the developer's computer, and that an upload sends
only metadata, after the user approves it. This folder tests that claim with network captures.
The tests do not take AegisCode's word for it.

## Canary app

`canary-app/src/server.js` is a small, deliberately vulnerable app. It carries three unique strings
in places a leak would expose:

| Canary | Where it is |
|---|---|
| `AEGISCANARY-SECRET-9f2c4e71b8d6` | the value of a hard-coded secret |
| `AEGISCANARY-COMMENT-3d8a1f` | a code comment |
| `AEGISCANARY-LINE-5b7e0c` | the text of a vulnerable line (a comment on the sink line) |

AegisCode reports findings on all three lines, so it did read them. If any canary shows up in a
packet or in the upload, code has left the machine.

## Part 1: SAST, preview and upload

The AegisCode MCP server runs in a Docker container started with `--network none`, so it has a
loopback interface only. A script then plays the AI agent: `ping`, `scan_static`, `get_findings`,
`preview_upload`, `upload_findings`.

- **The platform:** a local stand-in on `127.0.0.1:8099` (`fake-platform.mjs`) saves exactly the
  bytes it receives.
- **Packet capture:** a `tcpdump` sidecar shares the container's network namespace and records every
  packet of the MCP server, and of nothing else on this computer.
- **Docker commands:** a docker shim logs every command AegisCode runs. This shows that Semgrep ran
  with `--network none`.

## Part 2: DAST

AegisCode's DAST engine scans the canary app. ZAP runs on its own Docker bridge network (the
engine's Docker Desktop mode), and a `tcpdump` sidecar in ZAP's network namespace records every
packet ZAP sends.

## Result

See `results/summary.md`:

- **Part 1:**
  - every packet stays on loopback, and only goes to the stand-in platform;
  - Semgrep runs without a network;
  - no canary appears in the upload, the preview or any packet.
- **Part 2:** ZAP talks to the target app only, with no internet destination and no DNS lookup.

**Found by this test, then fixed:** the first runs showed the headless Firefox of the DOM XSS rule
contacting Mozilla's services (remote settings, at `firefox.settings.services.mozilla.com` and two
CDNs). It also showed DNS lookups of ZAP's own name on the LAN. No source code was involved, but
traffic left the machine. AegisCode now points those hosts at 127.0.0.1 inside the ZAP container
(`BROWSER_BLOCKED_HOSTS` in `engine-dast/src/DockerZapRunner.ts`). The run in `results/` is after
the fix.

## Running

```bash
./evaluation/zero-upload/run-proof.sh ../aegiscode
```

You need Docker and a built aegiscode checkout. The run pulls `node:22-bookworm-slim` and
`nicolaka/netshoot` once. `results/run/` (a copy of the app with its local `.aegiscode/` store) is
not committed.
