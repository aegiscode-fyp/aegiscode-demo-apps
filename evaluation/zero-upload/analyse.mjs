// Reads the captures and logs of run-proof.sh and writes results/summary.json and summary.md.
//
//   node analyse.mjs <results dir>
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const R = path.resolve(process.argv[2]);
const CANARIES = ['AEGISCANARY-SECRET-9f2c4e71b8d6', 'AEGISCANARY-COMMENT-3d8a1f', 'AEGISCANARY-LINE-5b7e0c'];
const read = (f) => (fs.existsSync(path.join(R, f)) ? fs.readFileSync(path.join(R, f), 'utf8') : '');

function tcpdump(file, extra = []) {
  if (!fs.existsSync(path.join(R, file))) return '';
  return execFileSync('docker', ['run', '--rm', '-v', `${R}:/out`, 'nicolaka/netshoot:v0.13', 'tcpdump', '-r', `/out/${file}`, '-nn', ...extra], {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
}

// "IP 127.0.0.1.41234 > 127.0.0.1.8099: Flags ..." -> unique "src -> dst:port" with packet counts.
function flows(text) {
  const counts = new Map();
  let packets = 0;
  for (const line of text.split('\n')) {
    const m = /\b(IP6?) (\S+?)\.(\d+) > (\S+?)\.(\d+):/.exec(line);
    if (!m) continue;
    packets += 1;
    const [a, b] = [`${m[2]}:${m[3]}`, `${m[4]}:${m[5]}`];
    // Name a TCP conversation by its server side (the lower, well-known port).
    const server = Number(m[3]) < Number(m[5]) ? a : b;
    const client = server === a ? m[4] : m[2];
    const key = `${client} <-> ${server}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return { packets, flows: Object.fromEntries([...counts].sort((x, y) => y[1] - x[1])) };
}

const canaryHits = (text) => Object.fromEntries(CANARIES.map((c) => [c, text.split(c).length - 1]));

// ---- Part 1
const p1 = flows(tcpdump('part1-mcp.pcap'));
const p1Ascii = tcpdump('part1-mcp.pcap', ['-A']);
const p1Addresses = new Set(Object.keys(p1.flows).flatMap((k) => k.split(' <-> ').map((x) => x.replace(/:\d+$/, ''))));
const upload = read('upload-received.json');
const uploads = upload ? JSON.parse(upload) : [];
const payload = uploads[0] ? JSON.parse(uploads[0].body) : null;
const tools = read('tool-outputs.json') ? JSON.parse(read('tool-outputs.json')) : [];
const preview = tools.find((t) => t.tool === 'preview_upload')?.structured ?? null;
const dockerCommands = read('part1-docker-commands.log').trim().split('\n').filter(Boolean);
const semgrepRuns = dockerCommands.filter((c) => c.startsWith('run ') && c.includes('semgrep'));
// The scanner did read the canary lines: findings it reported on them (from get_findings).
const appSource = fs.readFileSync(path.join(R, 'run', 'canary-app', 'src', 'server.js'), 'utf8').split('\n');
const canaryLines = Object.fromEntries(CANARIES.map((c) => [c, appSource.findIndex((l) => l.includes(c)) + 1]));
const reported = tools.find((t) => t.tool === 'get_findings')?.structured?.findings ?? [];
const findingsOnCanaryLines = Object.fromEntries(
  CANARIES.map((c) => [c, reported.filter((f) => Math.abs(((f.locations ?? [])[0]?.line ?? -99) - canaryLines[c]) <= 1).map((f) => f.vulnerabilityType ?? f.type)]),
);

// ---- Part 2
const p2 = flows(tcpdump('part2-zap.pcap'));
// DNS names ZAP looked up, and the first outbound connection to each non-private address.
const dnsNames = [...new Set([...tcpdump('part2-zap.pcap', ['port', '53']).matchAll(/A{1,4}\? (\S+)\./g)].map((m) => m[1]))].filter((n) => n.includes('.'));
const external = Object.keys(p2.flows)
  .map((k) => k.split(' <-> ')[1])
  .filter((a) => !/^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(a));
const zapContainer = read('part2-zap-container.txt').trim();
const dast = read('dast-result.json') ? JSON.parse(read('dast-result.json')) : null;

const [aegisCommit, aegisState] = read('aegiscode-version.txt').trim().split('\n');
const summary = {
  aegiscode: { commit: aegisCommit ?? null, uncommittedChanges: aegisState === 'dirty' },
  part1: {
    containerNetworkMode: read('part1-network-mode.txt').trim(),
    packets: p1.packets,
    flows: p1.flows,
    onlyLoopback: [...p1Addresses].every((a) => /^127\./.test(a) || a === '::1'),
    canaryHitsInCapture: canaryHits(p1Ascii),
    toolsRun: tools.map((t) => `${t.tool}${t.isError ? ' (error)' : ''}`),
    semgrepDockerRuns: semgrepRuns.map((c) => c.replace(/-v \S+/g, '-v <mount>')),
    semgrepRanWithoutNetwork: semgrepRuns.length > 0 && semgrepRuns.every((c) => c.includes('--network none')),
    uploadRequests: uploads.map((u) => ({ method: u.method, url: u.url, bytes: Buffer.byteLength(u.body) })),
    canaryHitsInUpload: canaryHits(upload),
    canaryHitsInPreview: canaryHits(JSON.stringify(preview ?? {})),
    canaryLines,
    findingsOnCanaryLines,
    uploadedFindingFields: payload ? [...new Set((payload.findings ?? []).flatMap((f) => Object.keys(f)))].sort() : [],
    uploadedTopLevelFields: payload ? Object.keys(payload).sort() : [],
    uploadedFindings: payload ? (payload.findings ?? []).length : 0,
  },
  part2: {
    zapContainer,
    externalDestinations: external,
    dnsNames,
    packets: p2.packets,
    flows: p2.flows,
    dast,
  },
};
fs.writeFileSync(path.join(R, 'summary.json'), JSON.stringify(summary, null, 2) + '\n');

const s1 = summary.part1;
const md = [
  '# Zero-upload proof: results',
  '',
  `Generated ${new Date().toISOString().slice(0, 19)}Z by evaluation/zero-upload/analyse.mjs, AegisCode \`${summary.aegiscode.commit}\`${summary.aegiscode.uncommittedChanges ? ' (with uncommitted changes)' : ''}.`,
  '',
  '## Part 1: MCP server (scan_static, get_findings, preview_upload, upload_findings)',
  '',
  `- Container network mode: \`${s1.containerNetworkMode}\` (loopback only).`,
  `- Tools run: ${s1.toolsRun.join(', ')}.`,
  `- Packets captured in the MCP server's network namespace: ${s1.packets}; every address is loopback: **${s1.onlyLoopback ? 'yes' : 'NO'}**.`,
  `- Semgrep containers started: ${s1.semgrepDockerRuns.length}; all with \`--network none\`: **${s1.semgrepRanWithoutNetwork ? 'yes' : 'NO'}**.`,
  `- Upload requests received by the stand-in platform: ${s1.uploadRequests.map((u) => `${u.method} ${u.url} (${u.bytes} bytes)`).join(', ') || 'none'}.`,
  `- Findings uploaded: ${s1.uploadedFindings}; fields per finding: ${s1.uploadedFindingFields.map((f) => `\`${f}\``).join(', ')}.`,
  '',
  '| Canary | Line | Findings AegisCode reported there | In the upload body | In the preview | In any captured packet |',
  '|---|---|---|---|---|---|',
  ...CANARIES.map((c) => `| \`${c}\` | ${s1.canaryLines[c]} | ${s1.findingsOnCanaryLines[c].join(', ') || '-'} | ${s1.canaryHitsInUpload[c]} | ${s1.canaryHitsInPreview[c]} | ${s1.canaryHitsInCapture[c]} |`),
  '',
  'Connections in the capture:',
  '',
  ...Object.entries(s1.flows).map(([k, v]) => `- ${k}: ${v} packets`),
  '',
  '## Part 2: DAST scan (OWASP ZAP)',
  '',
  `- ZAP container: \`${summary.part2.zapContainer || 'not recorded'}\``,
  `- Packets captured in ZAP's network namespace: ${summary.part2.packets}.`,
  `- DAST findings: ${summary.part2.dast ? summary.part2.dast.findings.length : 'n/a'}.`,
  `- Destinations outside this computer and private networks: ${summary.part2.externalDestinations.join(', ') || 'none'}.`,
  `- DNS names looked up: ${summary.part2.dnsNames.join(', ') || 'none'}.`,
  '',
  'Connections in the capture:',
  '',
  ...Object.entries(summary.part2.flows).map(([k, v]) => `- ${k}: ${v} packets`),
  '',
];
fs.writeFileSync(path.join(R, 'summary.md'), md.join('\n'));
console.log(md.join('\n'));
