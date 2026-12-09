// Drives the AegisCode MCP server the way an AI agent does: scan_static, get_findings,
// preview_upload, upload_findings. Runs inside the isolated container (see run-proof.sh), with
// the aegiscode checkout mounted at AEGISCODE_DIR and the platform pointed at the local stand-in.
//
//   node scenario.mjs <aegiscode dir> <project dir> <output json>
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [aegis, project, out] = process.argv.slice(2);
const sdk = (p) => import(pathToFileURL(path.join(aegis, 'node_modules/@modelcontextprotocol/sdk/dist/esm/client', p)).href);
const { Client } = await sdk('index.js');
const { StdioClientTransport } = await sdk('stdio.js');

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [path.join(aegis, 'packages/mcp-server/dist/index.js')],
  cwd: project,
  env: {
    ...process.env,
    AEGISCODE_URL: 'http://127.0.0.1:8099',
    AEGISCODE_API_KEY: 'aegis_zero_upload_proof_test_key',
  },
  stderr: 'inherit',
});
const client = new Client({ name: 'zero-upload-proof', version: '1.0.0' });
await client.connect(transport);

const log = [];
async function call(name, args = {}) {
  const started = Date.now();
  const result = await client.callTool({ name, arguments: args });
  const entry = { tool: name, args, ms: Date.now() - started, isError: Boolean(result.isError), structured: result.structuredContent ?? null };
  log.push(entry);
  console.log(`${name}: ${result.isError ? 'ERROR' : 'ok'} (${entry.ms} ms)`);
  if (result.isError) console.log(JSON.stringify(result.content));
  return result;
}

await call('ping');
await call('scan_static');
await call('get_findings');
const preview = await call('preview_upload');
const previewId = preview.structuredContent?.previewId;
if (!previewId) throw new Error('preview_upload returned no previewId');
await call('upload_findings', { previewId });
fs.writeFileSync(out, JSON.stringify(log, null, 2) + '\n');
await client.close();
