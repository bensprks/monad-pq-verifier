// A static server for this directory with the headers SharedArrayBuffer needs (COOP/COEP),
// plus POST /log (progress), POST /loadavg (host load) and POST /results (the report).
//
//   node serve.mjs [port] [--out results.json]   then open http://127.0.0.1:<port>/www/index.html?variant=mt&threads=8

import http from 'node:http';
import os from 'node:os';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const types = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.json': 'application/json' };

export function startServer({ port = 0, onLog = (m) => console.log(m), onResults }) {
  const server = http.createServer(async (req, res) => {
    const headers = {
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cache-Control': 'no-store',
    };
    if (req.method === 'POST') {
      let body = '';
      for await (const chunk of req) body += chunk;
      if (req.url === '/loadavg') {
        // The page records the host's load average before each configuration.
        res.writeHead(200, { ...headers, 'Content-Type': 'application/json' }).end(JSON.stringify(os.loadavg()));
        return;
      }
      if (req.url === '/log') onLog(body);
      else if (req.url === '/results') await onResults(JSON.parse(body));
      res.writeHead(204, headers).end();
      return;
    }
    const url = new URL(req.url, 'http://x');
    const file = path.join(root, path.normalize(decodeURIComponent(url.pathname)));
    if (!file.startsWith(root + path.sep)) return res.writeHead(403, headers).end();
    try {
      const body = await readFile(file);
      res.writeHead(200, { ...headers, 'Content-Type': types[path.extname(file)] ?? 'application/octet-stream' }).end(body);
    } catch {
      res.writeHead(404, headers).end();
    }
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve({ server, port: server.address().port })));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.argv[2] ?? 8080);
  const outIdx = process.argv.indexOf('--out');
  const out = outIdx > 0 ? process.argv[outIdx + 1] : null;
  const { port: p } = await startServer({
    port,
    onResults: async (r) => {
      if (out) await writeFile(out, JSON.stringify(r, null, 2) + '\n');
      console.log(`results for ${r.env}${out ? ` written to ${out}` : ''}`);
    },
  });
  console.log(`serving ${root} on http://127.0.0.1:${p}/www/index.html`);
}
