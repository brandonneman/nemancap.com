'use strict';

const fs = require('fs');
const http = require('http');
const path = require('path');
const { handle } = require('../lib/handle');

const ROOT = path.join(__dirname, '..');

function loadEnv(file) {
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let value = trimmed.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (process.env[key] == null) process.env[key] = value;
  }
}

loadEnv(path.join(ROOT, '.env'));
loadEnv(path.join(ROOT, '.env.local'));

const port = Number(process.env.PORT) || 4173;

const server = http.createServer(async (req, res) => {
  try {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 32768) {
        res.writeHead(413, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Payload too large\n');
        return;
      }
      chunks.push(chunk);
    }
    const result = handle({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: Buffer.concat(chunks),
      root: ROOT,
    });
    const body = Buffer.isBuffer(result.body) ? result.body : Buffer.from(result.body || '');
    res.writeHead(result.status, { ...result.headers, 'Content-Length': body.length });
    if (req.method === 'HEAD') res.end();
    else res.end(body);
  } catch (err) {
    console.error('dev server', err && err.message);
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Something went wrong\n');
  }
});

server.listen(port, '127.0.0.1', () => {
  const { gateEnabled } = require('../lib/toggle');
  if (!gateEnabled()) {
    console.log('SITE_GATE_ENABLED=false. Serving the site with no password.');
  } else if (!process.env.SITE_PASSWORD) {
    console.warn('SITE_PASSWORD is not set. Sign-in will not succeed until it is.');
  }
  console.log(`Password gate listening on http://127.0.0.1:${port}`);
});
