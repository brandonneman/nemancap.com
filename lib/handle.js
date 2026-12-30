'use strict';

const fs = require('fs');
const path = require('path');
const {
  COOKIE_NAME,
  passwordsMatch,
  createSession,
  verifySession,
  cookieHeader,
  clearCookieHeader,
  readCookie,
} = require('./auth');
const { gatePage } = require('./gate-page');
const { isPublicPath } = require('./public');
const { gateEnabled, robotsTxt } = require('./toggle');

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

const ROOT_FILES = new Set([
  'index.html',
  'news.html',
  'og-image.png',
  'og-image.jpg',
  'og-image-v2.jpg',
  'favicon.ico',
  'favicon.png',
  'apple-touch-icon.png',
  'robots.txt',
  'sitemap.xml',
]);

function defaultRoot() {
  const bundled = path.join(__dirname, '..', 'site');
  if (fs.existsSync(path.join(bundled, 'index.html'))) return bundled;
  const repo = path.join(__dirname, '..');
  if (fs.existsSync(path.join(repo, 'index.html'))) return repo;
  return process.cwd();
}

function headerValue(headers, name) {
  if (!headers) return '';
  const value = headers[name.toLowerCase()] ?? headers[name];
  if (Array.isArray(value)) return value.join(', ');
  return value == null ? '' : String(value);
}

function requestIsHttps(headers) {
  const proto = headerValue(headers, 'x-forwarded-proto').split(',')[0].trim().toLowerCase();
  if (proto === 'https') return true;
  return /proto=https\b/i.test(headerValue(headers, 'forwarded'));
}

function hasTraversal(value) {
  if (typeof value !== 'string') return true;
  let current = value;
  for (let i = 0; i < 3; i += 1) {
    if (current.includes('\\') || current.includes('\0') || /(^|\/)\.\.(\/|$)/.test(current)) return true;
    let decoded;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (decoded === current) return false;
    current = decoded;
  }
  return current.includes('..') || current.includes('\\') || current.includes('\0');
}

function pathFromHint(headers) {
  for (const name of ['x-vercel-original-path', 'x-forwarded-uri', 'x-invoke-path', 'x-neman-path']) {
    const value = headerValue(headers, name);
    if (!value) continue;
    try {
      const asUrl = value.startsWith('http') ? new URL(value) : new URL(value, 'http://gate.local');
      if (asUrl.pathname && asUrl.pathname !== '/api/gate' && asUrl.pathname !== '/api/gate.js') return asUrl.pathname;
    } catch {
      // Ignore a malformed routing hint and keep the request path.
    }
  }
  return '';
}

// Vercel rewrites every protected URL to /api/gate?__path=... The dev server
// calls the handler with the visitor's original path. Accept either shape.
// Reject `..` before the URL parser collapses it into a real file path.
function interpretUrl(urlString, headers) {
  const raw = urlString || '/';
  const queryAt = raw.indexOf('?');
  const rawPath = queryAt === -1 ? raw : raw.slice(0, queryAt);
  let url;
  try {
    url = new URL(raw, 'http://gate.local');
  } catch {
    url = new URL('/', 'http://gate.local');
  }
  const onGate = url.pathname === '/api/gate' || url.pathname === '/api/gate.js';
  const rewritten = onGate && url.searchParams.has('__path');
  let carried = rewritten ? (url.searchParams.get('__path') || '') : '';
  let pathname = url.pathname;
  if (rewritten) {
    pathname = carried === '' ? '/' : (carried.startsWith('/') ? carried : `/${carried}`);
  } else if (onGate) {
    const hinted = pathFromHint(headers);
    if (hinted) {
      carried = hinted;
      pathname = hinted;
    }
  }
  if (hasTraversal(rawPath) || hasTraversal(carried) || hasTraversal(pathname)) pathname = '/__rejected__';
  return { pathname, showError: url.searchParams.get('error') === '1' };
}

function safeNext(value) {
  if (typeof value !== 'string') return '/';
  const pathOnly = value.split('#')[0].split('?')[0];
  if (!pathOnly.startsWith('/') || pathOnly.startsWith('//') || pathOnly.startsWith('/\\')) return '/';
  if (pathOnly.includes('\\') || pathOnly.includes('\0') || pathOnly.includes('..')) return '/';
  if (!/^\/[A-Za-z0-9._~/-]*$/.test(pathOnly)) return '/';
  if (pathOnly === '/login' || pathOnly === '/api/login' || pathOnly === '/logout' || pathOnly === '/api/logout' || pathOnly === '/api/gate') {
    return '/';
  }
  return pathOnly;
}

function gateTarget(pathname) {
  if (pathname === '/index.html') return '/index.html';
  if (pathname === '/login' || pathname === '/api/login' || pathname === '/api/gate' || pathname === '/api/gate.js') return '/';
  return safeNext(pathname);
}

function readField(body, name) {
  if (body == null || body === '') return '';
  if (typeof body === 'object' && !Buffer.isBuffer(body)) {
    const value = body[name];
    if (typeof value === 'string') return value;
    if (Array.isArray(value) && typeof value[0] === 'string') return value[0];
    return '';
  }
  const text = Buffer.isBuffer(body) ? body.toString('utf8') : String(body);
  return new URLSearchParams(text).get(name) || '';
}

function securityHeaders(cacheControl, extra, gated) {
  const cdn = cacheControl.startsWith('public') ? cacheControl : 'no-store';
  const headers = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': cacheControl,
    'CDN-Cache-Control': cdn,
    ...extra,
  };
  if (gated) headers['X-Robots-Tag'] = 'noindex, nofollow';
  return headers;
}

function text(status, message, gated) {
  return {
    status,
    headers: securityHeaders('private, no-store', {
      'Content-Type': 'text/plain; charset=utf-8',
      Vary: 'Cookie',
    }, gated),
    body: Buffer.from(message),
  };
}

function redirect(location, https, setCookie, gated) {
  if (!location.startsWith('/') || location.startsWith('//')) location = '/';
  const headers = securityHeaders('private, no-store', { Location: location, Vary: 'Cookie' }, gated);
  if (setCookie) headers['Set-Cookie'] = setCookie;
  return { status: 303, headers, body: Buffer.alloc(0) };
}

function robotsResponse(gated) {
  return {
    status: 200,
    headers: securityHeaders('public, max-age=0, must-revalidate', {
      'Content-Type': 'text/plain; charset=utf-8',
    }, gated),
    body: Buffer.from(robotsTxt(gated)),
  };
}

// Keep index.html and news.html free of gate markup. Claude can keep editing
// those pages; the gate adds noindex and Sign out only while it is on.
function decorateHtml(html, gated) {
  if (!gated) return html;
  let out = html;
  if (!/<meta\s+name=["']robots["']/i.test(out)) {
    out = out.replace(/<head([^>]*)>/i, '<head$1>\n<meta name="robots" content="noindex, nofollow">');
  }
  if (!/href=["']\/logout["']/.test(out)) {
    const link = '<a href="/logout">Sign out</a>';
    if (/<div class="footer-links">/.test(out)) {
      out = out.replace(/(<div class="footer-links">[\s\S]*?)(\n\s*<\/div>)/, `$1\n      ${link}$2`);
    } else if (/<\/body>/i.test(out)) {
      out = out.replace(/<\/body>/i, `${link}\n</body>`);
    }
  }
  return out;
}

function isAssetPath(pathname) {
  if (pathname.startsWith('/images/') || pathname.startsWith('/logos/')) return true;
  const ext = path.extname(pathname).toLowerCase();
  return ext !== '' && ext !== '.html';
}

function resolveFile(root, pathname) {
  if (typeof pathname !== 'string' || pathname.includes('\0') || pathname.includes('\\')) return null;
  const relPath = pathname === '/' ? '/index.html' : pathname;
  if (!relPath.startsWith('/')) return null;
  const segments = relPath.split('/').slice(1);
  if (segments.length === 0 || segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    return null;
  }
  const rel = segments.join('/');
  const ext = path.extname(rel).toLowerCase();
  if (!TYPES[ext]) return null;
  if (ext === '.html' && segments.length !== 1) return null;
  const top = segments[0];
  if (top === 'images' || top === 'logos') {
    if (segments.length !== 2) return null;
  } else if (!ROOT_FILES.has(rel)) {
    return null;
  }

  const rootReal = fs.realpathSync(root);
  const full = path.resolve(rootReal, rel);
  if (full !== rootReal && !full.startsWith(rootReal + path.sep)) return null;
  let real;
  try {
    if (!fs.lstatSync(full).isFile()) return null;
    real = fs.realpathSync(full);
  } catch {
    return null;
  }
  if (real !== rootReal && !real.startsWith(rootReal + path.sep)) return null;
  return real;
}

function serveFile(file, { isPublic, gated }) {
  const ext = path.extname(file).toLowerCase();
  const cache = isPublic ? 'public, max-age=86400' : 'private, no-store';
  const headers = securityHeaders(cache, {
    'Content-Type': TYPES[ext] || 'application/octet-stream',
    Vary: 'Cookie',
  }, gated);
  if (ext === '.svg') {
    headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
  }
  let body = fs.readFileSync(file);
  if (ext === '.html') body = Buffer.from(decorateHtml(body.toString('utf8'), gated));
  return { status: 200, headers, body };
}

function gateResponse(pathname, showError) {
  return {
    status: 401,
    headers: securityHeaders('private, no-store', {
      'Content-Type': 'text/html; charset=utf-8',
      Vary: 'Cookie',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    }, true),
    body: Buffer.from(gatePage({ nextPath: pathname, showError: Boolean(showError) })),
  };
}

function handle(input) {
  const method = String(input.method || 'GET').toUpperCase();
  const https = requestIsHttps(input.headers);
  const url = interpretUrl(input.url, input.headers);
  const { pathname } = url;
  const root = input.root || defaultRoot();
  const gated = gateEnabled();

  if (!['GET', 'HEAD', 'POST'].includes(method)) return text(405, 'Method not allowed\n', gated);

  if (pathname === '/robots.txt') {
    if (method === 'POST') return text(405, 'Method not allowed\n', gated);
    return robotsResponse(gated);
  }

  if (isPublicPath(pathname)) {
    if (method === 'POST') return text(405, 'Method not allowed\n', gated);
    const file = resolveFile(root, pathname);
    if (!file) return text(404, 'Not found\n', gated);
    return serveFile(file, { isPublic: true, gated });
  }

  if (!gated) {
    if (pathname === '/logout' || pathname === '/api/logout' || pathname === '/login' || pathname === '/api/login') {
      if (method === 'POST' || method === 'GET' || method === 'HEAD') return redirect('/', https, null, false);
    }
    if (method === 'POST') return text(405, 'Method not allowed\n', false);
    const file = resolveFile(root, pathname);
    if (!file) return text(404, 'Not found\n', false);
    return serveFile(file, { isPublic: true, gated: false });
  }

  if (pathname === '/logout' || pathname === '/api/logout') {
    return redirect('/', https, clearCookieHeader(https), true);
  }

  if (method === 'POST' && (pathname === '/login' || pathname === '/api/login')) {
    const next = safeNext(readField(input.body, 'next') || '/');
    if (!passwordsMatch(readField(input.body, 'password'))) return redirect(`${next}?error=1`, https, null, true);
    return redirect(next, https, cookieHeader(createSession(), https), true);
  }

  if (method === 'POST') return text(405, 'Method not allowed\n', true);

  const authed = verifySession(readCookie(headerValue(input.headers, 'cookie'), COOKIE_NAME));
  if (!authed) {
    if (isAssetPath(pathname)) return text(401, 'Unauthorized\n', true);
    return gateResponse(gateTarget(pathname), url.showError);
  }

  if (pathname === '/login' || pathname === '/api/login') return redirect('/', https, null, true);

  const file = resolveFile(root, pathname);
  if (!file) return text(404, 'Not found\n', true);
  return serveFile(file, { isPublic: false, gated: true });
}

function collectBody(req) {
  if (req.body != null && req.body !== '') return Promise.resolve(req.body);
  if (req.method === 'GET' || req.method === 'HEAD' || typeof req.on !== 'function') return Promise.resolve('');
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 32768) {
        reject(Object.assign(new Error('body too large'), { status: 413 }));
        req.destroy?.();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function send(res, method, result) {
  const body = Buffer.isBuffer(result.body) ? result.body : Buffer.from(String(result.body || ''));
  const headers = { ...result.headers, 'Content-Length': String(body.length) };
  res.statusCode = result.status;
  for (const [key, value] of Object.entries(headers)) {
    if (value != null) res.setHeader(key, value);
  }
  if (method === 'HEAD') res.end();
  else res.end(body);
}

function handleNode(req, res) {
  const method = req.method || 'GET';
  return collectBody(req)
    .then((body) => handle({ method, url: req.url, headers: req.headers || {}, body }))
    .then((result) => send(res, method, result))
    .catch((err) => {
      console.error('gate', err && err.message);
      const status = err && err.status === 413 ? 413 : 500;
      const message = status === 413 ? 'Payload too large\n' : 'Something went wrong\n';
      send(res, method, text(status, message, gateEnabled()));
    });
}

module.exports = { handle, handleNode, resolveFile, safeNext, defaultRoot };
