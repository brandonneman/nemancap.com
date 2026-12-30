'use strict';

const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { describe, test, beforeEach, afterEach } = require('node:test');
const { handle, safeNext } = require('../lib/handle');
const { passwordsMatch, createSession, verifySession, COOKIE_NAME } = require('../lib/auth');
const { PUBLIC_FILES } = require('../lib/public');
const { gateEnabled } = require('../lib/toggle');
const { build, OUT, STATIC, FUNC, listFiles } = require('../scripts/build-output');

const ROOT = path.join(__dirname, '..');
const PASSWORD = 'gate-test-password';
const LOGO = '/logos/spacex.png';
const PHOTO = '/images/brandon-neman.jpg';

function call(overrides) {
  return handle({
    method: 'GET',
    url: '/',
    headers: {},
    body: '',
    root: ROOT,
    ...overrides,
  });
}

function text(result) {
  return result.body.toString('utf8');
}

function cookieOf(result) {
  return result.headers['Set-Cookie'] || '';
}

function sessionFrom(result) {
  const match = cookieOf(result).match(new RegExp(`${COOKIE_NAME}=([^;]+)`));
  return match ? match[1] : '';
}

describe('password and session', () => {
  const previous = { SITE_PASSWORD: process.env.SITE_PASSWORD, AUTH_SECRET: process.env.AUTH_SECRET };

  beforeEach(() => {
    process.env.SITE_PASSWORD = PASSWORD;
    delete process.env.AUTH_SECRET;
  });

  afterEach(() => {
    if (previous.SITE_PASSWORD === undefined) delete process.env.SITE_PASSWORD;
    else process.env.SITE_PASSWORD = previous.SITE_PASSWORD;
    if (previous.AUTH_SECRET === undefined) delete process.env.AUTH_SECRET;
    else process.env.AUTH_SECRET = previous.AUTH_SECRET;
  });

  test('compares the password in constant time for any length', () => {
    assert.equal(passwordsMatch(PASSWORD), true);
    assert.equal(passwordsMatch('no'), false);
    assert.equal(passwordsMatch(''), false);
    assert.equal(passwordsMatch(PASSWORD + 'x'), false);
    assert.equal(passwordsMatch('x'.repeat(500)), false);
    assert.equal(passwordsMatch(undefined), false);
    assert.equal(passwordsMatch(1), false);
  });

  test('rejects sign-in when SITE_PASSWORD is unset', () => {
    delete process.env.SITE_PASSWORD;
    assert.equal(passwordsMatch(PASSWORD), false);
    assert.equal(passwordsMatch(''), false);
  });

  test('session cookie survives a round trip and dies when the password or secret changes', () => {
    const token = createSession(1_700_000_000_000);
    assert.equal(verifySession(token, 1_700_000_000_000 + 1000), true);
    assert.equal(verifySession(token, 1_700_000_000_000 + (8 * 24 * 60 * 60 * 1000)), false);
    assert.equal(verifySession(`${token}00`, 1_700_000_000_000 + 1000), false);
    assert.equal(verifySession('not-a-token', 1_700_000_000_000), false);

    const [exp, fp, sig] = token.split('.');
    const flipped = `${exp}.${fp}.${sig.slice(0, -1)}${sig.endsWith('a') ? 'b' : 'a'}`;
    assert.equal(verifySession(flipped, 1_700_000_000_000 + 1000), false);

    process.env.SITE_PASSWORD = 'different-password';
    assert.equal(verifySession(token, 1_700_000_000_000 + 1000), false);

    process.env.SITE_PASSWORD = PASSWORD;
    process.env.AUTH_SECRET = 'a-separate-signing-secret-with-enough-length';
    assert.equal(verifySession(token, 1_700_000_000_000 + 1000), false);
    const resigned = createSession(1_700_000_000_000);
    assert.equal(verifySession(resigned, 1_700_000_000_000 + 1000), true);
  });
});

describe('gate', () => {
  beforeEach(() => {
    process.env.SITE_PASSWORD = PASSWORD;
    delete process.env.AUTH_SECRET;
    delete process.env.SITE_GATE_ENABLED;
  });

  test('blocks pages and assets before sign-in', () => {
    const home = call({ url: '/' });
    const index = call({ url: '/index.html' });
    const news = call({ url: '/news.html' });
    const logo = call({ url: LOGO });
    const missingLogo = call({ url: '/logos/does-not-exist.png' });
    const photo = call({ url: PHOTO });
    const og = call({ url: '/og-image.png' });

    for (const page of [home, index, news]) {
      assert.equal(page.status, 401);
      assert.match(page.headers['Content-Type'], /text\/html/);
      assert.equal(page.headers['X-Robots-Tag'], 'noindex, nofollow');
      assert.equal(page.headers['Cache-Control'], 'private, no-store');
      const body = text(page);
      assert.match(body, /Neman Capital/);
      assert.match(body, /Private Access/);
      assert.match(body, /Cormorant Garamond/);
      assert.match(body, /#C4A265/);
      assert.match(body, /#2A2622/);
      assert.doesNotMatch(body, /Sweetgreen/);
      assert.doesNotMatch(body, /Mach Industries/);
    }

    assert.match(text(index), /name="next" value="\/index\.html"/);
    assert.match(text(news), /name="next" value="\/news\.html"/);
    assert.match(text(home), /action="\/login"/);
    assert.doesNotMatch(text(home), /action="\/api\/login"/);

    for (const asset of [logo, missingLogo, photo, og]) {
      assert.equal(asset.status, 401);
      assert.equal(text(asset), 'Unauthorized\n');
      assert.equal(asset.headers['Content-Type'], 'text/plain; charset=utf-8');
      assert.notEqual(asset.body[0], 0x89);
      assert.notEqual(asset.body[0], 0xff);
    }
    assert.deepEqual(logo.body, missingLogo.body);

    const head = call({ method: 'HEAD', url: '/index.html' });
    assert.equal(head.status, 401);
    assert.match(text(head), /Private Access/);
  });

  test('serves only the favicon and robots file before sign-in', () => {
    const robots = call({ url: '/robots.txt' });
    assert.equal(robots.status, 200);
    assert.match(text(robots), /Disallow:\s*\//);
    assert.equal(robots.headers['X-Robots-Tag'], 'noindex, nofollow');

    const sitemap = call({ url: '/sitemap.xml' });
    assert.equal(sitemap.status, 401);
    assert.equal(text(sitemap), 'Unauthorized\n');

    const icon = call({ url: '/favicon.ico' });
    assert.equal(icon.status, 200);
    assert.equal(icon.headers['Content-Type'], 'image/x-icon');
    assert.ok(icon.body.equals(fs.readFileSync(path.join(ROOT, 'favicon.ico'))));
  });

  test('wrong password does not reveal the site or echo the attempt', () => {
    const attempt = '<script>alert(1)</script>';
    const posted = call({
      method: 'POST',
      url: '/api/login',
      body: `password=${encodeURIComponent(attempt)}&next=/news.html`,
    });
    assert.equal(posted.status, 303);
    assert.equal(posted.headers.Location, '/news.html?error=1');
    assert.equal(posted.headers['Set-Cookie'], undefined);
    assert.doesNotMatch(text(posted), /Sweetgreen/);
    assert.doesNotMatch(text(posted), /script/);

    const shown = call({ url: posted.headers.Location });
    assert.equal(shown.status, 401);
    assert.match(text(shown), /Incorrect password\./);
    assert.doesNotMatch(text(shown), /Sweetgreen/);
    assert.doesNotMatch(text(shown), /<script>alert/);
  });

  test('right password sets a signed cookie and then serves the real site', () => {
    const posted = call({
      method: 'POST',
      url: '/api/login',
      headers: { 'x-forwarded-proto': 'https' },
      body: `password=${encodeURIComponent(PASSWORD)}&next=/news.html`,
    });
    assert.equal(posted.status, 303);
    assert.equal(posted.headers.Location, '/news.html');
    const cookie = cookieOf(posted);
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Lax/);
    assert.match(cookie, /Secure/);
    assert.match(cookie, /Path=\//);
    assert.doesNotMatch(cookie, new RegExp(PASSWORD));

    const insecure = call({
      method: 'POST',
      url: '/api/login',
      body: `password=${encodeURIComponent(PASSWORD)}&next=/`,
    });
    assert.doesNotMatch(cookieOf(insecure), /Secure/);

    const headers = { cookie: `${COOKIE_NAME}=${sessionFrom(posted)}` };
    const news = call({ url: '/news.html', headers });
    assert.equal(news.status, 200);
    assert.match(news.headers['Content-Type'], /text\/html/);
    assert.match(text(news), /Mach Industries/);
    assert.match(text(news), /Sign out/);
    assert.equal(news.headers['Cache-Control'], 'private, no-store');
    assert.equal(news.headers['X-Robots-Tag'], 'noindex, nofollow');

    const home = call({ url: '/', headers });
    assert.equal(home.status, 200);
    assert.match(text(home), /Sweetgreen/);
    assert.match(text(home), /MOE/);
    assert.match(text(home), /Sable AI/);
    assert.match(text(home), /Erebor/);
    assert.match(text(home), /Sign out/);
    assert.match(text(home), /name="robots" content="noindex, nofollow"/);
    assert.match(text(home), /Family office and investment platform/);
    assert.match(text(home), /application\/ld\+json/);

    const index = call({ url: '/index.html', headers });
    assert.equal(index.status, 200);
    assert.match(text(index), /Sign out/);
    assert.match(text(index), /Beverly Hills/);

    const sitemap = call({ url: '/sitemap.xml', headers });
    assert.equal(sitemap.status, 200);
    assert.match(sitemap.headers['Content-Type'], /xml/);
    assert.ok(sitemap.body.equals(fs.readFileSync(path.join(ROOT, 'sitemap.xml'))));

    const logo = call({ url: LOGO, headers });
    assert.equal(logo.status, 200);
    assert.equal(logo.headers['Content-Type'], 'image/png');
    assert.ok(logo.body.equals(fs.readFileSync(path.join(ROOT, 'logos/spacex.png'))));

    const photo = call({ url: PHOTO, headers });
    assert.equal(photo.status, 200);
    assert.equal(photo.headers['Content-Type'], 'image/jpeg');
    assert.ok(photo.body.equals(fs.readFileSync(path.join(ROOT, PHOTO.slice(1)))));

    const svg = call({ url: '/logos/openai.svg', headers });
    assert.equal(svg.status, 200);
    assert.equal(svg.headers['Content-Type'], 'image/svg+xml');
    assert.match(svg.headers['Content-Security-Policy'], /sandbox/);
  });

  test('accepts the password on /login and on /api/login', () => {
    assert.equal(safeNext('/login'), '/');
    assert.equal(safeNext('/api/login'), '/');

    const gate = call({ url: '/login' });
    assert.equal(gate.status, 401);
    assert.match(text(gate), /action="\/login"/);
    assert.match(text(gate), /name="next" value="\/"/);
    assert.doesNotMatch(text(gate), /Sweetgreen/);

    for (const url of ['/login', '/api/login', '/api/gate?__path=login', '/api/gate?__path=api/login']) {
      const posted = call({
        method: 'POST',
        url,
        headers: { 'x-forwarded-proto': 'https' },
        body: `password=${encodeURIComponent(PASSWORD)}&next=/`,
      });
      assert.equal(posted.status, 303, url);
      assert.equal(posted.headers.Location, '/', url);
      assert.match(cookieOf(posted), /HttpOnly/, url);
      assert.match(cookieOf(posted), /Secure/, url);
    }

    const wrong = call({
      method: 'POST',
      url: '/login',
      body: 'password=nope&next=/login',
    });
    assert.equal(wrong.status, 303);
    assert.equal(wrong.headers.Location, '/?error=1');
    assert.equal(wrong.headers['Set-Cookie'], undefined);

    const signedIn = call({
      method: 'POST',
      url: '/login',
      body: `password=${encodeURIComponent(PASSWORD)}&next=/`,
    });
    const headers = { cookie: `${COOKIE_NAME}=${sessionFrom(signedIn)}` };
    for (const url of ['/login', '/api/login']) {
      const again = call({ url, headers });
      assert.equal(again.status, 303, url);
      assert.equal(again.headers.Location, '/', url);
    }
  });

  test('rewritten Vercel paths use __path and still require the cookie', () => {
    const blocked = call({ url: '/api/gate?__path=logos/spacex.png' });
    assert.equal(blocked.status, 401);
    assert.equal(text(blocked), 'Unauthorized\n');

    const posted = call({
      method: 'POST',
      url: '/api/gate?__path=api/login',
      body: { password: PASSWORD, next: '/' },
    });
    assert.equal(posted.status, 303);
    const headers = { cookie: `${COOKIE_NAME}=${sessionFrom(posted)}` };
    const logo = call({ url: '/api/gate?__path=logos/spacex.png', headers });
    assert.equal(logo.status, 200);
    assert.ok(logo.body.equals(fs.readFileSync(path.join(ROOT, 'logos/spacex.png'))));
  });

  test('rejects traversal, open redirects, and a tampered cookie', () => {
    const posted = call({
      method: 'POST',
      url: '/api/login',
      body: `password=${encodeURIComponent(PASSWORD)}&next=https://evil.example/phish`,
    });
    assert.equal(posted.headers.Location, '/');

    const slash = call({
      method: 'POST',
      url: '/api/login',
      body: `password=${encodeURIComponent(PASSWORD)}&next=//evil.example`,
    });
    assert.equal(slash.headers.Location, '/');

    const headers = { cookie: `${COOKIE_NAME}=${sessionFrom(posted)}` };
    for (const url of ['/images/../index.html', '/logos/%2e%2e/index.html', '/site/index.html', '/api/gate.js']) {
      const result = call({ url, headers });
      assert.notEqual(result.status, 200, url);
      assert.doesNotMatch(text(result), /Sweetgreen/);
    }

    const forged = call({ url: '/', headers: { cookie: `${COOKIE_NAME}=forged.token.value` } });
    assert.equal(forged.status, 401);
    assert.doesNotMatch(text(forged), /Sweetgreen/);
  });

  test('sign-out clears the cookie', () => {
    const posted = call({
      method: 'POST',
      url: '/api/login',
      headers: { 'x-forwarded-proto': 'https' },
      body: `password=${encodeURIComponent(PASSWORD)}&next=/`,
    });
    const headers = { cookie: `${COOKIE_NAME}=${sessionFrom(posted)}`, 'x-forwarded-proto': 'https' };
    const out = call({ url: '/logout', headers });
    assert.equal(out.status, 303);
    assert.equal(out.headers.Location, '/');
    assert.match(cookieOf(out), /Max-Age=0/);
    assert.match(cookieOf(out), /Secure/);

    const after = call({ url: LOGO, headers: { cookie: cookieOf(out) } });
    assert.equal(after.status, 401);
  });
});

describe('gate switch', () => {
  const previous = {
    SITE_PASSWORD: process.env.SITE_PASSWORD,
    AUTH_SECRET: process.env.AUTH_SECRET,
    SITE_GATE_ENABLED: process.env.SITE_GATE_ENABLED,
  };

  beforeEach(() => {
    process.env.SITE_PASSWORD = PASSWORD;
    delete process.env.AUTH_SECRET;
  });

  afterEach(() => {
    if (previous.SITE_PASSWORD === undefined) delete process.env.SITE_PASSWORD;
    else process.env.SITE_PASSWORD = previous.SITE_PASSWORD;
    if (previous.AUTH_SECRET === undefined) delete process.env.AUTH_SECRET;
    else process.env.AUTH_SECRET = previous.AUTH_SECRET;
    if (previous.SITE_GATE_ENABLED === undefined) delete process.env.SITE_GATE_ENABLED;
    else process.env.SITE_GATE_ENABLED = previous.SITE_GATE_ENABLED;
  });

  test('stays on unless SITE_GATE_ENABLED is exactly false', () => {
    delete process.env.SITE_GATE_ENABLED;
    assert.equal(gateEnabled(), true);
    process.env.SITE_GATE_ENABLED = 'true';
    assert.equal(gateEnabled(), true);
    process.env.SITE_GATE_ENABLED = 'False';
    assert.equal(gateEnabled(), true);
    process.env.SITE_GATE_ENABLED = '';
    assert.equal(gateEnabled(), true);
    process.env.SITE_GATE_ENABLED = 'false';
    assert.equal(gateEnabled(), false);
    process.env.SITE_GATE_ENABLED = ' false ';
    assert.equal(gateEnabled(), false);
  });

  test('serves the public site with indexing allowed when the gate is off', () => {
    process.env.SITE_GATE_ENABLED = 'false';

    const home = call({ url: '/' });
    assert.equal(home.status, 200);
    assert.match(text(home), /Sweetgreen/);
    assert.match(text(home), /MOE/);
    assert.match(text(home), /Sable AI/);
    assert.match(text(home), /Erebor/);
    assert.doesNotMatch(text(home), /Private Access/);
    assert.doesNotMatch(text(home), /Sign out/);
    assert.doesNotMatch(text(home), /noindex/);
    assert.equal(home.headers['X-Robots-Tag'], undefined);
    assert.ok(home.body.equals(fs.readFileSync(path.join(ROOT, 'index.html'))));

    const news = call({ url: '/news.html' });
    assert.equal(news.status, 200);
    assert.match(text(news), /Mach Industries/);
    assert.doesNotMatch(text(news), /Sign out/);
    assert.equal(news.headers['X-Robots-Tag'], undefined);

    const logo = call({ url: LOGO });
    assert.equal(logo.status, 200);
    assert.ok(logo.body.equals(fs.readFileSync(path.join(ROOT, 'logos/spacex.png'))));

    const photo = call({ url: PHOTO });
    assert.equal(photo.status, 200);
    assert.ok(photo.body.equals(fs.readFileSync(path.join(ROOT, PHOTO.slice(1)))));

    const robots = call({ url: '/robots.txt' });
    assert.equal(robots.status, 200);
    assert.match(text(robots), /Allow:\s*\//);
    assert.match(text(robots), /Sitemap: https:\/\/www\.nemancap\.com\/sitemap\.xml/);
    assert.equal(robots.headers['X-Robots-Tag'], undefined);

    const sitemap = call({ url: '/sitemap.xml' });
    assert.equal(sitemap.status, 200);
    assert.ok(sitemap.body.equals(fs.readFileSync(path.join(ROOT, 'sitemap.xml'))));
  });
});

describe('deployment output', () => {
  beforeEach(() => {
    process.env.SITE_PASSWORD = PASSWORD;
    delete process.env.AUTH_SECRET;
    delete process.env.SITE_GATE_ENABLED;
  });

  test('publishes icons only, and the function still gates the site', () => {
    build();
    const routes = JSON.parse(fs.readFileSync(path.join(OUT, 'config.json'), 'utf8')).routes;
    const filesystemAt = routes.findIndex((route) => route.handle === 'filesystem');
    assert.ok(filesystemAt > 0);
    assert.deepEqual(
      routes.slice(0, filesystemAt).filter((route) => route.dest),
      [
        { src: '^/api/login$', dest: '/api/gate?__path=api/login' },
        { src: '^/api/logout$', dest: '/api/gate?__path=api/logout' },
      ],
    );
    assert.deepEqual(listFiles(STATIC), [...PUBLIC_FILES].sort());
    for (const leaked of ['index.html', 'news.html', 'images', 'logos', 'og-image.png', 'og-image.jpg', 'robots.txt', 'sitemap.xml']) {
      assert.equal(fs.existsSync(path.join(STATIC, leaked)), false, leaked);
    }
    assert.equal(fs.existsSync(path.join(FUNC, 'site', 'index.html')), true);
    assert.equal(fs.existsSync(path.join(FUNC, 'site', 'sitemap.xml')), true);
    assert.equal(fs.existsSync(path.join(FUNC, 'site', 'logos', 'moe.svg')), true);
    assert.equal(fs.existsSync(path.join(FUNC, 'site', 'logos', 'sable-ai.svg')), true);
    assert.equal(fs.existsSync(path.join(FUNC, 'site', 'logos', 'erebor.svg')), true);
    assert.equal(fs.existsSync(path.join(FUNC, 'site', 'logos', 'spacex.png')), true);

    delete require.cache[require.resolve(path.join(FUNC, 'index.js'))];
    const handler = require(path.join(FUNC, 'index.js'));

    function invoke(req) {
      return new Promise((resolve) => {
        const headers = {};
        const chunks = [];
        const res = {
          statusCode: 0,
          setHeader(key, value) { headers[key] = value; },
          end(body) {
            if (body) chunks.push(Buffer.isBuffer(body) ? body : Buffer.from(body));
            resolve({ status: res.statusCode, headers, body: Buffer.concat(chunks) });
          },
        };
        handler(req, res);
      });
    }

    return invoke({ method: 'GET', url: '/api/gate?__path=index.html', headers: {} }).then(async (blocked) => {
      assert.equal(blocked.status, 401);
      assert.doesNotMatch(blocked.body.toString('utf8'), /Sweetgreen/);

      const asset = await invoke({ method: 'GET', url: '/api/gate?__path=logos/spacex.png', headers: {} });
      assert.equal(asset.status, 401);
      assert.equal(asset.body.toString('utf8'), 'Unauthorized\n');

      const login = await invoke({
        method: 'POST',
        url: '/api/gate?__path=api/login',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-forwarded-proto': 'https' },
        body: { password: PASSWORD, next: '/' },
      });
      assert.equal(login.status, 303);
      assert.match(login.headers['Set-Cookie'], /HttpOnly/);
      assert.match(login.headers['Set-Cookie'], /Secure/);
      const token = login.headers['Set-Cookie'].match(new RegExp(`${COOKIE_NAME}=([^;]+)`))[1];

      const home = await invoke({
        method: 'GET',
        url: '/api/gate?__path=',
        headers: { cookie: `${COOKIE_NAME}=${token}` },
      });
      assert.equal(home.status, 200);
      assert.match(home.body.toString('utf8'), /Sweetgreen/);
      assert.match(home.body.toString('utf8'), /MOE/);
      assert.match(home.body.toString('utf8'), /Sign out/);

      const logo = await invoke({
        method: 'GET',
        url: '/api/gate?__path=logos/spacex.png',
        headers: { cookie: `${COOKIE_NAME}=${token}` },
      });
      assert.equal(logo.status, 200);
      assert.ok(logo.body.equals(fs.readFileSync(path.join(ROOT, 'logos/spacex.png'))));
    });
  });
});

describe('source', () => {
  test('does not hardcode the visitor password', () => {
    const files = [
      'lib/auth.js', 'lib/handle.js', 'lib/gate-page.js', 'lib/toggle.js', 'api/gate.js',
      'vercel.json', 'index.html', 'news.html', '.env.example',
    ];
    for (const file of files) {
      const source = fs.readFileSync(path.join(ROOT, file), 'utf8');
      assert.doesNotMatch(source, /SITE_PASSWORD\s*=\s*['"][^'"]+['"]/);
      assert.equal(source.includes(PASSWORD), false, file);
    }
  });

  test('keeps the gate out of the pages Claude edits', () => {
    for (const file of ['index.html', 'news.html']) {
      const source = fs.readFileSync(path.join(ROOT, file), 'utf8');
      assert.doesNotMatch(source, /Private Access/);
      assert.doesNotMatch(source, /href="\/logout"/);
      assert.doesNotMatch(source, /name="robots"/);
    }
    const index = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    assert.match(index, /MOE/);
    assert.match(index, /Sable AI/);
    assert.match(index, /Erebor/);
    assert.match(index, /application\/ld\+json/);
  });
});
