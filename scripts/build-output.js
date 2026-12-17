'use strict';

const fs = require('fs');
const path = require('path');
const { PUBLIC_FILES } = require('../lib/public');

const ROOT = path.join(__dirname, '..');
const OUT = path.join(ROOT, '.vercel', 'output');
const FUNC = path.join(OUT, 'functions', 'api', 'gate.func');
const STATIC = path.join(OUT, 'static');

const SITE_FILES = [
  'index.html',
  'news.html',
  'og-image.png',
  'og-image.jpg',
  'og-image-v2.jpg',
  ...PUBLIC_FILES,
];

const LIB_FILES = ['auth.js', 'gate-page.js', 'handle.js', 'public.js'];

function build() {
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(path.join(FUNC, 'lib'), { recursive: true });
  fs.mkdirSync(path.join(FUNC, 'site'), { recursive: true });
  fs.mkdirSync(STATIC, { recursive: true });

  for (const name of LIB_FILES) {
    fs.copyFileSync(path.join(ROOT, 'lib', name), path.join(FUNC, 'lib', name));
  }

  const entry = fs.readFileSync(path.join(ROOT, 'api', 'gate.js'), 'utf8')
    .replace("require('../lib/handle')", "require('./lib/handle')");
  fs.writeFileSync(path.join(FUNC, 'index.js'), entry);

  for (const name of SITE_FILES) {
    const src = path.join(ROOT, name);
    if (!fs.existsSync(src)) throw new Error(`Missing site file: ${name}`);
    fs.copyFileSync(src, path.join(FUNC, 'site', name));
  }
  fs.cpSync(path.join(ROOT, 'images'), path.join(FUNC, 'site', 'images'), { recursive: true });
  fs.cpSync(path.join(ROOT, 'logos'), path.join(FUNC, 'site', 'logos'), { recursive: true });

  for (const name of PUBLIC_FILES) {
    fs.copyFileSync(path.join(ROOT, name), path.join(STATIC, name));
  }

  fs.writeFileSync(path.join(FUNC, '.vc-config.json'), JSON.stringify({
    runtime: 'nodejs22.x',
    handler: 'index.js',
    launcherType: 'Nodejs',
    shouldAddHelpers: true,
  }, null, 2));

  const config = {
    version: 3,
    routes: [
      {
        src: '^/(?:favicon\\.ico|favicon\\.png|apple-touch-icon\\.png|robots\\.txt)$',
        headers: {
          'X-Robots-Tag': 'noindex, nofollow',
          'Cache-Control': 'public, max-age=86400',
        },
        continue: true,
      },
      // /api/* does not fall through after the filesystem handle when
      // functions/api/gate.func exists, so these must be rewritten first.
      { src: '^/api/login$', dest: '/api/gate?__path=api/login' },
      { src: '^/api/logout$', dest: '/api/gate?__path=api/logout' },
      { handle: 'filesystem' },
      { src: '^/$', dest: '/api/gate?__path=' },
      { src: '^/(.+)$', dest: '/api/gate?__path=$1' },
    ],
  };
  fs.writeFileSync(path.join(OUT, 'config.json'), `${JSON.stringify(config, null, 2)}\n`);
  assertStaticIsPublicOnly();
  return OUT;
}

function listFiles(dir) {
  const found = [];
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    if (fs.statSync(full).isDirectory()) found.push(...listFiles(full).map((child) => path.join(name, child)));
    else found.push(name);
  }
  return found.sort();
}

function assertStaticIsPublicOnly() {
  const files = listFiles(STATIC);
  const expected = [...PUBLIC_FILES].sort();
  if (files.join('\n') !== expected.join('\n')) {
    throw new Error(`Static output must be only public icons and robots.txt, found: ${files.join(', ')}`);
  }
}

if (require.main === module) {
  build();
  console.log(`Built Vercel output at ${OUT}`);
}

module.exports = { build, OUT, FUNC, STATIC, listFiles };
