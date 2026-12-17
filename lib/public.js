'use strict';

// Files a visitor may fetch before signing in. Everything else is served
// only by the gate function, after a valid session cookie.
const PUBLIC_FILES = Object.freeze([
  'favicon.ico',
  'favicon.png',
  'apple-touch-icon.png',
  'robots.txt',
]);

function isPublicPath(pathname) {
  return PUBLIC_FILES.some((name) => pathname === `/${name}`);
}

module.exports = { PUBLIC_FILES, isPublicPath };
