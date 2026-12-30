'use strict';

// Files a visitor may fetch before signing in. robots.txt is served by the
// gate so it can follow SITE_GATE_ENABLED. Everything else is served only
// after a valid session cookie, unless the gate is switched off.
const PUBLIC_FILES = Object.freeze([
  'favicon.ico',
  'favicon.png',
  'apple-touch-icon.png',
]);

function isPublicPath(pathname) {
  return PUBLIC_FILES.some((name) => pathname === `/${name}`);
}

module.exports = { PUBLIC_FILES, isPublicPath };
