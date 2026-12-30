'use strict';

const crypto = require('crypto');

const COOKIE_NAME = 'nc_session';
const MAX_AGE_SEC = 7 * 24 * 60 * 60;
const MAX_AGE_MS = MAX_AGE_SEC * 1000;

function signingKey() {
  const secret = process.env.AUTH_SECRET;
  if (typeof secret === 'string' && secret.trim() !== '') return secret;
  const password = typeof process.env.SITE_PASSWORD === 'string' ? process.env.SITE_PASSWORD : '';
  return crypto.createHash('sha256').update(`neman-session-key:${password}`, 'utf8').digest();
}

function hmac(message) {
  return crypto.createHmac('sha256', signingKey()).update(message, 'utf8').digest();
}

// Hash both sides to a fixed length, then compare, so a different length
// cannot skip the check or throw inside timingSafeEqual.
function passwordsMatch(provided) {
  const expected = typeof process.env.SITE_PASSWORD === 'string' ? process.env.SITE_PASSWORD : '';
  const providedOk = typeof provided === 'string' && provided.length > 0 && provided.length <= 256;
  const left = hmac(`password:${providedOk ? provided : '\u0000'}`);
  const right = hmac(`password:${expected.length > 0 ? expected : '\u0000'}`);
  const equal = crypto.timingSafeEqual(left, right);
  return expected.length > 0 && providedOk && equal;
}

function fingerprint() {
  const password = typeof process.env.SITE_PASSWORD === 'string' ? process.env.SITE_PASSWORD : '';
  return hmac(`fingerprint:${password}`).toString('hex');
}

function createSession(now = Date.now()) {
  const exp = String(now + MAX_AGE_MS);
  const fp = fingerprint();
  const payload = `${exp}.${fp}`;
  const sig = hmac(`session:${payload}`).toString('hex');
  return `${payload}.${sig}`;
}

function verifySession(token, now = Date.now()) {
  if (typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [expStr, fp, sig] = parts;
  if (!/^\d{1,16}$/.test(expStr)) return false;
  if (!/^[0-9a-f]{64}$/i.test(fp) || !/^[0-9a-f]{64}$/i.test(sig)) return false;

  const payload = `${expStr}.${fp}`;
  const expectedSig = hmac(`session:${payload}`);
  const givenSig = Buffer.from(sig, 'hex');
  const sigOk = givenSig.length === expectedSig.length && crypto.timingSafeEqual(givenSig, expectedSig);

  const expectedFp = Buffer.from(fingerprint(), 'hex');
  const givenFp = Buffer.from(fp, 'hex');
  const fpOk = givenFp.length === expectedFp.length && crypto.timingSafeEqual(givenFp, expectedFp);

  const exp = Number(expStr);
  const fresh = Number.isFinite(exp) && exp > now && exp <= now + MAX_AGE_MS + 60_000;
  return sigOk && fpOk && fresh;
}

function cookieHeader(token, https) {
  return serializeCookie(`${COOKIE_NAME}=${token}`, MAX_AGE_SEC, https);
}

function clearCookieHeader(https) {
  return serializeCookie(`${COOKIE_NAME}=`, 0, https);
}

function serializeCookie(pair, maxAge, https) {
  const parts = [pair, 'HttpOnly', 'Path=/', `Max-Age=${maxAge}`, 'SameSite=Lax'];
  if (https) parts.push('Secure');
  return parts.join('; ');
}

function readCookie(cookieHeader, name) {
  if (!cookieHeader) return '';
  const source = Array.isArray(cookieHeader) ? cookieHeader.join('; ') : String(cookieHeader);
  for (const part of source.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) return part.slice(idx + 1).trim();
  }
  return '';
}

module.exports = {
  COOKIE_NAME,
  MAX_AGE_SEC,
  passwordsMatch,
  createSession,
  verifySession,
  cookieHeader,
  clearCookieHeader,
  readCookie,
};
