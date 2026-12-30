'use strict';

// Safe by default: the password gate stays on unless SITE_GATE_ENABLED is
// exactly the string "false". Unset, empty, "true", and any other value keep
// the gate on. Change the variable in Vercel, then redeploy.
function gateEnabled() {
  const value = process.env.SITE_GATE_ENABLED;
  if (typeof value !== 'string') return true;
  return value.trim() !== 'false';
}

function robotsTxt(gated) {
  if (gated) return 'User-agent: *\nDisallow: /\n';
  return 'User-agent: *\nAllow: /\n\nSitemap: https://www.nemancap.com/sitemap.xml\n';
}

module.exports = { gateEnabled, robotsTxt };
