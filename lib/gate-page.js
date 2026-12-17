'use strict';

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function gatePage({ nextPath, showError }) {
  const next = escapeHtml(nextPath);
  const error = showError
    ? '<p class="error" role="alert">Incorrect password.</p>'
    : '<p class="error" aria-hidden="true"></p>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<meta name="theme-color" content="#1A1714">
<title>Neman Capital</title>
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" href="/favicon.png">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:wght@300&family=Karla:wght@300;400&display=swap" rel="stylesheet">
<style>
  *, *::before, *::after { margin: 0; padding: 0; box-sizing: border-box; }
  :root { color-scheme: dark; }
  html, body { min-height: 100%; }
  body {
    font-family: 'Karla', 'Helvetica Neue', sans-serif;
    color: #fff;
    background: #0f0e0c;
    -webkit-font-smoothing: antialiased;
  }
  .bg, .glow, .grain { position: fixed; inset: 0; }
  .bg { background: linear-gradient(135deg, #2A2622 0%, #1A1714 40%, #0f0e0c 100%); }
  .glow {
    background: radial-gradient(ellipse at 80% 90%, rgba(196, 162, 101, 0.10) 0%, transparent 68%);
    pointer-events: none;
  }
  .grain {
    opacity: 0.04;
    pointer-events: none;
    background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 256 256' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='noise'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='4' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23noise)'/%3E%3C/svg%3E");
  }
  main {
    position: relative;
    z-index: 1;
    min-height: 100vh;
    min-height: 100dvh;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 48px 24px;
  }
  .wordmark {
    font-family: 'Cormorant Garamond', Georgia, serif;
    font-weight: 300;
    font-size: clamp(1.05rem, 4.6vw, 1.45rem);
    letter-spacing: 0.25em;
    text-transform: uppercase;
    color: #fff;
    padding-left: 0.25em;
    line-height: 1;
  }
  .eyebrow {
    margin-top: 18px;
    font-size: 0.65rem;
    font-weight: 400;
    letter-spacing: 0.3em;
    text-transform: uppercase;
    color: #B8A07A;
    padding-left: 0.3em;
  }
  .rule {
    width: 36px;
    height: 1px;
    margin: 28px 0 26px;
    background: rgba(184, 160, 122, 0.7);
  }
  form { width: min(100%, 280px); }
  label.sr {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }
  input {
    width: 100%;
    background: transparent;
    border: none;
    border-bottom: 1px solid rgba(184, 160, 122, 0.45);
    color: #fff;
    font-family: inherit;
    font-weight: 300;
    font-size: 16px;
    letter-spacing: 0.14em;
    text-align: center;
    padding: 12px 0 10px;
    outline: none;
    border-radius: 0;
    caret-color: #C4A265;
  }
  input::placeholder { color: rgba(255, 255, 255, 0.32); letter-spacing: 0.18em; }
  input:focus { border-bottom-color: #C4A265; }
  input:-webkit-autofill {
    -webkit-text-fill-color: #fff;
    caret-color: #fff;
    transition: background-color 9999s ease-out;
  }
  .error {
    min-height: 1.1em;
    margin: 14px 0 4px;
    text-align: center;
    font-size: 0.75rem;
    font-weight: 300;
    letter-spacing: 0.04em;
    color: #E0B4A0;
  }
  button {
    display: block;
    width: 100%;
    margin-top: 8px;
    background: transparent;
    color: #C4A265;
    border: 1px solid rgba(196, 162, 101, 0.55);
    font-family: inherit;
    font-size: 0.68rem;
    font-weight: 400;
    letter-spacing: 0.22em;
    text-transform: uppercase;
    padding: 14px 16px;
    cursor: pointer;
    transition: background 0.35s, color 0.35s, border-color 0.35s;
  }
  button:focus-visible { outline: 1px solid #C4A265; outline-offset: 3px; }
  @media (hover: hover) {
    button:hover { background: #C4A265; border-color: #C4A265; color: #1A1714; }
  }
  button:active { background: #B8A07A; border-color: #B8A07A; color: #1A1714; }
  @media (max-width: 480px) {
    main { padding: 32px 22px; }
    .wordmark { font-size: 1.05rem; }
  }
</style>
</head>
<body>
  <div class="bg"></div>
  <div class="glow"></div>
  <div class="grain" aria-hidden="true"></div>
  <main>
    <h1 class="wordmark">Neman Capital</h1>
    <p class="eyebrow">Private Access</p>
    <div class="rule" aria-hidden="true"></div>
    <form method="post" action="/api/login" autocomplete="on">
      <label class="sr" for="password">Password</label>
      <input id="password" name="password" type="password" placeholder="Password" autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false" required autofocus>
      <input type="hidden" name="next" value="${next}">
      ${error}
      <button type="submit">Enter</button>
    </form>
  </main>
</body>
</html>
`;
}

module.exports = { gatePage };
