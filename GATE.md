# Password gate

The Vercel deploy of this site can sit behind a password. GitHub Pages is separate and is not changed by this gate.

## Switch the gate on or off

The switch is the Vercel environment variable `SITE_GATE_ENABLED`.

| Value | Result |
| --- | --- |
| unset, empty, `true`, or anything other than `false` | Gate **on**. Visitors need the password. Search engines are asked not to index. |
| `false` | Gate **off**. The site is public. `robots.txt` allows indexing again. |

Safe default: leave `SITE_GATE_ENABLED` unset, or set it to `true`. Only the exact value `false` turns the gate off.

To change it:

1. Open the Vercel project **nemancap** → **Settings** → **Environment Variables**.
2. Add or edit `SITE_GATE_ENABLED` for Production and Preview.
3. Redeploy. Environment variable changes apply only after a new deployment.

`SITE_PASSWORD` is the password visitors type. `AUTH_SECRET` signs the session cookie. Both are already set in Vercel for Production and Preview. Do not commit real values.

## Files to keep

Future homepage edits can stay in `index.html`. Do not put the password form, noindex tag, or Sign out link into `index.html` or `news.html`. The gate adds those only while it is on.

Keep these files:

- `api/gate.js`
- `lib/auth.js`
- `lib/gate-page.js`
- `lib/handle.js`
- `lib/public.js`
- `lib/toggle.js`
- `scripts/build-output.js`
- `package.json`
- `vercel.json`
- `GATE.md`

If a new root page or file is added, also add its name to `ROOT_FILES` in `lib/handle.js` and `SITE_FILES` in `scripts/build-output.js`. New files under `images/` and `logos/` are picked up automatically.

## Local check

```bash
npm test
SITE_PASSWORD=local-only npm run dev
```

Set `SITE_GATE_ENABLED=false` in the shell to preview the public mode locally.
