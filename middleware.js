// Password gate for the whole site (runs on Vercel before any page is served).
// Only SHA-256 hashes are stored here, never the password itself.
// To change the password: put the new hashes in PASS_HASH and TOKEN_HASH (see README).

const PASS_HASH = '0017f1fb105f1e06ba38892a9eebaaf44e497ed444a1ec3d6a2b21409536ae95';
const TOKEN_HASH = '3b914f5084c5e0a5b13b6fcbc1826a6e44951632f30c2b8ca0ba48fd171744be';
const COOKIE = 'octo_auth';
const MAX_AGE = 60 * 60 * 24 * 30; // 30 days

export const config = { matcher: '/:path*' };

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}
const pass = () => new Response(null, { headers: { 'x-middleware-next': '1' } });
const getCookie = (req, name) => {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : '';
};
const safeNext = n => (n && n.startsWith('/') && !n.startsWith('//') ? n : '/');

export default async function middleware(request) {
  const url = new URL(request.url);

  if (url.pathname === '/__login' && request.method === 'POST') {
    const form = await request.formData();
    const pw = String(form.get('password') || '');
    const next = safeNext(String(form.get('next') || '/'));
    if (pw && (await sha256(pw)) === PASS_HASH) {
      const token = await sha256('octo-session:' + pw);
      return new Response(null, {
        status: 303,
        headers: {
          Location: next,
          'Set-Cookie': `${COOKIE}=${token}; Path=/; Max-Age=${MAX_AGE}; HttpOnly; Secure; SameSite=Lax`,
          'Cache-Control': 'no-store'
        }
      });
    }
    return loginPage(next, true);
  }

  if (url.pathname === '/__logout') {
    return new Response(null, { status: 303, headers: { Location: '/', 'Set-Cookie': `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` } });
  }

  const token = getCookie(request, COOKIE);
  if (token && (await sha256(token)) === TOKEN_HASH) return pass();

  return loginPage(url.pathname + url.search, false);
}

function loginPage(next, failed) {
  const esc = s => s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const html = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Private preview · Octopuses – Underwater Wonders</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@400..900&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;font-family:"Inter Tight","Helvetica Neue",Arial,sans-serif;color:#fff;background:radial-gradient(120% 90% at 50% 35%,#0d5a7a 0%,#1b3a8c 42%,#0a1838 100%);-webkit-font-smoothing:antialiased}
.card{width:min(440px,100%);padding:clamp(26px,5vw,44px);border:1px solid #ffffff22;border-radius:14px;background:#0a183866;backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);animation:in .9s cubic-bezier(.16,1,.3,1)}
@keyframes in{from{opacity:0;transform:translateY(20px)}}
svg{width:46px;height:46px;color:#5dcbec;margin-bottom:22px}
small{display:block;font-size:13px;color:#cdd8f0}
h1{font-size:clamp(2.2rem,8vw,3.2rem);font-weight:800;text-transform:uppercase;letter-spacing:-.045em;line-height:.9;margin:10px 0 14px}
h1 span{color:#5dcbec}
p{font-size:15px;color:#dfe8f4;margin-bottom:26px}
label{display:block;font-size:11.5px;color:#cdd8f0;margin-bottom:6px}
input{width:100%;background:none;border:0;border-bottom:1px solid #ffffff44;color:#fff;font:inherit;font-size:1.2rem;padding:8px 0 10px;outline:none;transition:border-color .3s}
input:focus{border-color:#5dcbec}
button{margin-top:26px;width:100%;height:52px;border:0;border-radius:6px;background:#5dcbec;color:#1b3a8c;font:inherit;font-size:13.5px;font-weight:700;letter-spacing:.02em;text-transform:uppercase;cursor:pointer;transition:background .25s}
button:hover{background:#fff}
.err{margin-top:14px;font-size:13px;color:#ef8fae}
</style></head><body>
<form class="card" method="POST" action="/__login">
<svg viewBox="0 0 40 40"><g fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M20 4c-6.5 0-10.5 4.8-10.5 10.6 0 4.2 2 7 4.4 8.8"/><path d="M20 4c6.5 0 10.5 4.8 10.5 10.6 0 4.2-2 7-4.4 8.8"/><path d="M14 23.4c-3 2.8-7 3.6-9.6 2.4"/><path d="M16.4 24.6c-1.2 4.2-4.4 7.8-8 8.6"/><path d="M19.2 25c-.2 4.6 1.4 8.6 5 10.6"/><path d="M22.6 24.6c1.8 3.6 5.2 6 9 6"/><path d="M26 23.4c3 1.6 6.6 1.6 9.2-.4"/></g><circle cx="16" cy="13" r="1.6" fill="currentColor"/><circle cx="24" cy="13" r="1.6" fill="currentColor"/></svg>
<small>Octopuses – Underwater Wonders</small>
<h1>Private <span>preview</span></h1>
<p>This site is still in the works. Enter the password to take a look.</p>
<label for="pw">Password</label>
<input id="pw" name="password" type="password" autocomplete="current-password" autofocus required>
<input type="hidden" name="next" value="${esc(next)}">
<button type="submit">Enter site ↘</button>
${failed ? '<div class="err">That password didn’t work. Try again.</div>' : ''}
</form></body></html>`;
  return new Response(html, {
    status: 401,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' }
  });
}
