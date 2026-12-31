// Password sign-in with a signed, HttpOnly session cookie. Changing the
// BUDGET_PASSWORD secret signs every device out.
const COOKIE = '__Host-budget';
const DAYS = 30;
const enc = new TextEncoder();

export const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: {
    'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers } });

// Why sign-in can't work yet, or null if the password secret is usable.
export function setupProblem(env) {
  const p = env.BUDGET_PASSWORD;
  if (typeof p === 'string' && p) return p.length >= 12 ? null : 'password-too-short';
  return Object.keys(env).some(k => k !== 'BUDGET_PASSWORD' && /budget|passw/i.test(k)) ? 'password-misnamed' : 'password-missing';
}
export const configured = env => setupProblem(env) === null;

const hmacKey = secret => crypto.subtle.importKey('raw', enc.encode(secret),
  { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g), h => parseInt(h, 16));

export async function passwordMatches(given, env) {
  // Compare MACs under a random key, so timing says nothing about the password.
  const key = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  const mac = await crypto.subtle.sign('HMAC', key, enc.encode(env.BUDGET_PASSWORD));
  return crypto.subtle.verify('HMAC', key, mac, enc.encode(given));
}

export async function sessionCookie(env) {
  const expires = Date.now() + DAYS * 86400e3;
  const sig = hex(await crypto.subtle.sign('HMAC', await hmacKey(env.BUDGET_PASSWORD), enc.encode('session:' + expires)));
  return `${COOKIE}=${expires}.${sig}; Path=/; Max-Age=${DAYS * 86400}; HttpOnly; Secure; SameSite=Strict`;
}

export async function signedIn(request, env) {
  if (!configured(env)) return false;
  const m = (request.headers.get('Cookie') || '').match(/(?:^|;\s*)__Host-budget=(\d{13})\.([0-9a-f]{64})(?:;|$)/);
  if (!m || Number(m[1]) < Date.now()) return false;
  return crypto.subtle.verify('HMAC', await hmacKey(env.BUDGET_PASSWORD), unhex(m[2]), enc.encode('session:' + m[1]));
}
