import { setupProblem, json, passwordMatches, sessionCookie } from '../_auth.js';

const WINDOW = 15 * 60, PER_IP = 10, TOTAL = 200;

// One IPv6 customer usually controls a whole /64, so count that as one address.
function client(request) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (!ip.includes(':')) return ip;
  const [head, tail] = ip.split('::');
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const full = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  return full.slice(0, 4).join(':') + '::/64';
}

export async function onRequestPost({ request, env }) {
  const problem = setupProblem(env);
  if (problem) return json({ error: problem }, 503);
  let password;
  try { ({ password } = await request.json()); } catch {}
  if (typeof password !== 'string' || password.length > 1000) return json({ error: 'bad-request' }, 400);

  // Record the attempt before checking it, so parallel guesses can't slip past the limit.
  const now = Math.floor(Date.now() / 1000), ip = client(request);
  const [, , counts] = await env.DB.batch([
    env.DB.prepare('DELETE FROM login_attempts WHERE at < ?').bind(now - WINDOW),
    env.DB.prepare('INSERT INTO login_attempts (ip, at) VALUES (?, ?)').bind(ip, now),
    env.DB.prepare('SELECT COUNT(*) AS total, SUM(ip = ?) AS mine FROM login_attempts').bind(ip),
  ]);
  const { total, mine } = counts.results[0];
  if (mine > PER_IP || total > TOTAL) return json({ error: 'too-many' }, 429, { 'Retry-After': String(WINDOW) });

  if (!await passwordMatches(password, env)) return json({ error: 'wrong-password' }, 401);
  await env.DB.prepare('DELETE FROM login_attempts WHERE ip = ?').bind(ip).run();
  return json({ ok: true }, 200, { 'Set-Cookie': await sessionCookie(env) });
}
