import { json, signedIn } from '../_auth.js';

// "expenses" is the older format; the page upgrades it when it loads.
const valid = s => s && typeof s === 'object' && Array.isArray(s.categories) &&
  (['quotes', 'mods', 'payments'].every(k => Array.isArray(s[k])) || Array.isArray(s.expenses));
const guard = async ({ request, env, next }) =>
  await signedIn(request, env) ? next() : json({ error: 'signed-out' }, 401);

async function get({ env }) {
  const row = await env.DB.prepare('SELECT version, data FROM budget_versions ORDER BY version DESC LIMIT 1').first();
  return row ? json({ version: row.version, state: JSON.parse(row.data) })
             : json({ version: 0, state: { name: 'Budget', categories: [], quotes: [], mods: [], payments: [] } });
}

async function put({ request, env }) {
  let body;
  try { body = await request.json(); } catch {}
  if (!body || !Number.isInteger(body.version) || !valid(body.state)) return json({ error: 'bad-request' }, 400);
  // Only inserts if the caller's version is still the newest.
  const r = await env.DB.prepare(`INSERT INTO budget_versions (version, data)
    SELECT ?1 + 1, ?2 WHERE (SELECT COALESCE(MAX(version), 0) FROM budget_versions) = ?1`)
    .bind(body.version, JSON.stringify(body.state)).run();
  return r.meta.changes === 1 ? json({ version: body.version + 1 }) : json({ error: 'conflict' }, 409);
}

export const onRequestGet = [guard, get];
export const onRequestPut = [guard, put];
