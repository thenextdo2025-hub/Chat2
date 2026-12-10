// Gate 1 I-CLASS evidence harness, v2 (v2.1, PROPOSED COMPANION to scripts/i-class-harness.mjs; the frozen v1.1.1 package is NOT modified).
// Evidence class I: valid only when run against DEPLOYED Cloudflare Workers/D1/KV. It is a client: it makes HTTPS calls and records them.
// Why v2: the frozen harness never sent the role bearer token that every operator/restore route requires, sent the Access identity only as a header
// (the Access edge reads the CF_Authorization cookie), and could pass its negative checks for the wrong reason (a bare 401). Differences are listed in the manual.
// Secrets: tokens/JWTs are read from environment variables, never printed, and every recorded string is scrubbed of them.
// Usage: node --env-file=<path-to-private-env-file> i-class-harness-v2.mjs <m1|m2|m5|m6|all>
import { createHash } from 'node:crypto';
import { writeFileSync, mkdirSync } from 'node:fs';
process.on('uncaughtException', (e) => { console.error('\nSTOPPED: ' + String(e.message ?? e) + '\nNothing was saved. Fix the setting named above (see the manual, Part F) and run the same command again. Do not guess.'); process.exit(2); });
const HARNESS_VERSION = 'i-class-harness-v2.1-proposed';
const sha = (s) => createHash('sha256').update(s).digest('hex');
const SECRET_KEYS = ['FOUNDER_JWT', 'OPERATOR_A_JWT', 'OPERATOR_B_JWT', 'UNMAPPED_JWT', 'FOUNDER_TOKEN', 'OPERATOR_TOKEN'];
const SECRETS = SECRET_KEYS.map((k) => process.env[k]).filter((v) => v && v.length >= 8);
const redact = (t) => SECRETS.reduce((a, s) => a.split(s).join('[REDACTED]'), String(t)).replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '[REDACTED-JWT]');
const need = (k) => { const v = process.env[k]; if (!v) throw new Error(`missing setting ${k}; I-class evidence cannot be produced without it`); return v.replace(/\/+$/, ''); };

// Who is calling: which Access identity (JWT) and which role token. null = absent.
const PERSONA = {
  FOUNDER: { jwt: 'FOUNDER_JWT', token: 'FOUNDER_TOKEN' },
  OPERATOR_A: { jwt: 'OPERATOR_A_JWT', token: 'OPERATOR_TOKEN' },
  OPERATOR_B: { jwt: 'OPERATOR_B_JWT', token: 'OPERATOR_TOKEN' },
  UNMAPPED: { jwt: 'UNMAPPED_JWT', token: 'OPERATOR_TOKEN' },
  OPERATOR_A_WITH_FOUNDER_TOKEN: { jwt: 'OPERATOR_A_JWT', token: 'FOUNDER_TOKEN' },
  TOKEN_ONLY_NO_ACCESS: { jwt: null, token: 'FOUNDER_TOKEN' },
  ANONYMOUS: { jwt: null, token: null },
};
const steps = []; let n = 0;
const rec = (o) => { const s = { n: ++n, at: new Date().toISOString(), ...o }; steps.push(s); return s; };

// What the harness can and cannot know: it sees only the HTTP response. It does NOT know which infrastructure component produced it.
// It therefore records OBSERVABLE characteristics and an INFERRED classification, and a negative test may ASSERT the characteristics of the expected boundary:
//   expected_layer 'access-edge': status 302 to a *.cloudflareaccess.com host, OR status 401/403 whose body is NOT the Worker's JSON error shape.
//   expected_layer 'worker'     : the Worker's own JSON error shape {error:<string>, message:<string>} (and the status in the expected list).
const isWorkerErrorShape = (j) => !!j && typeof j === 'object' && typeof j.error === 'string' && typeof j.message === 'string';
function classify(status, json, locationHost) {
  if (status >= 300 && status < 400 && locationHost && locationHost.endsWith('.cloudflareaccess.com')) return 'access-edge';
  if (isWorkerErrorShape(json)) return 'worker';
  if ((status === 401 || status === 403) && !json) return 'access-edge';
  return json ? 'worker' : 'unclassified';
}
async function call(section, id, base, method, path, who, body, expect, check, expectedLayer) {
  const p = who ? PERSONA[who] : PERSONA.ANONYMOUS;
  const headers = { 'content-type': 'application/json' };
  const jwt = p.jwt && process.env[p.jwt], tok = p.token && process.env[p.token];
  if (p.jwt && !jwt) throw new Error(`missing setting ${p.jwt}`);
  if (p.token && !tok) throw new Error(`missing setting ${p.token}`);
  if (jwt) { headers.cookie = `CF_Authorization=${jwt}`; headers['cf-access-jwt-assertion'] = jwt; }
  if (tok) headers.authorization = `Bearer ${tok}`;
  let status = 0, text = '', locationHost = null, err = null, ctype = null, server = null;
  try {
    const r = await fetch(base + path, { method, headers, body: body ? JSON.stringify(body) : undefined, redirect: 'manual' });
    status = r.status; text = await r.text(); ctype = r.headers.get('content-type'); server = r.headers.get('server');
    const l = r.headers.get('location'); if (l) { try { locationHost = new URL(l).host; } catch { locationHost = 'unparseable'; } }
  } catch (e) { err = String(e.message ?? e); }
  text = redact(text);
  let json = null; try { json = JSON.parse(text); } catch { /* not json */ }
  const inferred = err ? 'network-error' : classify(status, json, locationHost);
  const expected = expect == null ? '2xx' : [].concat(expect);
  const statusOk = expect == null ? status >= 200 && status < 300 : expected.includes(status);
  const layerOk = expectedLayer ? inferred === expectedLayer : true;
  const extra = statusOk && layerOk && check && !err ? check({ status, json, text }) : null;
  const ok = statusOk && layerOk && !err && (extra === null || extra === true);
  rec({ section, id, method, url_host: new URL(base).host, path, as: who ?? 'ANONYMOUS', status, expected_status: expected,
    expected_refusal_layer: expectedLayer ?? 'not asserted', actual_refusal_layer_inferred: inferred,
    layer_note: 'Inferred from observable response characteristics only; NOT independent proof of which component generated the response.',
    observed: { content_type: ctype, server_header: server, redirect_location_host: locationHost, body_is_json: !!json, body_has_worker_error_shape: isWorkerErrorShape(json), worker_error_code: json && typeof json.error === 'string' ? json.error : null },
    ok, layer_check: expectedLayer ? (layerOk ? 'passed' : `FAILED: expected ${expectedLayer}, observed ${inferred}`) : 'not asserted',
    extra_check: extra === null ? 'none' : extra === true ? 'passed' : `FAILED: ${extra}`, response_sha256: sha(text), response: text.length > 6000 ? text.slice(0, 6000) + '…[truncated]' : text, error: err });
  return { status, ok, json };
}
const note = (section, id, ok, detail) => rec({ section, id, ok, detail });

const section = process.argv[2] ?? 'all', want = (s) => section === 'all' || section === s;
const ENV_LABEL = process.env.ENV_LABEL ?? null;

if (want('m1')) {
  const OP = need('OPERATOR_URL');
  await call('M1', 'M1.01 status before genesis (Worker reachable, identity accepted)', OP, 'GET', '/api/status', 'FOUNDER', undefined, 200);
  await call('M1', 'M1.02 genesis with the WRONG environment confirmation is refused', OP, 'POST', '/api/genesis', 'FOUNDER', { confirm_environment: ENV_LABEL === 'production' ? 'rehearsal' : 'production' }, 409, undefined, 'worker');
  await call('M1', 'M1.03 operator (not Founder) cannot run genesis', OP, 'POST', '/api/genesis', 'OPERATOR_A', { confirm_environment: need('ENV_LABEL') }, 403, undefined, 'worker');
  await call('M1', 'M1.04 genesis with the correct environment', OP, 'POST', '/api/genesis', 'FOUNDER', { confirm_environment: need('ENV_LABEL') }, 200, ({ json }) => json?.ok === true && json.environment === ENV_LABEL ? true : 'genesis did not report ok/environment');
  await call('M1', 'M1.05 a second genesis is refused', OP, 'POST', '/api/genesis', 'FOUNDER', { confirm_environment: need('ENV_LABEL') }, 409, undefined, 'worker');
  await call('M1', 'M1.06 status after genesis: environment equals genesis environment, chains verify', OP, 'GET', '/api/status', 'FOUNDER', undefined, 200, ({ json }) => json?.environment === ENV_LABEL && json?.genesis_environment === ENV_LABEL && json?.chains?.ok === true ? true : 'environment/genesis/chains not as required');
}
if (want('m2')) {
  const OP = need('OPERATOR_URL'), PUB = need('PUBLIC_URL'), BAD = need('MISMATCH_PUBLIC_URL');
  await call('M2', 'M2.01 correctly labelled operator Worker serves', OP, 'GET', '/api/status', 'FOUNDER', undefined, 200, ({ json }) => json?.environment === json?.genesis_environment ? true : 'labels differ');
  await call('M2', 'M2.02 correctly labelled public Worker serves', PUB, 'GET', '/api/offerings', null, undefined, 200);
  await call('M2', 'M2.03 MISLABELLED Worker (ENVIRONMENT differs from the database genesis) refuses with the environment-mismatch error', BAD, 'GET', '/api/offerings', null, undefined, 409, ({ json }) => json?.error === 'environment' && /environment mismatch/.test(json?.message ?? '') ? true : 'refusal was not the environment-mismatch refusal', 'worker');
  await call('M2', 'M2.04 mislabelled Worker also refuses a write attempt', BAD, 'POST', '/api/situations', null, { text: 'should never be stored', email: 'mismatch-probe@example.invalid', consent_service: true }, 409, ({ json }) => json?.error === 'environment' ? true : 'refusal was not the environment-mismatch refusal', 'worker');
}
if (want('m5')) {
  const OP = need('OPERATOR_URL');
  const ids = {}; const emails = {};
  for (const w of ['FOUNDER', 'OPERATOR_A', 'OPERATOR_B']) {
    const r = await call('M5', `M5.0${['FOUNDER', 'OPERATOR_A', 'OPERATOR_B'].indexOf(w) + 1} whoami as ${w} through real Cloudflare Access`, OP, 'GET', '/api/whoami', w, undefined, 200, ({ json }) => json?.via === 'cloudflare-access' && json?.actor?.id ? true : 'not resolved through cloudflare-access');
    ids[w] = r.json?.actor?.id; emails[w] = r.json?.email ? '[present]' : '[missing]';
  }
  note('M5', 'M5.04 three real people resolve to three DISTINCT person ids (the shared operator token no longer makes them one actor)', new Set(Object.values(ids)).size === 3 && !Object.values(ids).includes(undefined), { person_ids: ids, email_present: emails });
  await call('M5', 'M5.05 a real Access login that is NOT in PERSON_MAP is refused by the Worker', OP, 'GET', '/api/whoami', 'UNMAPPED', undefined, 403, ({ json }) => json?.error === 'forbidden' ? true : 'refusal did not come from the Worker identity check', 'worker');
  await call('M5', 'M5.06 an operator identity presenting the FOUNDER token is refused (role/person agreement)', OP, 'GET', '/api/whoami', 'OPERATOR_A_WITH_FOUNDER_TOKEN', undefined, 403, ({ json }) => /authorised as operator/.test(json?.message ?? '') ? true : 'refusal was not role/person disagreement', 'worker');
  await call('M5', 'M5.07 the role token alone, with no Access identity, is refused AT THE ACCESS BOUNDARY (before the application can authenticate the role)', OP, 'GET', '/api/whoami', 'TOKEN_ONLY_NO_ACCESS', undefined, [302, 401, 403], undefined, 'access-edge');
  await call('M5', 'M5.08 no credentials at all is refused AT THE ACCESS BOUNDARY', OP, 'GET', '/api/whoami', 'ANONYMOUS', undefined, [302, 401, 403], undefined, 'access-edge');
  await call('M5', 'M5.09 an operator cannot use a Founder-only action', OP, 'POST', '/api/payments/confirm', 'OPERATOR_A', {}, 403, undefined, 'worker');
}
if (want('m6')) {
  const OP = need('OPERATOR_URL'), R = need('RESTORE_URL'), PUB = need('PUBLIC_URL');
  await call('M6', 'M6.01 restore target reports EMPTY before restore', R, 'GET', '/api/restore/status', 'FOUNDER', undefined, 200, ({ json }) => json?.target_is_empty === true ? true : 'target is not empty; use fresh target resources');
  const seed = await call('M6', 'M6.02 seed one SYNTHETIC case through the public door (writes personal-style content to the real KV vault)', PUB, 'POST', '/api/situations', null, { text: 'I-class test: we forget to follow up after quotes. Synthetic content for restore proof.', email: 'i-class-test@example.invalid', name: 'I-Class Test', consent_service: true }, 200, ({ json }) => json?.case_id ? true : 'no case id returned');
  const ex = await call('M6', 'M6.03 export on the live system (every KV write is read back and hash-verified before success)', OP, 'POST', '/api/export', 'FOUNDER', {}, 200, ({ json }) => json?.prefix && json?.tables && json?.vault?.objects >= 1 ? true : 'export missing prefix/tables/vault objects>=1');
  const prefix = ex.json?.prefix;
  const since = await call('M6', 'M6.04 list erasures since the export (input to restore)', OP, 'GET', `/api/erased-since?exported_at=${encodeURIComponent(ex.json?.created_at ?? '')}`, 'FOUNDER', undefined, 200);
  await call('M6', 'M6.05 an operator cannot restore', R, 'POST', '/api/restore', 'OPERATOR_A', { prefix }, 403, undefined, 'worker');
  const rs = await call('M6', 'M6.06 restore into the NEW EMPTY D1 and NEW EMPTY KV namespaces', R, 'POST', '/api/restore', 'FOUNDER', { prefix, erased_keys: since.json?.erased_keys ?? [] }, 200, ({ json }) => json?.ok === true && json?.environment_bound === true && json?.chains?.ok === true ? true : 'restore not ok / environment not bound / chains not ok');
  note('M6', 'M6.07 every restore integrity check passed (hash per table, vault hash, chain heads equal, every chain verifies, trigger back in place, reliance check)', rs.json?.ok === true && (rs.json?.report?.checks ?? []).length > 0 && (rs.json.report.checks ?? []).every((c) => c.ok), { checks_total: (rs.json?.report?.checks ?? []).length, checks_failed: (rs.json?.report?.checks ?? []).filter((c) => !c.ok) });
  await call('M6', 'M6.08 a second restore into the now-populated target is REFUSED', R, 'POST', '/api/restore', 'FOUNDER', { prefix }, 409, undefined, 'worker');
  await call('M6', 'M6.09 restore status after: target populated, chains verify, system.restore_verified recorded', R, 'GET', '/api/restore/status', 'FOUNDER', undefined, 200, ({ json }) => json?.target_is_empty === false && json?.chains?.ok === true && (json?.restore_events ?? []).length >= 1 ? true : 'target state / chains / restore_verified event not as required');
}

const failed = steps.filter((s) => s.ok === false);
const out = { evidence_class: 'I (real infrastructure). Valid only if produced against deployed Cloudflare Workers, D1 and KV. Not S, L or R.', harness: HARNESS_VERSION, interpretation_limits: ['refusal layer fields are INFERRED from observable response characteristics, not independent proof of provenance','M2 proves the mislabelled Worker returns the environment-mismatch error; that it does so before reading data rests on code-path assurance, not on this black-box result'], node: process.version, section, generated_at: new Date().toISOString(), environment_label: ENV_LABEL, hosts: Object.fromEntries(['OPERATOR_URL', 'RESTORE_URL', 'PUBLIC_URL', 'MISMATCH_PUBLIC_URL'].filter((k) => process.env[k]).map((k) => [k, new URL(process.env[k]).host])), steps_total: steps.length, steps_failed: failed.length, all_ok: steps.length > 0 && failed.length === 0, steps };
mkdirSync('evidence/I', { recursive: true });
const file = `evidence/I/i-class-${section}-${Date.now()}.json`; const txt = JSON.stringify(out, null, 2);
if (SECRETS.some((s) => txt.includes(s))) { console.error('REFUSING to write: a secret value appears in the evidence. Nothing was saved.'); process.exit(3); }
writeFileSync(file, txt);
console.log(`${file}\nsha256=${sha(txt)}\nsteps=${steps.length} failed=${failed.length} all_ok=${out.all_ok}`);
process.exit(out.all_ok ? 0 : 1);
