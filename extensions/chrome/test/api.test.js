import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_BASE, call, classify, loadBase, normalizeBase, saveBase } from '../lib/api.js';

test('normalizeBase accepts loopback http addresses', () => {
  assert.equal(normalizeBase(''), DEFAULT_BASE);
  assert.equal(normalizeBase('   '), DEFAULT_BASE);
  assert.equal(normalizeBase('127.0.0.1:9100'), 'http://127.0.0.1:9100');
  assert.equal(normalizeBase('http://localhost:9000/'), 'http://localhost:9000');
  assert.equal(normalizeBase('[::1]:9000'), 'http://[::1]:9000');
});

test('normalizeBase refuses anything that is not this machine over http', () => {
  for (const bad of [
    'https://127.0.0.1:9000',
    'vault.example.com:9000',
    'http://192.168.1.10:9000',
    'http://127.0.0.1.evil.example:9000',
    'http://user:pw@127.0.0.1:9000',
    'http://127.0.0.1:9000/api',
    'http://127.0.0.1:9000/?x=1',
    'not a url at all',
  ]) {
    assert.throws(() => normalizeBase(bad), Error, bad);
  }
});

function fakeStorage(initial = {}) {
  const data = { ...initial };
  return {
    data,
    get: async (k) => ({ [k]: data[k] }),
    set: async (o) => Object.assign(data, o),
    remove: async (k) => delete data[k],
  };
}

test('the address round-trips through storage and a bad stored value falls back', async () => {
  const s = fakeStorage();
  assert.equal(await loadBase(s), DEFAULT_BASE);
  assert.equal(await saveBase(s, 'localhost:9100'), 'http://localhost:9100');
  assert.equal(await loadBase(s), 'http://localhost:9100');
  await saveBase(s, '');
  assert.deepEqual(s.data, {}, 'the default is stored as absence');
  await assert.rejects(saveBase(s, 'https://example.com'));
  assert.equal(await loadBase(fakeStorage({ daemonAddress: 'https://example.com' })), DEFAULT_BASE);
});

test('classify separates daemon configuration from per-login answers', () => {
  assert.equal(classify(200, true), 'ok');
  assert.equal(classify(401, true), 'signed-out');
  assert.equal(classify(403, true), 'not-admitted');
  assert.equal(classify(404, true), 'disabled');
  assert.equal(classify(403, false), 'wrong-site');
  assert.equal(classify(404, false), 'not-found');
  assert.equal(classify(409, false), 'conflict');
  assert.equal(classify(400, false), 'invalid');
  assert.equal(classify(502, false), 'error');
});

const respond = (status, body) => async () => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => {
    if (body === undefined) throw new Error('not json');
    return body;
  },
});

test('call posts JSON to the browser endpoints only, without credentials', async () => {
  let seen;
  const fetchImpl = async (url, init) => {
    seen = { url, init };
    return respond(200, { logins: [] })();
  };
  const res = await call('http://127.0.0.1:9000', 'logins/match', { origin: 'https://example.com' }, { fetchImpl });
  assert.deepEqual(res, { kind: 'ok', data: { logins: [] } });
  assert.equal(seen.url, 'http://127.0.0.1:9000/api/v1/browser/logins/match');
  assert.equal(seen.init.method, 'POST');
  assert.equal(seen.init.credentials, 'omit');
  assert.equal(seen.init.redirect, 'error');
  assert.deepEqual(JSON.parse(seen.init.body), { origin: 'https://example.com' });
});

test('call never throws: network failure, foreign server and error statuses', async () => {
  const boom = async () => {
    throw new TypeError('Failed to fetch');
  };
  assert.deepEqual(await call('http://127.0.0.1:9000', 'status', {}, { gate: true, fetchImpl: boom }), { kind: 'unreachable' });
  // Something else is listening on the port and answers 200 with HTML.
  assert.deepEqual(await call('http://127.0.0.1:9000', 'status', {}, { gate: true, fetchImpl: respond(200) }), { kind: 'unreachable' });
  assert.deepEqual(await call('http://127.0.0.1:9000', 'status', {}, { gate: true, fetchImpl: respond(403, { error: 'no' }) }), {
    kind: 'not-admitted',
    message: 'no',
  });
  assert.deepEqual(await call('http://127.0.0.1:9000', 'status', {}, { gate: true, fetchImpl: respond(404) }), {
    kind: 'disabled',
    message: '',
  });
  assert.equal((await call('http://127.0.0.1:9000', 'logins/fill', {}, { fetchImpl: respond(403, { error: 'x' }) })).kind, 'wrong-site');
});
