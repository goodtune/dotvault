// The daemon client. This module, used only from the service worker, is the
// one place the extension talks to dotvault — and the four endpoints below
// are the only ones it ever calls. In particular it never asks for the
// daemon's Vault token: the daemon stays the only holder of it.

export const DEFAULT_BASE = 'http://127.0.0.1:9000';

const STORAGE_KEY = 'daemonAddress';
const TIMEOUT_MS = 15000;

// normalizeBase validates a daemon address and returns its origin, or throws
// with a message fit to show beside the options field.
//
// Only plain-http loopback addresses are accepted. That is not a limitation
// to work around: the daemon refuses to listen anywhere else, and an
// extension that could be pointed at another machine would send that
// machine every site the user asks it about.
export function normalizeBase(input) {
  const raw = String(input ?? '').trim();
  if (raw === '') return DEFAULT_BASE;
  let u;
  try {
    u = new URL(raw.includes('://') ? raw : `http://${raw}`);
  } catch {
    throw new Error('Not a valid address. Example: 127.0.0.1:9000');
  }
  if (u.protocol !== 'http:') {
    throw new Error('The daemon listens on plain http on this machine only.');
  }
  if (!['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname)) {
    throw new Error('The address must be this machine: 127.0.0.1, localhost or [::1].');
  }
  if (u.username || u.password || (u.pathname !== '/' && u.pathname !== '') || u.search || u.hash) {
    throw new Error('Give only the host and port, such as 127.0.0.1:9000.');
  }
  return u.origin;
}

export async function loadBase(storage) {
  const got = await storage.get(STORAGE_KEY);
  try {
    return normalizeBase(got[STORAGE_KEY]);
  } catch {
    return DEFAULT_BASE;
  }
}

export async function saveBase(storage, input) {
  const base = normalizeBase(input);
  if (base === DEFAULT_BASE) {
    await storage.remove(STORAGE_KEY);
  } else {
    await storage.set({ [STORAGE_KEY]: base });
  }
  return base;
}

// classify turns an HTTP status into the handful of situations the popup
// has something different to say about. `gate` is true for the status call,
// where 403 and 404 describe the daemon's configuration; on the other calls
// the same codes describe the login that was asked for.
export function classify(status, gate) {
  if (status >= 200 && status < 300) return 'ok';
  if (status === 401) return 'signed-out';
  if (status === 403) return gate ? 'not-admitted' : 'wrong-site';
  if (status === 404) return gate ? 'disabled' : 'not-found';
  if (status === 409) return 'conflict';
  if (status === 400) return 'invalid';
  return 'error';
}

// call POSTs a JSON body to one daemon endpoint. It never throws: the result
// is {kind: 'ok', data} or {kind: <a classify() value or 'unreachable'>,
// message}. Every endpoint is a POST so the browser always attaches the
// Origin header the daemon admits this extension by.
export async function call(base, path, body, { gate = false, fetchImpl = fetch } = {}) {
  let res;
  try {
    res = await fetchImpl(`${base}/api/v1/browser/${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body ?? {}),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch {
    return { kind: 'unreachable' };
  }
  let data = null;
  try {
    data = await res.json();
  } catch {
    // A non-JSON answer is not the daemon's; treat a 2xx like any other
    // server that happens to be listening on the port.
    if (res.ok) return { kind: 'unreachable' };
  }
  const kind = classify(res.status, gate);
  if (kind === 'ok') return { kind, data };
  return { kind, message: typeof data?.error === 'string' ? data.error : '' };
}
