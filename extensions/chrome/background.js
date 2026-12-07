// Service worker. The popup and the options page ask it for things; it is
// the only part of the extension that talks to the daemon or to a page.
//
// That split is what keeps a password out of the popup: on "fill" the worker
// fetches the credentials and hands them straight to the page, and the popup
// learns only whether it worked.

import { call, loadBase, saveBase } from './lib/api.js';
import { fillLogin, readLogin } from './lib/fields.js';

const storage = chrome.storage.local;

// siteOf returns the origin of a tab showing a website, or null for anything
// else (a browser page, a file, another extension, a tab we cannot see).
// The origin always comes from the browser's own record of the tab — never
// from anything the page says about itself.
async function siteOf(tabId) {
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return null;
  }
  let u;
  try {
    u = new URL(tab.url ?? '');
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  return { origin: u.origin, host: u.host, secure: u.protocol === 'https:' };
}

async function inject(tabId, func, args) {
  // Main frame only (the default): a login is matched to the tab's origin,
  // and a frame inside the page may belong to someone else.
  const [res] = await chrome.scripting.executeScript({ target: { tabId }, func, args });
  return res?.result;
}

async function state(tabId) {
  const base = await loadBase(storage);
  const site = await siteOf(tabId);
  const status = await call(base, 'status', {}, { gate: true });
  if (status.kind !== 'ok') return { base, site, kind: status.kind };
  if (!status.data?.authenticated) return { base, site, kind: 'signed-out' };
  if (!site) return { base, site, kind: 'unsupported' };
  const match = await call(base, 'logins/match', { origin: site.origin });
  if (match.kind !== 'ok') return { base, site, kind: match.kind, message: match.message };
  return { base, site, kind: 'ok', logins: match.data?.logins ?? [], folder: status.data.path };
}

async function fill(tabId, name) {
  const base = await loadBase(storage);
  const site = await siteOf(tabId);
  if (!site) return { kind: 'unsupported' };
  const got = await call(base, 'logins/fill', { name, origin: site.origin });
  if (got.kind !== 'ok') return { kind: got.kind, message: got.message };
  try {
    const result = await inject(tabId, fillLogin, [site.origin, got.data.username ?? '', got.data.password ?? '']);
    return { kind: 'ok', result: result ?? 'no-form' };
  } catch {
    return { kind: 'no-access' };
  }
}

// read reports what is typed into the page's form, and which site it was
// typed into. The popup hands that origin back with the save.
async function read(tabId) {
  const site = await siteOf(tabId);
  const empty = { username: '', password: '', origin: site?.origin ?? '' };
  if (!site) return { kind: 'unsupported', ...empty };
  try {
    return { kind: 'ok', ...empty, ...((await inject(tabId, readLogin, [])) ?? {}) };
  } catch {
    return { kind: 'no-access', ...empty };
  }
}

async function save(tabId, { username, password, name, origin }) {
  const base = await loadBase(storage);
  const site = await siteOf(tabId);
  if (!site) return { kind: 'unsupported' };
  // The save form was opened on one site. If the tab has since gone
  // somewhere else, what was typed belongs to the first site, and saving it
  // under the second would offer it there for filling later.
  if (origin !== site.origin) return { kind: 'moved' };
  const body = { origin: site.origin, username, password };
  if (name) body.name = name;
  const got = await call(base, 'logins/save', body);
  if (got.kind !== 'ok') return { kind: got.kind, message: got.message };
  return { kind: 'ok', name: got.data?.name };
}

const handlers = {
  state: (m) => state(m.tabId),
  fill: (m) => fill(m.tabId, m.name),
  read: (m) => read(m.tabId),
  save: (m) => save(m.tabId, m),
  getBase: async () => ({ base: await loadBase(storage) }),
  setBase: async (m) => {
    try {
      return { kind: 'ok', base: await saveBase(storage, m.value) };
    } catch (e) {
      return { kind: 'invalid', message: e.message };
    }
  },
};

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only this extension's own pages may ask: the popup and the options
  // page. The sender's URL is the browser's record of where the message came
  // from, so a content script — were one ever added — would show the web
  // page's URL here and be refused.
  const own = sender.id === chrome.runtime.id && (sender.url ?? '').startsWith(chrome.runtime.getURL(''));
  if (!own || !handlers[msg?.type]) return false;
  handlers[msg.type](msg).then(sendResponse, () => sendResponse({ kind: 'error' }));
  return true; // answered asynchronously
});
