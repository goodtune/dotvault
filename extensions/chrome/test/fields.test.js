import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fillLogin, readLogin } from '../lib/fields.js';

// A just-enough DOM: inputs with attributes, visibility and an event log.
function input(attrs = {}, { visible = true, form = null, value = '' } = {}) {
  const el = {
    attrs,
    form,
    value,
    disabled: Boolean(attrs.disabled),
    readOnly: Boolean(attrs.readonly),
    offsetParent: visible ? {} : null,
    events: [],
    focused: false,
    getAttribute: (n) => (n in attrs ? attrs[n] : null),
    getClientRects: () => (visible ? [{}] : []),
    dispatchEvent: (e) => el.events.push(e.type),
    focus: () => {
      el.focused = true;
    },
  };
  return el;
}

function page(inputs, origin = 'https://example.com') {
  return {
    location: { origin },
    document: { querySelectorAll: (sel) => (sel === 'input' ? inputs : []) },
    Event: class {
      constructor(type) {
        this.type = type;
      }
    },
  };
}

test('fills the username before the password and tells the page about it', () => {
  const form = {};
  const search = input({ type: 'text', name: 'q' });
  const user = input({ type: 'email' }, { form });
  const pw = input({ type: 'password' }, { form });
  const res = fillLogin('https://example.com', 'alice', 'hunter2', page([search, user, pw]));
  assert.equal(res, 'filled');
  assert.equal(user.value, 'alice');
  assert.equal(pw.value, 'hunter2');
  assert.equal(search.value, '', 'a field outside the login form is left alone');
  assert.deepEqual(pw.events, ['input', 'change']);
  assert.ok(pw.focused);
});

test('types nothing when the page is no longer the site the login was fetched for', () => {
  const user = input({ type: 'text' });
  const pw = input({ type: 'password' });
  const res = fillLogin('https://example.com', 'alice', 'hunter2', page([user, pw], 'https://evil.example'));
  assert.equal(res, 'wrong-site');
  assert.equal(user.value, '');
  assert.equal(pw.value, '');
});

test('ignores hidden, disabled and read-only fields', () => {
  const trap = input({ type: 'password' }, { visible: false });
  const off = input({ type: 'password', disabled: true });
  const ro = input({ type: 'text', readonly: true });
  assert.equal(fillLogin('https://example.com', 'alice', 'hunter2', page([trap, off, ro])), 'no-form');
  assert.equal(trap.value, '');
  assert.equal(off.value, '');
});

test('a page with no login form is reported, not guessed at', () => {
  const search = input({ type: 'text', name: 'q' });
  assert.equal(fillLogin('https://example.com', 'alice', 'hunter2', page([search])), 'no-form');
  assert.equal(search.value, '');
  assert.equal(fillLogin('https://example.com', 'alice', 'hunter2', page([])), 'no-form');
});

test('a username-first sign-in gets the username and says so', () => {
  const user = input({ type: 'email', autocomplete: 'username' });
  assert.equal(fillLogin('https://example.com', 'alice', 'hunter2', page([user])), 'username-only');
  assert.equal(user.value, 'alice');
});

test('prefers the current-password field over a new-password one', () => {
  const fresh = input({ type: 'password', autocomplete: 'new-password' });
  const current = input({ type: 'password', autocomplete: 'current-password' });
  fillLogin('https://example.com', '', 'hunter2', page([fresh, current]));
  assert.equal(current.value, 'hunter2');
  assert.equal(fresh.value, '');
});

test('prefers a field marked as the username over the nearest text field', () => {
  const user = input({ type: 'text', autocomplete: 'username' });
  const otp = input({ type: 'text', name: 'otp' });
  const pw = input({ type: 'password' });
  fillLogin('https://example.com', 'alice', 'hunter2', page([user, otp, pw]));
  assert.equal(user.value, 'alice');
  assert.equal(otp.value, '');
});

test('goes through the prototype setter so frameworks see the change', () => {
  const pw = input({ type: 'password' });
  const env = page([pw]);
  let viaProto = false;
  env.HTMLInputElement = function () {};
  Object.defineProperty(env.HTMLInputElement.prototype, 'value', {
    set(v) {
      viaProto = true;
      this._v = v;
    },
  });
  fillLogin('https://example.com', '', 'hunter2', env);
  assert.ok(viaProto);
  assert.equal(pw._v, 'hunter2');
});

test('readLogin reports what is typed into the login form', () => {
  const form = {};
  const search = input({ type: 'text' }, { value: 'shoes' });
  const user = input({ type: 'email' }, { form, value: 'alice@example.com' });
  const pw = input({ type: 'password' }, { form, value: 'hunter2' });
  assert.deepEqual(readLogin(page([search, user, pw])), { username: 'alice@example.com', password: 'hunter2' });
  assert.deepEqual(readLogin(page([search])), { username: '', password: '' });
  assert.deepEqual(readLogin(page([])), { username: '', password: '' });
});

// The service worker injects these by source text, so neither may reach for
// anything defined outside its own body.
test('the injected functions are self-contained', () => {
  for (const fn of [fillLogin, readLogin]) {
    const standalone = new Function(`return (${fn.toString()})`)();
    const pw = input({ type: 'password' }, { value: 'x' });
    assert.doesNotThrow(() => (fn === fillLogin ? standalone('https://example.com', '', 'p', page([pw])) : standalone(page([pw]))));
  }
});
