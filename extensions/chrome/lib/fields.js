// The two functions the service worker injects into a page. Each is
// serialised with Function.prototype.toString and run in the page's isolated
// world, so each must be entirely self-contained: no imports, no references
// to anything else in this file. The trailing `env` parameter exists only so
// the tests can supply a fake document; injected, it is undefined and the
// page's own globals are used.

// fillLogin types a username and password into the page's login form.
// Returns 'filled', 'username-only' (a two-step sign-in showing only the
// first step), 'no-form', or 'wrong-site'.
export function fillLogin(expectedOrigin, username, password, env) {
  const g = env ?? globalThis;
  const doc = g.document;

  // The service worker checked the tab's origin before fetching the
  // credentials; this checks it again at the moment of typing, because the
  // page can navigate in between and the password must not land on
  // whatever it navigated to.
  if (g.location.origin !== expectedOrigin) return 'wrong-site';

  const usable = (el) =>
    !el.disabled && !el.readOnly && (el.offsetParent !== null || el.getClientRects().length > 0);
  const textLike = (el) => {
    const t = (el.getAttribute('type') || 'text').toLowerCase();
    return t === 'text' || t === 'email' || t === 'tel';
  };
  const hint = (el) => (el.getAttribute('autocomplete') || '').toLowerCase();

  const set = (el, value) => {
    // Frameworks that own an input's value (React among them) replace the
    // element's own setter; going through the prototype's is what makes them
    // notice the change.
    const proto = g.HTMLInputElement && g.HTMLInputElement.prototype;
    const desc = proto && Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) desc.set.call(el, value);
    else el.value = value;
    el.dispatchEvent(new g.Event('input', { bubbles: true }));
    el.dispatchEvent(new g.Event('change', { bubbles: true }));
  };

  const inputs = Array.from(doc.querySelectorAll('input')).filter(usable);
  const passwords = inputs.filter((el) => (el.getAttribute('type') || '').toLowerCase() === 'password');
  // A sign-up or change-password form marks its fields new-password; prefer
  // a field that does not, and fall back to the first one.
  const pw = passwords.find((el) => hint(el) !== 'new-password') || passwords[0];

  const candidates = inputs.filter(textLike);
  const isMarked = (el) => ['username', 'email'].includes(hint(el));
  let user = null;
  if (pw) {
    // The username is a text field that shares the password's form — or,
    // for a password outside any form, one that is also outside any form,
    // so a search box in the page header's own form is never mistaken for
    // it. Within that, a field marked as the username wins; otherwise the
    // nearest one before the password.
    const scope = candidates.filter((el) => (el.form ?? null) === (pw.form ?? null));
    const before = scope.filter((el) => inputs.indexOf(el) < inputs.indexOf(pw));
    user = scope.find(isMarked) || before[before.length - 1] || null;
  } else {
    user = candidates.find(isMarked) || null;
  }

  if (user && username) set(user, username);
  if (!pw) return user && username ? 'username-only' : 'no-form';
  set(pw, password);
  pw.focus();
  return 'filled';
}

// readLogin reports what is typed into the page's login form, so the save
// form can start from it. Returns {username, password}; either may be ''.
export function readLogin(env) {
  const g = env ?? globalThis;
  const usable = (el) => !el.disabled && (el.offsetParent !== null || el.getClientRects().length > 0);
  const inputs = Array.from(g.document.querySelectorAll('input')).filter(usable);
  const type = (el) => (el.getAttribute('type') || 'text').toLowerCase();
  const pw = inputs.find((el) => type(el) === 'password' && el.value !== '') || null;
  const texts = inputs.filter((el) => ['text', 'email', 'tel'].includes(type(el)) && el.value !== '');
  let user = null;
  if (pw) {
    const scope = texts.filter((el) => (el.form ?? null) === (pw.form ?? null));
    const before = scope.filter((el) => inputs.indexOf(el) < inputs.indexOf(pw));
    user = before[before.length - 1] || null;
  } else {
    user = texts.find((el) => ['username', 'email'].includes((el.getAttribute('autocomplete') || '').toLowerCase())) || null;
  }
  return { username: user ? user.value : '', password: pw ? pw.value : '' };
}
