// The popup. It asks the service worker for everything and never sees a
// stored password: "fill" is carried out by the worker, which reports back
// only how it went.

const $ = (id) => document.getElementById(id);
// ask never rejects and never resolves to nothing: a worker that could not
// answer is reported like any other failure, not left as a blank popup.
const ask = async (msg) => {
  try {
    return (await chrome.runtime.sendMessage(msg)) ?? { kind: 'error' };
  } catch {
    return { kind: 'error' };
  }
};

let tabId = null;
let base = '';
let saveOrigin = ''; // the site the save form was opened on

// What to say for each situation the worker can report. `detail` is the next
// step for the person looking at it, which for most of these is a daemon
// setting only they (or their administrator) can change.
const SITUATIONS = {
  unreachable: () => ({
    message: 'Can’t reach dotvault.',
    detail: `Nothing answered at ${base}. Start the daemon with web.enabled, or change the address in Settings.`,
  }),
  disabled: () => ({
    message: 'Browser logins are turned off.',
    detail: 'Set browser.enabled in the dotvault configuration, then restart the daemon.',
  }),
  'not-admitted': () => ({
    message: 'dotvault has not admitted this extension.',
    detail: `Add ${new URL(chrome.runtime.getURL('')).origin} to browser.extension_origins, then restart the daemon.`,
  }),
  'signed-out': () => ({
    message: 'dotvault is not signed in.',
    detail: 'Sign in to Vault through dotvault, then open this again.',
    openDaemon: true,
  }),
  unsupported: () => ({
    message: 'No logins for this page.',
    detail: 'Logins belong to websites; this tab is not showing one.',
  }),
  error: () => ({
    message: 'dotvault could not answer.',
    detail: 'The daemon log has the reason.',
  }),
};

const RESULTS = {
  filled: 'Filled.',
  'username-only': 'Filled the username. This page asks for the password on its next step — open this again there.',
  'no-form': 'No login form found on this page.',
  'wrong-site': 'The page changed before the login could be filled. Nothing was typed.',
  'no-access': 'This page can’t be filled by extensions.',
  'not-found': 'That login no longer exists.',
  moved: 'The page changed while this was open. Nothing was saved; open this again on the right page.',
  conflict: 'That login was changed somewhere else. Open this again and retry.',
  'signed-out': 'dotvault is no longer signed in.',
  unreachable: 'dotvault stopped answering.',
};

function show(el, on = true) {
  el.hidden = !on;
}

function say(text, bad = false) {
  $('result').textContent = text;
  $('result').classList.toggle('bad', bad);
  show($('result'), text !== '');
}

function renderSituation(kind, message) {
  const s = (SITUATIONS[kind] ?? SITUATIONS.error)();
  $('message').textContent = s.message;
  $('detail').textContent = kind === 'invalid' && message ? message : s.detail;
  show($('message'));
  show($('detail'));
  show($('open-daemon'), Boolean(s.openDaemon));
  show($('logins'), false);
  show($('show-save'), false);
}

function renderLogins(st) {
  const list = $('logins');
  list.replaceChildren();
  for (const login of st.logins) {
    const li = document.createElement('li');
    const btn = document.createElement('button');
    btn.className = 'login';
    const user = document.createElement('span');
    user.className = 'user';
    user.textContent = login.username || '(no username)';
    const name = document.createElement('span');
    name.className = 'name';
    name.textContent = `${st.folder}/${login.name}`;
    btn.append(user, name);
    btn.addEventListener('click', () => fill(login.name));
    li.append(btn);
    list.append(li);
  }
  show(list, st.logins.length > 0);
  $('message').textContent = st.logins.length > 0 ? 'Choose a login to fill:' : 'No saved logins for this site.';
  show($('message'));
  show($('detail'), false);
  show($('open-daemon'), false);
  show($('show-save'));
}

async function refresh() {
  const st = await ask({ type: 'state', tabId });
  base = st.base ?? base;
  $('site').textContent = st.site ? st.site.host : '';
  if (st.kind === 'ok') {
    renderLogins(st);
    if (st.site && !st.site.secure) {
      $('detail').textContent = 'This page is not encrypted (http). Anything filled here can be read on the network.';
      show($('detail'));
    }
  } else {
    renderSituation(st.kind, st.message);
  }
}

async function fill(name) {
  say('');
  const res = await ask({ type: 'fill', tabId, name });
  const outcome = res.kind === 'ok' ? res.result : res.kind;
  if (outcome === 'filled') {
    window.close();
    return;
  }
  say(RESULTS[outcome] ?? 'That login could not be filled.', outcome !== 'username-only');
}

async function openSave() {
  const got = await ask({ type: 'read', tabId });
  saveOrigin = got.origin ?? '';
  $('save-username').value = got.username ?? '';
  $('save-password').value = got.password ?? '';
  show($('save-form'));
  show($('show-save'), false);
  ($('save-username').value ? $('save-password') : $('save-username')).focus();
}

async function submitSave(ev) {
  ev.preventDefault();
  say('');
  const res = await ask({
    type: 'save',
    tabId,
    username: $('save-username').value,
    password: $('save-password').value,
    origin: saveOrigin,
  });
  if (res.kind !== 'ok') {
    say(res.kind === 'invalid' && res.message ? res.message : RESULTS[res.kind] ?? 'The login could not be saved.', true);
    return;
  }
  $('save-form').reset();
  show($('save-form'), false);
  await refresh();
  say(`Saved as ${res.name}.`);
}

$('show-save').addEventListener('click', openSave);
$('cancel-save').addEventListener('click', () => {
  $('save-form').reset();
  show($('save-form'), false);
  show($('show-save'));
});
$('save-form').addEventListener('submit', submitSave);
$('open-daemon').addEventListener('click', () => chrome.tabs.create({ url: `${base}/` }));
$('options').addEventListener('click', (ev) => {
  ev.preventDefault();
  chrome.runtime.openOptionsPage();
});

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
tabId = tab?.id ?? null;
await refresh();
