import { DEFAULT_BASE } from './lib/api.js';

const $ = (id) => document.getElementById(id);

function say(text, bad = false) {
  $('result').textContent = text;
  $('result').classList.toggle('bad', bad);
  $('result').hidden = false;
}

$('origin').textContent = new URL(chrome.runtime.getURL('')).origin;

const { base } = await chrome.runtime.sendMessage({ type: 'getBase' });
$('address').value = base === DEFAULT_BASE ? '' : base.replace(/^http:\/\//, '');

$('form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const res = await chrome.runtime.sendMessage({ type: 'setBase', value: $('address').value });
  if (res.kind === 'ok') say(`Saved. Using ${res.base}.`);
  else say(res.message || 'That address was not accepted.', true);
});
