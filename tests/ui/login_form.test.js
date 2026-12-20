// The sign-in is a real form, so that browsers offer to save the password - and only after a successful sign-in
const src = require('./load_script.js');
const html = require('fs').readFileSync(require('path').join(__dirname, '..', '..', 'samonboarding', 'web', 'index.html'), 'utf8');
const els = {};
const mkClass = () => { const s = new Set(); return {add: c => s.add(c), remove: c => s.delete(c), toggle: () => {}, contains: c => s.has(c)}; };
const el = id => els[id] || (els[id] = {id, innerHTML: '', textContent: '', value: '', disabled: false, style: {}, attrs: {},
  setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; }, focus() {}, classList: mkClass()});
const doc = {getElementById: el, querySelectorAll: () => [], querySelector: () => null, addEventListener() {}, visibilityState: 'visible'};
const stored = [], calls = [];
let answer = {ok: false, json: async () => ({detail: 'LDAP-Anmeldung fehlgeschlagen.'})};
function PasswordCredential(data) { Object.assign(this, data); }
const win = {PasswordCredential};
const nav = {language: 'de', credentials: {store: async c => { stored.push(c); }}};
const alerts = [];
const f = new Function('document', 'window', 'navigator', 'alert', 'fetch',
  src.replace(/document\.addEventListener\("DOMContentLoaded"[\s\S]*?\}\);\s*\n/, '') + `
return {submitLogin, ACTION_EVENTS,
  stub: () => { ['showDirectory', 'startIdleWatch', 'startDashAutoRefresh', 'setupRoleVisibility', 'checkNews', 'setAvatar'].forEach(n => { eval(n + ' = () => {}'); });
    refreshAllLdapData = async () => {}; }};`);
const api = f(doc, win, nav, m => alerts.push(m), async (u, i) => { calls.push([u, i]); return answer; });
api.stub();
const tick = () => new Promise(r => setTimeout(r, 10));

(async () => {
  // the page: a form with named fields the password managers know, submitted by the button and Enter
  const form = (html.match(/<form id="login-form"[^>]*>/) || [''])[0];
  console.assert(form.includes('data-on-submit="submitLogin(event)"') && form.includes('method="post"'), 'login form ' + form);
  console.assert(/id="login-user" name="username" autocomplete="username"/.test(html), 'username field');
  console.assert(/id="login-pass" name="password" autocomplete="current-password"/.test(html), 'password field');
  console.assert(/<button type="submit" id="btn-login"/.test(html) && !html.includes('handleLoginKey'), 'submit button, Enter by the form');
  console.assert(api.ACTION_EVENTS.includes('submit'), 'submit events are dispatched');

  // a wrong password: the page does not reload and nothing is offered for saving
  let prevented = false;
  el('login-user').value = 'anna'; el('login-pass').value = 'falsch';
  api.submitLogin({preventDefault: () => { prevented = true; }});
  await tick();
  console.assert(prevented && calls.length === 1 && calls[0][0] === '/api/login', 'sent in the background');
  console.assert(stored.length === 0 && el('login-pass').value === 'falsch', 'nothing stored after a failed sign-in');

  // the right password: the browser is told, the password leaves the page
  answer = {ok: true, json: async () => ({role: 'Administrator', user: 'anna', directory: {}, idleMinutes: 30})};
  el('login-pass').value = 'Richtig1!';
  api.submitLogin({preventDefault() {}});
  await tick();
  console.assert(stored.length === 1 && stored[0].id === 'anna' && stored[0].password === 'Richtig1!', 'stored after success');
  console.assert(el('login-pass').value === '', 'password field cleared');
  console.log('Anmeldeformular-Tests fertig');
})();
