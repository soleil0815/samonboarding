// Usability review 2026-12: dialogs (focus, Tab, Escape), busy buttons, field hints, SMTP test with the form values,
// base-path test with the form paths, mobile sidebar, error toasts per page, times in the UI language and the
// translator that leaves AD data alone (with the real i18n.json)
const fs = require('fs');
const path = require('path');
const src = require('./load_script.js');
const dict = fs.readFileSync(path.join(__dirname, '..', '..', 'samonboarding', 'web', 'i18n.json'), 'utf8');

// ---- small DOM: a tree with classes, attributes, focus and the selectors the dialog helper uses
let active = null;
function mk(tag, id, opts) {
  const cls = new Set(((opts && opts.cls) || '').split(/\s+/).filter(Boolean));
  const attrs = Object.assign({}, (opts && opts.attrs) || {});
  const e = {
    tagName: tag.toUpperCase(), id: id || '', nodeType: 1, children: [], parentElement: null, isConnected: true,
    value: '', checked: false, disabled: !!(opts && opts.disabled), type: (opts && opts.type) || '', innerHTML: '', textContent: '', style: {}, dataset: {},
    classList: {add: c => cls.add(c), remove: c => cls.delete(c), contains: c => cls.has(c),
      toggle: (c, on) => { const v = on === undefined ? !cls.has(c) : !!on; if (v) cls.add(c); else cls.delete(c); return v; }},
    setAttribute(k, v) { attrs[k] = String(v); }, getAttribute: k => (k in attrs ? attrs[k] : null), hasAttribute: k => k in attrs,
    removeAttribute(k) { delete attrs[k]; },
    append(...kids) { kids.forEach(k => { k.parentElement = this; this.children.push(k); }); return this; },
    appendChild(k) { this.append(k); return k; },
    removeChild(k) { this.children = this.children.filter(x => x !== k); k.parentElement = null; },
    remove() { if (this.parentElement) this.parentElement.removeChild(this); },
    get firstChild() { return this.children[0]; },
    focus() { active = this; },
    contains(x) { for (let n = x; n; n = n.parentElement) if (n === this) return true; return false; },
    closest(sel) {
      for (let n = this; n; n = n.parentElement) {
        if (sel === '.hidden' && n.classList.contains('hidden')) return n;
        if (sel.startsWith('#') && n.id === sel.slice(1)) return n;
      }
      return null;
    },
    getClientRects() { return this.closest('.hidden') ? [] : [1]; },
    descendants() { return this.children.flatMap(c => [c, ...c.descendants()]); },
    querySelectorAll(sel) {
      const all = this.descendants();
      const field = n => ['INPUT', 'SELECT', 'TEXTAREA'].includes(n.tagName) && !n.disabled && n.type !== 'hidden';
      if (sel.startsWith('input:not')) return all.filter(field);
      if (sel.startsWith('a[href]')) return all.filter(n => field(n) || (n.tagName === 'BUTTON' && !n.disabled) || (n.hasAttribute('tabindex') && n.getAttribute('tabindex') !== '-1'));
      if (sel.startsWith('.')) { const names = sel.split(',').map(x => x.trim().slice(1)); return all.filter(n => names.some(c => n.classList.contains(c))); }
      return [];
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
  };
  Object.defineProperty(e, 'className', {get: () => [...cls].join(' '), set: v => { cls.clear(); String(v).split(/\s+/).filter(Boolean).forEach(x => cls.add(x)); }});
  return e;
}
const els = {};
const reg = e => { if (e.id) els[e.id] = e; e.children.forEach(reg); return e; };
const el = id => els[id] || (els[id] = mk('div', id));
const body = mk('body', 'body');
const listeners = {};
const doc = {getElementById: el, querySelector: () => null, querySelectorAll: () => [], body,
  addEventListener(t, fn) { (listeners[t] = listeners[t] || []).push(fn); }, createElement: t => mk(t, ''),
  get activeElement() { return active; }};
els['i18n-data'] = {textContent: dict};
let narrow = false;
const win = {matchMedia: q => ({matches: q.includes('max-width') ? narrow : false, addEventListener() {}})};
const key = (k, shift) => { const e = {key: k, shiftKey: !!shift, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }}; (listeners.keydown || []).forEach(fn => fn(e)); return e; };

// Dialogs as in index.html (only what the helper needs)
function dialog(id, fields, opts) {
  const panel = mk('div', id + '-panel', {cls: 'modal-panel', attrs: {tabindex: '-1'}});
  fields.forEach(f => panel.append(f));
  const box = mk('div', id, {cls: 'modal-backdrop hidden', attrs: Object.assign({role: 'dialog'}, (opts && opts.attrs) || {})});
  if (opts && opts.panelFocus) box.dataset.modalFocus = 'panel';
  box.append(panel);
  body.append(box);
  return reg(box);
}
const opener = reg(mk('button', 'row-btn'));
body.append(opener);
dialog('move-user-modal', [mk('select', 'move-target-ou'), mk('button', 'move-cancel'), mk('button', 'btn-move-submit')]);
dialog('pwdreset-modal', [mk('select', 'pwdreset-mode'), mk('input', 'pwdreset-new', {type: 'password'}), mk('input', 'pwdreset-confirm', {type: 'password'}),
  mk('input', 'pwdreset-force', {type: 'checkbox'}), mk('input', 'pwdreset-unlock', {type: 'checkbox'}), mk('button', 'btn-pwdreset-submit')]);
dialog('result-modal', [mk('button', 'btn-copy-clip'), mk('button', 'btn-close-res')]);
dialog('news-modal', [mk('div', 'news-list'), mk('button', 'news-close')], {panelFocus: true});
const sidebar = reg(mk('aside', 'app-sidebar'));
sidebar.append(reg(mk('button', 'sidebar-close-btn', {cls: 'sidebar-close'})), reg(mk('button', 'nav-news')));
body.append(sidebar, reg(mk('button', 'sidebar-open-btn')));

let calls = [], alerts = [];
let responses = {};
const fetchStub = async (u, o) => {
  calls.push([u, o && o.body]);
  const r = responses[u] || {ok: true, body: {}};
  if (r.wait) await r.wait;
  return {ok: r.ok, json: async () => r.body};
};
const f = new Function('document', 'window', 'navigator', 'alert', 'fetch', 'confirm', 'localStorage',
  src.replace(/document\.addEventListener\("DOMContentLoaded"[\s\S]*?\}\);\s*\n/, '') + `
return {tr, setLanguage, openModal, closeModal, openMoveUserModal, submitMoveUser, openPwdResetModal, submitPwdReset, closeResultModal, openNews,
  testSmtpConfig, saveSmtpConfig, testDeletionPaths, toggleSidebar, switchTab, showToast, fmtTime, renderRestorePlan, renderOffboardTable, renderDeletionTable,
  setRole: r => { currentUserRole = r; }, setRestore: p => { restorePlan = p; }, setOffUsers: u => { cachedOffboardUsers = u; }, setDelUsers: u => { cachedDeleteUsers = u; },
  stubRefresh: fn => { refreshAllLdapData = fn; }, stubNews: fn => { loadNews = fn; }};`);
const store = {};
const api = f(doc, win, {language: 'de-DE'}, m => alerts.push(m), fetchStub, () => true, {getItem: k => store[k] || null, setItem: (k, v) => { store[k] = v; }});
api.stubRefresh(async () => {});

(async () => {
  // ---- 1. Dialogs: first field focused, Tab stays inside, Escape closes, focus back to the opener
  opener.focus();
  api.openMoveUserModal.call(opener, 'CN=Anna,OU=A,DC=x', 'anna');
  console.assert(!els['move-user-modal'].classList.contains('hidden') && active === els['move-target-ou'], 'move dialog open, first field focused');
  els['btn-move-submit'].focus();
  let ev = key('Tab');
  console.assert(ev.defaultPrevented && active === els['move-target-ou'], 'Tab on the last element goes back to the first');
  ev = key('Tab', true);
  console.assert(ev.defaultPrevented && active === els['btn-move-submit'], 'Shift+Tab on the first element goes to the last');
  key('Escape');
  console.assert(els['move-user-modal'].classList.contains('hidden') && active === opener, 'Escape closes, focus back on the opener');

  // the result window with the one-time password does not close with Escape
  api.openModal('result-modal', opener);
  key('Escape');
  console.assert(!els['result-modal'].classList.contains('hidden'), 'Escape does not close the password window');
  api.closeResultModal();
  console.assert(els['result-modal'].classList.contains('hidden') && active === opener, 'its button closes it, focus back');

  // informational dialog: the panel gets the focus (content starts at the top)
  api.stubNews(async () => null);
  await api.openNews.call(opener);
  console.assert(active === els['news-modal-panel'], 'news dialog focuses its panel');
  key('Escape');
  console.assert(els['news-modal'].classList.contains('hidden'), 'Escape closes the news');

  // ---- 5. Busy button while moving, no second start
  let release;
  responses['/api/usermgmt/move'] = {ok: true, body: {message: 'Benutzer verschoben.'}, wait: new Promise(r => { release = r; })};
  api.openMoveUserModal.call(opener, 'CN=Anna,OU=A,DC=x', 'anna');
  els['move-target-ou'].value = 'OU=B,DC=x';
  els['btn-move-submit'].innerHTML = 'Verschieben';
  calls = [];
  const run = api.submitMoveUser();
  await Promise.resolve();
  console.assert(els['btn-move-submit'].disabled === true && els['btn-move-submit'].innerHTML.includes('Wird verschoben') && els['btn-move-submit'].getAttribute('aria-busy') === 'true', 'button busy while moving');
  await api.submitMoveUser();
  console.assert(calls.filter(c => c[0] === '/api/usermgmt/move').length === 1, 'a second click starts nothing');
  release(); await run;
  console.assert(els['btn-move-submit'].disabled === false && els['btn-move-submit'].innerHTML === 'Verschieben', 'button back to normal');
  console.assert(els['move-user-modal'].classList.contains('hidden'), 'dialog closed after success');

  // ---- 5. Password reset: missing password marked at the field, focus there, no request
  api.openPwdResetModal.call(opener, 'CN=Anna,OU=A,DC=x', 'anna', 'false');
  els['pwdreset-mode'].value = 'manual';
  calls = []; alerts = [];
  await api.submitPwdReset();
  console.assert(!calls.length && !alerts.length, 'no request and no toast');
  console.assert(els['pwdreset-new'].getAttribute('aria-invalid') === 'true' && el('pwdreset-new-error').textContent === 'Bitte geben Sie ein neues Passwort ein.'
    && !el('pwdreset-new-error').classList.contains('hidden') && active === els['pwdreset-new'], 'hint at the field, focus on it');
  els['pwdreset-new'].value = 'Abc12345!'; els['pwdreset-confirm'].value = 'other';
  await api.submitPwdReset();
  console.assert(els['pwdreset-new'].getAttribute('aria-invalid') === null && els['pwdreset-confirm'].getAttribute('aria-invalid') === 'true' && active === els['pwdreset-confirm'], 'mismatch marked at the confirmation');
  api.closeModal('pwdreset-modal');

  // ---- 6. SMTP: test mail with the values of the form, required fields when sending
  api.setRole('Administrator');
  const smtp = {'smtp-enabled': false, 'smtp-displayname': 'IT', 'smtp-host': '', 'smtp-port': '587', 'smtp-user': '', 'smtp-pass': '', 'smtp-from': 'kein-absender',
    'smtp-cc': '', 'smtp-tls': 'Auto'};
  Object.entries(smtp).forEach(([id, v]) => { if (typeof v === 'boolean') el(id).checked = v; else el(id).value = v; });
  calls = [];
  await api.testSmtpConfig();
  console.assert(!calls.length && el('smtp-host').getAttribute('aria-invalid') === 'true' && el('smtp-from-error').textContent === 'Bitte eine gültige Absender-Adresse eintragen.', 'test mail: server and sender required');
  await api.saveSmtpConfig();
  console.assert(calls.some(c => c[0] === '/api/smtp-config'), 'saving with notifications off needs no server');
  el('smtp-enabled').checked = true; calls = [];
  await api.saveSmtpConfig();
  console.assert(!calls.length && el('smtp-host-error').textContent === 'Bitte den SMTP-Server eintragen.', 'notifications on: server required when saving');
  el('smtp-host').value = 'mail.neu.local'; el('smtp-from').value = 'it@firma.local'; calls = [];
  responses['/api/smtp-test'] = {ok: false, body: {detail: [{msg: 'Field required'}]}};
  alerts = [];
  await api.testSmtpConfig();
  const sent = calls.find(c => c[0] === '/api/smtp-test');
  console.assert(sent && JSON.parse(sent[1]).host === 'mail.neu.local' && JSON.parse(sent[1]).fromEmail === 'it@firma.local', 'test mail sends the form values');
  console.assert(alerts[0] === 'Field required', 'validation list shown as text, not [object Object]: ' + alerts[0]);

  // ---- 6. Base-path test with the paths of the form
  ['profile', 'redir', 'home'].forEach(k => { el('del-' + k + '-roots').value = ''; });
  el('del-home-roots').value = '\\\\fs01\\home$\n';
  responses['/api/deletion/test'] = {ok: true, body: {results: []}};
  calls = [];
  await api.testDeletionPaths();
  const test = calls.find(c => c[0] === '/api/deletion/test');
  console.assert(test && JSON.parse(test[1]).home.roots[0] === '\\\\fs01\\home$', 'base-path test sends the paths of the form');

  // ---- 3. Mobile: the focus moves into the opened sidebar and back to the menu button
  narrow = true;
  api.toggleSidebar(true);
  console.assert(active === els['sidebar-close-btn'], 'opened sidebar has the focus');
  api.toggleSidebar(false);
  console.assert(active === els['sidebar-open-btn'], 'closing returns the focus to the menu button');
  api.toggleSidebar(true);
  key('Escape');
  console.assert(!sidebar.classList.contains('is-open'), 'Escape closes the sidebar');
  narrow = false;

  // ---- 8. Switching pages removes the error messages of the previous page
  const stack = reg(mk('div', 'toast-stack'));
  stack.querySelectorAll = sel => sel === '.toast-error' ? stack.children.filter(c => c.classList.contains('toast-error')) : [];
  api.showToast('Fehler beim Speichern.', 'error');
  api.showToast('Gespeichert.', 'success');
  console.assert(stack.children.length === 2, 'two messages');
  await api.switchTab('hire');
  console.assert(stack.children.length === 1 && stack.children[0].classList.contains('toast-success'), 'error message gone, success stays');

  // ---- 2. Row checkboxes are named after the account
  api.setOffUsers([{dn: 'CN=a', name: 'Anna Berg', sam: 'aberg', disabled: false}]);
  el('offboard-search').value = '';
  api.renderOffboardTable([{dn: 'CN=a', name: 'Anna Berg', sam: 'aberg', disabled: false}]);
  console.assert(el('offboard-user-list').innerHTML.includes('aria-label="Anna Berg auswählen"'), 'offboarding checkbox has a name');
  api.setDelUsers([{dn: 'CN=b', name: 'Bert', sam: 'bert', disabled: true}]);
  api.renderDeletionTable([{dn: 'CN=b', name: 'Bert', sam: 'bert', disabled: true}]);
  console.assert(el('del-user-list').innerHTML.includes('aria-label="Bert auswählen"'), 'deletion checkbox has a name');

  // ---- 13. Restore: the OU is data on the option itself, "(vorher)" is translated
  api.setLanguage('en', false);
  api.setRestore({id: 1, name: 'A', sam: 'a', originalOu: 'OU=Alt,DC=x', targetOu: 'OU=Alt,DC=x', ouOptions: [], groups: [], offboardedAt: '2026-12-01T08:00:00Z'});
  api.renderRestorePlan();
  const restoreHtml = el('restore-body').innerHTML;
  console.assert(/<option value="OU=Alt,DC=x" translate="no"[^>]*>OU=Alt,DC=x  \(previous\)<\/option>/.test(restoreHtml) && !/<option[^>]*><span/.test(restoreHtml), 'option with translate="no", no span inside');

  // ---- 7. Times in the language of the interface
  console.assert(/^\d\d:\d\d$/.test(api.fmtTime('2026-12-05T08:05:00Z')) && api.fmtTime('x') === '', 'fmtTime: hh:mm');

  // ---- 9. Translator: AD data in placeholders and list lines stays as it is
  const T = api.tr;
  console.assert(T('Template „Neu“ wirklich löschen?') === 'Really delete the template “Neu”?', 'template name "Neu" stays: ' + T('Template „Neu“ wirklich löschen?'));
  console.assert(T('Template „Benutzer“ gespeichert.').includes('“Benutzer”'), 'template name "Benutzer" stays');
  const confirmText = T("Konto 'Neu' und die gezeigten Ordner jetzt ENDGÜLTIG löschen?\n\nDas kann nicht rückgängig gemacht werden.");
  console.assert(confirmText.includes("'Neu'") && !confirmText.includes('New'), 'deletion confirm keeps the account name: ' + confirmText);
  const batch = T('Möchten Sie 2 Konten wirklich offboarden?\n\n- Benutzer\n- Neu (neu)\n\n- Konten werden deaktiviert');
  console.assert(batch.includes('\n- Benutzer\n- Neu (neu)\n') && !batch.includes('Möchten'), 'data lines of a confirmation stay: ' + batch);
  console.assert(T('Select Neu') === 'Select Neu' && T('Neu auswählen') === 'Select Neu', 'checkbox name keeps the account name');
  // fixed texts of the program in placeholders are still translated
  console.assert(T('Dieses Konto ist geschützt (Mitglied von „Domänen-Admins“) und darf nicht offgeboardet werden. Soll es trotzdem bearbeitet werden, zuerst die Mitgliedschaft im AD entfernen.')
    === 'This account is protected (Member of “Domain Admins”) and must not be offboarded. If it really has to be processed, remove the membership in AD first.', 'reason and action translated');
  console.assert(T('Fehler beim Speichern: Unbekannter Fehler') === 'Saving failed: Unknown error', 'error text slot');
  console.assert(T('Geschützt: Schutzprüfung nicht möglich') === 'Protected: protection check not possible', 'reason slot: ' + T('Geschützt: Schutzprüfung nicht möglich'));
  console.assert(T('NICHT offgeboardet:\n- Anna: Benutzer im AD nicht gefunden.') === 'NOT offboarded:\n- Anna: User not found in AD.', 'name: message');
  console.assert(T('- Neu: Benutzer im AD nicht gefunden.') === '- Neu: User not found in AD.', 'name "Neu" in a list line stays');
  console.assert(T('Roamingprofil: Bitte mindestens einen Basispfad angeben.').startsWith('Roaming profile:'), 'label slot');
  // diagnose hints are translated now
  console.assert(T('Langsam: /api/x – üblich 1.2 s, bis 3.4 s, davon Suche 2.1 s.') === 'Slow: /api/x – usually 1.2 s, up to 3.4 s, of which search 2.1 s.', 'diagnose hint');

  // ---- 11. Long texts do not hang the translator (lazy groups backtracked for minutes)
  const long = '1 Dateien, 2 Ordner, '.repeat(500);
  let began = Date.now();
  console.assert(T(long) === long, 'long text unchanged');
  T('Möchten Sie den Benutzer \'' + "x' ".repeat(3000) + "' wirklich offboarden?");
  T('1 Dateien, 2 Ordner, '.repeat(47));
  console.assert(Date.now() - began < 1500, 'long texts translated quickly: ' + (Date.now() - began) + ' ms');
  api.setLanguage('de', false);

  console.log('UX-2026-12-UI-Tests fertig');
})();
