// Code logic 2026-12: onboarding request key, template fields description/pager, inactive filter from the start page,
// partially restored entries and interrupted deletion jobs
const src = require('./load_script.js');
const els = {};
const cls = () => ({_h: false, add(c) { if(c === 'hidden') this._h = true; }, remove(c) { if(c === 'hidden') this._h = false; }, toggle(c, on) { if(c === 'hidden') this._h = on === undefined ? !this._h : !!on; }, contains(c) { return c === 'hidden' && this._h; }});
const el = id => els[id] || (els[id] = {id, innerHTML: '', textContent: '', value: '', checked: false, disabled: false, required: false, className: '', attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute() {}, focus() {}, classList: cls(), style: {}, options: [], dataset: {}});
const doc = {getElementById: el, querySelectorAll: () => [], querySelector: () => null, addEventListener() {}};
let calls = [], onboardAnswers = [], alerts = [];
const fetchStub = async (u, o) => {
  calls.push([u, o && o.body]);
  if(u === '/api/onboard') {
    const a = onboardAnswers.shift() || {ok: true, body: {samAccountName: 'tt', upn: 'tt@x', mail: '', generatedPassword: 'pw', warnings: []}};
    if(a.throw) throw new Error('network');
    return {ok: a.ok, status: a.ok ? 200 : 409, json: async () => a.body};
  }
  return {ok: true, json: async () => ({})};
};
const f = new Function('document', 'window', 'navigator', 'alert', 'fetch', 'confirm', src.replace(/document\.addEventListener\("DOMContentLoaded"[\s\S]*?\}\);\s*\n/, '') + `
return {submitOnboard, resetOnboardingForm, openTemplateModal, saveTemplateFromModal, filterOffboardTable, openInactiveAccounts, clearInactiveFilter, renderOffboardRecords, renderDeletionJob,
  setRole: r => { currentUserRole = r }, setTemplates: t => { templates = t }, setUsers: u => { cachedOffboardUsers = u }, setMe: n => { currentLoggedInUsername = n }, setRecords: r => { offRecords = r },
  stub: () => { refreshAllLdapData = async () => {}; adTreeGetSelected = () => []; adTreeSetSelected = () => {}; togglePwdMode = () => {}; loadMailDetect = () => {}; switchTab = async () => {}; previewTemplateInfo = () => {}; }};`);
(async () => {
  const api = f(doc, {}, {language: 'de'}, m => alerts.push(m), fetchStub, () => true);
  api.stub();

  // ---- onboarding: one key per form fill, the same key again after a lost answer, a new one after success/reset
  api.setTemplates([{id: 1, name: 'T', mailMode: 'optional'}]);
  el('hire-template').value = '1'; el('hire-fn').value = 'Tim'; el('hire-ln').value = 'Test';
  const sentKeys = () => calls.filter(c => c[0] === '/api/onboard').map(c => JSON.parse(c[1]).requestKey);
  onboardAnswers = [{throw: true}];
  await api.submitOnboard().catch(() => {});
  await api.submitOnboard();
  let keys = sentKeys();
  console.assert(keys.length === 2 && /^[0-9a-f]{32}$/.test(keys[0]) && keys[0] === keys[1], 'retry after a lost answer sends the same key ' + JSON.stringify(keys));
  await api.submitOnboard();
  keys = sentKeys();
  console.assert(keys[2] !== keys[1], 'after success the next account gets a new key');
  api.resetOnboardingForm();
  el('hire-fn').value = 'Tim'; el('hire-ln').value = 'Test';
  await api.submitOnboard();
  keys = sentKeys();
  console.assert(keys[3] !== keys[2], 'reset gives a new key');

  // ---- template dialog: description and pager are loaded and saved (they were emptied before)
  api.setRole('Administrator');
  api.setTemplates([{id: 7, name: 'Vertrieb', description: 'Mitarbeiter Vertrieb', pager: '1234', groups: []}]);
  api.openTemplateModal(7);
  console.assert(els['tpl-description'].value === 'Mitarbeiter Vertrieb' && els['tpl-pager'].value === '1234', 'description and pager loaded');
  calls = [];
  await api.saveTemplateFromModal();
  const saved = JSON.parse(calls.find(c => c[0] === '/api/templates')[1]);
  console.assert(saved.description === 'Mitarbeiter Vertrieb' && saved.pager === '1234', 'description and pager saved ' + JSON.stringify(saved));
  console.assert(!('mail' in saved), 'the unused template mail field is gone');

  // ---- start page card: the list shows only the accounts the card counts
  const users = [
    {dn: 'CN=a', name: 'A', sam: 'a', mail: '', disabled: false, protected: '', inactive: true, lastLogon: null},
    {dn: 'CN=b', name: 'B', sam: 'b', mail: '', disabled: true, protected: '', inactive: false, lastLogon: null},
    {dn: 'CN=c', name: 'C', sam: 'c', mail: '', disabled: false, protected: '', inactive: false, lastLogon: null},
    {dn: 'CN=d', name: 'D', sam: 'd', mail: '', disabled: false, protected: 'Domänen-Admins', inactive: true, lastLogon: null},
    {dn: 'CN=me', name: 'Me', sam: 'me', mail: '', disabled: false, protected: '', inactive: true, lastLogon: null},
  ];
  api.setUsers(users); api.setMe('me'); el('offboard-search').value = '';
  api.filterOffboardTable();
  console.assert(els['offboard-count'].textContent.startsWith('5'), 'without the card: every account ' + els['offboard-count'].textContent);
  await api.openInactiveAccounts();
  console.assert(els['offboard-count'].textContent.startsWith('1') && els['offboard-user-list'].innerHTML.includes('>a<') && !els['off-inactive-filter'].classList._h, 'from the card: only the counted account, filter shown');
  api.clearInactiveFilter();
  console.assert(els['offboard-count'].textContent.startsWith('5') && els['off-inactive-filter'].classList._h, 'filter removed');

  // ---- restore list: partially restored entry is marked
  api.setRecords([{id: 1, sam: 'aberg', name: 'Anna', originalOu: 'OU=x', groups: ['Secret'], offboardedAt: '2026-12-01T10:00:00Z', offboardedBy: 'admin', partial: {at: '2026-12-02T10:00:00Z', by: 'op'}}]);
  api.renderOffboardRecords();
  console.assert(els['off-restore-list'].innerHTML.includes('Teilweise wiederhergestellt'), 'partial entry is marked');

  // ---- interrupted deletion job
  el('del-sim-result');
  const job = {id: 'j1', kind: 'single', total: 1, done: 1, finished: true, interrupted: true, items: [{sam: 'anna', name: 'Anna', status: 'interrupted', message: 'Unterbrochen (das Programm wurde während des Löschens beendet) – bitte die Simulation wiederholen.', results: []}]};
  try { api.renderDeletionJob(job); } catch(e) { console.assert(false, 'render interrupted job: ' + e.message); }
  const html = Object.values(els).map(e => e.innerHTML).join('');
  console.assert(html.includes('Unterbrochen – bitte Simulation wiederholen') && html.includes('anna'), 'interrupted single job is shown');
  api.renderDeletionJob(Object.assign({}, job, {kind: 'batch', total: 2, items: job.items.concat([{sam: 'bert', name: 'Bert', status: 'success', message: 'ok', results: []}])}));
  const html2 = Object.values(els).map(e => e.innerHTML).join('');
  console.assert(html2.includes('Unterbrochen – bitte Simulation wiederholen'), 'interrupted batch item is shown');
  console.log('Logic 2026-12 UI tests fertig');  // tests/test_ui.py looks for "fertig"
})();
