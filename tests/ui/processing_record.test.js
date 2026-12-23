// Record of processing activities: missing details, unsaved input, conflict, printing
const src = require('./load_script.js');
const mkClass = () => { const s = new Set(); return {add: c => s.add(c), remove: c => s.delete(c), toggle: (c, on) => { on ? s.add(c) : s.delete(c); }, contains: c => s.has(c)}; };
const els = {};
const el = id => els[id] || (els[id] = {id, innerHTML: '', textContent: '', value: '', disabled: false, style: {}, dataset: {}, childNodes: [],
  setAttribute() {}, removeAttribute() {}, getAttribute() { return null; }, hasAttribute() { return false; }, append() {}, appendChild() {}, replaceChildren() {}, focus() {}, classList: mkClass()});
const mk = () => Object.assign(el('new' + Math.random()), {remove() {}});
const doc = {getElementById: el, querySelectorAll: () => [], querySelector: () => null, addEventListener() {}, createElement: mk, createTextNode: mk, visibilityState: 'visible'};
const t = (de, en) => ({de, en});
const field = (key, o) => Object.assign({key, label: t('L-' + key, 'E-' + key), hint: t('h', 'h'), required: false, long: false, max: 300, suggestion: null}, o);
const answer = (revision, values) => ({revision, savedAt: revision ? '2026-12-23T10:00:00+00:00' : '', values,
  fields: [field('controller', {required: true, long: true}), field('legalBasis', {suggestion: t('Vorschlag-Text', 'Suggested text')}), field('remarks')],
  document: {version: '9.9.9', domain: 'firma.local', hints: [t('Hinweis-X', 'Note-X')], sections: [
    {title: t('Verantwortlicher', 'Controller'), fields: ['controller']},
    {title: t('Rechtsgrundlage', 'Legal basis'), fields: ['legalBasis'], plain: true},
    {title: t('Fristen', 'Retention'), table: {head: [t('Daten', 'Data')], rows: [[t('77 Tage <b>', '77 days')]]}},
    {title: t('Weiteres', 'Further'), fields: ['remarks']}]}});
let get = answer(0, {controller: '', legalBasis: '', remarks: ''}), post = null;
const posted = [], listeners = {};
let written = '', printed = 0;
const win = {addEventListener: (n, fn) => { listeners[n] = fn; }, open: () => ({document: {write: h => { written = h; }, close() {}}, focus() {}, print() { printed++; }})};
const fetch = async (url, init) => {
  if (init && init.method === 'POST') { posted.push(JSON.parse(init.body)); return post; }
  return {ok: true, json: async () => JSON.parse(JSON.stringify(get))};
};
const f = new Function('document', 'window', 'navigator', 'alert', 'fetch',
  src.replace(/document\.addEventListener\("DOMContentLoaded"[\s\S]*?\}\);\s*\n/, '') + `
const toasts = []; showToast = (m, k) => toasts.push([m, k]);
return {loadProcessingRecord, saveProcessingRecord, printProcessingRecord, procInput, procDirty, procMissing, toasts, lang: l => { uiLang = l; renderProcessingRecord(); }};`);
const api = f(doc, win, {language: 'de'}, m => { throw new Error(m); }, fetch);
const type = (key, value) => api.procInput({dataset: {key}, value});
const unload = () => { let asked = false; listeners.beforeunload({preventDefault() { asked = true; }}); return asked; };

(async () => {
  await api.loadProcessingRecord();
  console.assert(api.procMissing().length === 1 && el('proc-status').innerHTML.includes('1 nötige Angabe fehlt'), 'missing detail shown');
  console.assert(el('proc-auto').innerHTML.includes('77 Tage &lt;b&gt;') && !el('proc-auto').innerHTML.includes('Weiteres'), 'automatic part escaped, without empty sections');
  console.assert(el('proc-hints').innerHTML.includes('Hinweis-X') && !unload(), 'hints, leaving without a question');

  // empty form in print: the gap is marked, the suggestion labelled, the empty optional section left out
  api.printProcessingRecord();
  console.assert(printed === 1 && written.includes('noch auszufüllen') && written.includes('Vorschlag-Text') && written.includes('noch zu prüfen'), 'gaps marked');
  console.assert(!written.includes('Weiteres') && !written.includes('Hinweis-X') && written.includes('Entwurf'), 'no empty section, no hints, draft');
  console.assert(!/<script/i.test(written), 'no inline script in the print window');

  // typed text survives coming back to the page and a change of language
  type('controller', '<img src=x>\nMusterweg 1');
  console.assert(api.procDirty() && unload() && api.procMissing().length === 0, 'unsaved input noticed');
  get = answer(1, {controller: 'Jemand anderes', legalBasis: '', remarks: ''});
  await api.loadProcessingRecord();
  api.lang('en');
  console.assert(el('proc-fields').innerHTML.includes('&lt;img src=x&gt;') && el('proc-fields').innerHTML.includes('E-controller'), 'input kept, labels in English');
  api.printProcessingRecord();
  console.assert(written.includes('&lt;img src=x&gt;') && !written.includes('<img') && written.includes('77 days'), 'print escaped and in English');
  api.lang('de');

  // the save is based on the old state: the server refuses it, the input stays
  post = {ok: false, json: async () => ({detail: 'Inzwischen hat jemand anderes gespeichert.'})};
  await api.saveProcessingRecord();
  console.assert(posted[0].revision === 0 && api.toasts.pop()[1] === 'error' && api.procDirty(), 'conflict keeps the input');

  post = {ok: true, json: async () => ({revision: 2, savedAt: '2026-12-23T11:00:00+00:00', values: Object.assign({}, posted[posted.length - 1].values)})};
  await api.saveProcessingRecord();
  console.assert(!api.procDirty() && api.toasts.pop()[1] === 'success' && !unload(), 'saved');
  api.printProcessingRecord();
  console.assert(!written.includes('Entwurf'), 'a saved record is no draft');
  type('remarks', 'x');
  await api.saveProcessingRecord();
  console.assert(posted[posted.length - 1].revision === 2, 'the next save is based on the new state');
  console.log('Verarbeitungsverzeichnis-Tests fertig');
})();
