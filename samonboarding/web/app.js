// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Die SAMONBOARDING-Autoren
// Interface logic of SAMONBOARDING. Served as /app.js (not inline), so the content security policy can forbid
// inline scripts (script-src 'self').

// ---------------------------------------------------------------
// Event handlers without inline JavaScript (content security policy: script-src 'self')
// HTML elements carry data-on-click="fn('x', this.value)" instead of inline on-click attributes. One listener per event type on the
// document finds them (from the clicked element outwards, like bubbling) and calls the named functions. The text
// is never evaluated as code: it is parsed into calls of global functions with a fixed set of arguments -
// literals ('text', numbers, true/false/null), event, this, this.value, this.checked and this.dataset.<name>.
// ---------------------------------------------------------------
const ACTION_EVENTS = ['click', 'change', 'input', 'keydown', 'mousemove', 'submit'];
const actionCache = new Map();

function parseActions(text) {
    if(actionCache.has(text)) return actionCache.get(text);
    const src = String(text);
    let i = 0;
    const calls = [];
    const ws = () => { while(i < src.length && /\s/.test(src[i])) i++; };
    const fail = () => { throw new Error('Unsupported handler: ' + src); };
    const ident = () => {
        const m = /^[A-Za-z_$][\w$]*/.exec(src.slice(i));
        if(!m) fail();
        i += m[0].length;
        return m[0];
    };
    const arg = () => {
        ws();
        const ch = src[i];
        if(ch === "'" || ch === '"') {
            let out = '';
            i++;
            while(i < src.length && src[i] !== ch) {
                if(src[i] === '\\' && i + 1 < src.length) { out += src[i + 1]; i += 2; } else { out += src[i++]; }
            }
            if(src[i] !== ch) fail();
            i++;
            return {lit: out};
        }
        const num = /^-?\d+(\.\d+)?/.exec(src.slice(i));
        if(num) { i += num[0].length; return {lit: Number(num[0])}; }
        const word = ident();
        if(word === 'true') return {lit: true};
        if(word === 'false') return {lit: false};
        if(word === 'null') return {lit: null};
        if(word === 'event') return {ref: 'event'};
        if(word !== 'this') fail();
        if(src[i] !== '.') return {ref: 'this'};
        i++;
        const prop = ident();
        if(prop === 'value' || prop === 'checked') return {ref: 'this', prop};
        if(prop !== 'dataset' || src[i] !== '.') fail();
        i++;
        return {ref: 'this', data: ident()};
    };
    while(true) {
        ws();
        if(i >= src.length) break;
        const name = ident();
        ws();
        if(src[i] !== '(') fail();
        i++;
        const args = [];
        ws();
        if(src[i] !== ')') {
            while(true) {
                args.push(arg());
                ws();
                if(src[i] === ',') { i++; continue; }
                if(src[i] === ')') break;
                fail();
            }
        }
        i++;
        calls.push({name, args});
        ws();
        if(i < src.length) {
            if(src[i] !== ';') fail();  // calls are separated by ';'
            i++;
        }
    }
    actionCache.set(text, calls);
    return calls;
}

function actionFunction(name) {
    const fn = typeof window !== 'undefined' ? window[name] : undefined;
    return typeof fn === 'function' ? fn : null;
}

function runActions(text, el, event) {
    for(const call of parseActions(text)) {
        const fn = actionFunction(call.name);
        if(!fn) { console.error('Unknown handler function: ' + call.name); continue; }
        const args = call.args.map(a => {
            if('lit' in a) return a.lit;
            if(a.ref === 'event') return event;
            if(a.data) return el.dataset ? el.dataset[a.data] : undefined;
            if(a.prop) return el[a.prop];
            return el;
        });
        fn.apply(el, args);
    }
}

function dispatchAction(event) {
    const attr = 'data-on-' + event.type;
    let el = event.target && event.target.nodeType === 3 ? event.target.parentElement : event.target;
    // like bubbling: every element with a handler from the target outwards, until one stops the propagation
    while(el && el !== document && el.getAttribute) {
        const text = el.getAttribute(attr);
        if(text) {
            try { runActions(text, el, event); } catch(e) { console.error(e); }
            if(event.cancelBubble) break;
        }
        el = el.parentElement;
    }
}

if(typeof document !== 'undefined' && document.addEventListener) {
    ACTION_EVENTS.forEach(type => document.addEventListener(type, dispatchAction));
}

// Small helpers for what used to be written inline
function onEnter(event, name) {
    if(event && event.key === 'Enter') { const fn = actionFunction(name); if(fn) fn(); }
}
function onBackdrop(event, el, name) {
    if(event && event.target === el) { const fn = actionFunction(name); if(fn) fn(); }
}
function hideElement(id) {
    const el = document.getElementById(id);
    if(el) el.classList.add('hidden');
}
function copyValue(id, value) {
    const el = document.getElementById(id);
    if(el) el.value = value;
}

const userLang = (navigator.language || navigator.userLanguage || 'en').toLowerCase().startsWith('de') ? 'de' : 'en';
let currentUserRole = "";
let currentLoggedInUsername = "";
let cachedOffboardUsers = [];
let cachedPwdResetUsers = [];
let cachedUserMgmtUsers = [];
let globalAllowedTargetOus = [];

// ---------------------------------------------------------------
// Language (German/English). The UI is written in German; for English, tr() translates every
// displayed text via i18n.json (exact texts and patterns with placeholders {0}, {1} ...).
// AD data (names, OUs, groups) sits in elements with translate="no" and stays unchanged.
// ---------------------------------------------------------------
const I18N = (() => {
    try { return JSON.parse(document.getElementById('i18n-data').textContent); } catch(e) { return {exact: {}, patterns: []}; }
})();
// Placeholders are AD data by default (an account called "Neu" or a template called "Benutzer" must not become
// "New"/"User"). Only the slots listed in textSlots receive fixed texts of the program (labels, reasons, error
// messages) and are translated like any other text.
const I18N_TEXT_SLOTS = I18N.textSlots || {};
const I18N_PATTERNS = (I18N.patterns || []).map(([de, en]) => {
    const parts = String(de).split(/\{(\d+)\}/);
    let src = '^';
    const order = [], lits = [];
    parts.forEach((part, i) => {
        if (i % 2) { src += '([\\s\\S]+?)'; order.push(Number(part)); }
        else { src += part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); lits.push(part); }
    });
    return {re: new RegExp(src + '$'), en: String(en), order: order, lits: lits, text: new Set(I18N_TEXT_SLOTS[de] || []),
        weight: lits.join('').length};
}).sort((a, b) => b.weight - a.weight);
// Longer texts are only looked up exactly: the lazy groups of the patterns backtrack polynomially (seconds for 10,000
// characters), and no message of the program with placeholders is that long
const I18N_MAX_PATTERN = 1000;
let uiLang = 'de';

// Cheap check before the regular expression: the fixed parts of the pattern appear in order (most patterns fail here)
function i18nMayMatch(p, text) {
    const lits = p.lits;
    if (lits.length === 1) return text === lits[0];
    if (!text.startsWith(lits[0]) || !text.endsWith(lits[lits.length - 1])) return false;
    let pos = lits[0].length;
    for (let i = 1; i < lits.length - 1; i++) {
        const at = text.indexOf(lits[i], pos + 1);
        if (at < 0) return false;
        pos = at + lits[i].length;
    }
    return text.length - lits[lits.length - 1].length > pos;
}

// A whole message (not a short word that could just as well be a name): ends like a sentence or has several words
function i18nSentence(text) {
    return /[.!?…]$/.test(text) || text.trim().split(/\s+/).length >= 4;
}

// data = true: the text is a value inside a sentence (placeholder, list item, part of a line). It is only
// translated if it is a whole message itself - never a short exact entry such as "Neu" or "Benutzer".
function trCore(text, depth, data) {
    if (Object.prototype.hasOwnProperty.call(I18N.exact || {}, text)) return !data || i18nSentence(text) ? I18N.exact[text] : null;
    if (depth > 3) return null;
    if (text.length <= I18N_MAX_PATTERN) {
        for (const p of I18N_PATTERNS) {
            if (!i18nMayMatch(p, text)) continue;
            const m = p.re.exec(text);
            if (!m) continue;
            const values = [];
            p.order.forEach((idx, i) => { const v = m[i + 1]; const t = trCore(v, depth + 1, !p.text.has(idx)); values[idx] = t === null ? v : t; });
            return p.en.replace(/\{(\d+)\}/g, (_, i) => values[Number(i)] !== undefined ? values[Number(i)] : '');
        }
    }
    return trFallback(text, depth, data);
}

// Composite lines: '- item', 'A · B', 'Name: message' (the left part stays if unknown). List items and the parts
// of a line inside a sentence are data (names in a confirmation, "- Benutzer" stays as it is).
function trFallback(text, depth, data) {
    const inner = data || depth > 0;
    if (text.startsWith('- ')) {
        const rest = trCore(text.slice(2), depth + 1, true);
        return rest === null ? null : '- ' + rest;
    }
    if (text.includes(' · ')) {
        const parts = text.split(' · ');
        const done = parts.map(p => trCore(p, depth + 1, true));
        if (done.some(d => d !== null)) return parts.map((p, i) => done[i] === null ? p : done[i]).join(' · ');
    }
    const cut = text.indexOf(': ');
    if (cut > 0) {
        const left = text.slice(0, cut), right = trCore(text.slice(cut + 2), depth + 1, inner);
        if (right !== null) { const l = trCore(left, depth + 1, inner); return (l === null ? left : l) + ': ' + right; }
    }
    return null;
}

function tr(text) {
    if (uiLang !== 'en' || text === null || text === undefined) return text;
    const str = String(text);
    if (!/[A-Za-zÄÖÜäöüß]/.test(str)) return str;
    if (str.includes('\n')) return str.split('\n').map(line => tr(line)).join('\n');
    const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(str);
    const out = trCore(m[2], 0);
    return out === null ? str : m[1] + out + m[3];
}

// Text of a DOM node: line breaks in the source count as spaces
function trText(text) {
    if (uiLang !== 'en' || !text || !/[A-Za-zÄÖÜäöüß]/.test(text)) return text;
    const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(text);
    const out = trCore(m[2].replace(/\s+/g, ' '), 0);
    return out === null ? text : m[1] + out + m[3];
}

const I18N_ATTRS = ['placeholder', 'title', 'aria-label'];
const i18nTextOrig = new WeakMap();
const i18nAttrOrig = new WeakMap();

function i18nSkip(node, attr) {
    const el = node.nodeType === 1 ? node : node.parentElement;
    if (!el || !el.closest) return true;
    // the text inside a textarea is the user's input; its placeholder is ours (attr)
    if (el.closest(attr ? 'script, style' : 'script, style, textarea')) return true;
    const marked = el.closest('[translate]');
    return !!(marked && marked.getAttribute('translate') === 'no');
}

function i18nApply(root) {
    if (!root || !document.createTreeWalker) return;
    const start = root.nodeType === 3 ? root.parentNode : root;
    if (!start) return;
    const texts = root.nodeType === 3 ? [root] : [];
    if (root.nodeType !== 3) {
        const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        for (let n = w.nextNode(); n; n = w.nextNode()) texts.push(n);
    }
    texts.forEach(n => {
        if (i18nSkip(n)) return;
        if (!i18nTextOrig.has(n)) i18nTextOrig.set(n, n.nodeValue);
        const want = uiLang === 'en' ? trText(i18nTextOrig.get(n)) : i18nTextOrig.get(n);
        if (n.nodeValue !== want) n.nodeValue = want;
    });
    const els = root.nodeType === 1 ? [root, ...root.querySelectorAll('[placeholder],[title],[aria-label]')] : [];
    els.forEach(el => {
        if (i18nSkip(el, true)) return;
        let orig = i18nAttrOrig.get(el);
        if (!orig) { orig = {}; i18nAttrOrig.set(el, orig); }
        I18N_ATTRS.forEach(a => {
            if (!el.hasAttribute || !el.hasAttribute(a)) return;
            if (!(a in orig)) orig[a] = el.getAttribute(a);
            const want = uiLang === 'en' ? trText(orig[a]) : orig[a];
            if (el.getAttribute(a) !== want) el.setAttribute(a, want);
        });
    });
}

let i18nObserver = null;
function i18nWatch() {
    if (i18nObserver || typeof MutationObserver === 'undefined') return;
    i18nObserver = new MutationObserver(records => {
        i18nObserver.disconnect();
        records.forEach(r => {
            if (r.type === 'childList') r.addedNodes.forEach(n => i18nApply(n));
            else if (r.type === 'characterData') { i18nTextOrig.set(r.target, r.target.nodeValue); i18nApply(r.target); }
            else if (r.type === 'attributes') {
                const orig = i18nAttrOrig.get(r.target);
                if (orig) orig[r.attributeName] = r.target.getAttribute(r.attributeName);
                i18nApply(r.target);
            }
        });
        i18nObserver.takeRecords();
        i18nObserve();
    });
    i18nObserve();
}
function i18nObserve() {
    i18nObserver.observe(document.body, {childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: I18N_ATTRS});
}

function setLanguage(lang, save) {
    uiLang = lang === 'en' ? 'en' : 'de';
    if (save !== false) { try { localStorage.setItem('samonboarding.lang', uiLang); } catch(e) {} }
    if (document.documentElement) document.documentElement.lang = uiLang;
    // only the DE/EN buttons - the appearance buttons share the look (.lang-btn) but have no data-lang
    (document.querySelectorAll('.lang-btn[data-lang]') || []).forEach(b => {
        const on = b.dataset.lang === uiLang;
        b.classList.toggle('is-active', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    if (i18nObserver) i18nObserver.disconnect();
    i18nApply(document.body);
    if (i18nObserver) { i18nObserver.takeRecords(); i18nObserve(); }
    const manualTab = document.getElementById('tab-faq');
    try { if (manualTab && !manualTab.classList.contains('hidden')) loadManual(); } catch(e) {}
    try { renderProcessingRecord(); } catch(e) {}
    const newsModal = document.getElementById('news-modal');
    try { if (newsModal && !newsModal.classList.contains('hidden')) loadNews().then(renderNews); } catch(e) {}
}

// Appearance: like the system (default), light or dark - kept per browser; theme.js applies it before the page is drawn
function themePref() {
    let p = null;
    try { p = localStorage.getItem('samonboarding.theme'); } catch(e) {}
    return p === 'dark' || p === 'light' ? p : 'system';
}
function systemDark() {
    return !!(typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
}
function applyTheme(pref) {
    const dark = pref === 'dark' || (pref === 'system' && systemDark());
    if (document.documentElement) document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    (document.querySelectorAll('.theme-btn') || []).forEach(b => {
        const on = b.dataset.themePref === pref;
        b.classList.toggle('is-active', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
}
function setTheme(pref) {
    pref = pref === 'dark' || pref === 'light' ? pref : 'system';
    try { localStorage.setItem('samonboarding.theme', pref); } catch(e) {}
    applyTheme(pref);
}

function initialLanguage() {
    let saved = null;
    try { saved = localStorage.getItem('samonboarding.lang'); } catch(e) {}
    if (saved === 'de' || saved === 'en') return saved;
    return String((navigator.language || 'de')).toLowerCase().startsWith('de') ? 'de' : 'en';
}

if (typeof window !== 'undefined' && window.document) {
    const nativeFetch = window.fetch.bind(window);
    window.fetch = (url, opts) => {
        const o = Object.assign({}, opts || {});
        o.headers = Object.assign({}, o.headers || {}, {'X-UI-Lang': uiLang});
        const p = nativeFetch(url, o);
        // Session expired (30 minutes without activity, restart): back to the login
        if (p && p.then && typeof url === 'string' && url.startsWith('/api/') && url !== '/api/login') {
            p.then(res => { if (res && res.status === 401 && appVisible()) sessionEnded(); }, () => {});
        }
        return p;
    };
    const nativeConfirm = window.confirm.bind(window);
    window.confirm = (msg) => nativeConfirm(tr(msg));
}

// ---------------------------------------------------------------
// UI: mobile sidebar, messages, user initials
// ---------------------------------------------------------------
// Narrow screens: the sidebar slides in over the page. While it is closed the CSS hides it (visibility), so it is
// not in the Tab order; when it opens, the focus moves into it, and back to the menu button when it closes.
function sidebarOffCanvas() {
    try { return !!(window.matchMedia && window.matchMedia('(max-width: 1023px)').matches); } catch(e) { return false; }
}
function toggleSidebar(open) {
    const bar = document.getElementById('app-sidebar');
    const scrim = document.getElementById('sidebar-scrim');
    const wasOpen = !!(bar && bar.classList && bar.classList.contains('is-open'));
    if(bar && bar.classList) bar.classList.toggle('is-open', !!open);
    if(scrim && scrim.classList) scrim.classList.toggle('is-open', !!open);
    if(!sidebarOffCanvas() || !!open === wasOpen) return;
    const menuBtn = document.getElementById('sidebar-open-btn');
    if(open) {
        const close = bar && bar.querySelector ? bar.querySelector('.sidebar-close') : null;
        if(close && close.focus) close.focus();
    } else if(menuBtn && menuBtn.focus && bar && bar.contains && bar.contains(document.activeElement)) {
        menuBtn.focus();  // only if the focus was in the sidebar, which is hidden now (otherwise it stays where it is)
    }
}

// ---------------------------------------------------------------
// Dialogs: one helper for all. openModal focuses the first field, keeps Tab inside the dialog, closes it with
// Escape (not the result window with the one-time password) and closeModal returns the focus to the opener.
// ---------------------------------------------------------------
const MODAL_FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
const MODAL_FIELDS = 'input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled])';
// Escape runs the dialog's own close function (it also resets its state); the result window shows a one-time
// password and is closed only with its button
const MODAL_CLOSE = {
    'template-modal': () => closeTemplateModal(),
    'restore-modal': () => closeRestore(),
    'reports-delete-modal': () => closeReportsDelete(),
    'privacy-modal': () => closePrivacy(),
    'news-modal': () => closeNews(),
    'palette': () => closePalette(),
    'result-modal': null,
};
const modalStack = [];  // [{id, opener}], the last one is on top

function modalVisible(el) {
    if(!el || (el.closest && el.closest('.hidden'))) return false;
    return typeof el.getClientRects !== 'function' || el.getClientRects().length > 0;
}
function modalFocusables(box) {
    return box && box.querySelectorAll ? [...box.querySelectorAll(MODAL_FOCUSABLE)].filter(modalVisible) : [];
}
function openModal(id, opener) {
    const box = document.getElementById(id);
    if(!box) return;
    const already = modalStack.findIndex(m => m.id === id);
    if(already >= 0) modalStack.splice(already, 1);
    const from = opener && opener.nodeType === 1 ? opener : document.activeElement;
    modalStack.push({id, opener: already >= 0 ? null : from});
    box.classList.remove('hidden');
    // Informational dialogs (no field to fill in) focus the panel itself: the content starts at the top
    const panel = box.querySelector ? box.querySelector('.modal-panel, .palette-panel') : null;
    const field = box.dataset && box.dataset.modalFocus === 'panel' ? null : [...(box.querySelectorAll ? box.querySelectorAll(MODAL_FIELDS) : [])].find(modalVisible);
    const target = field || (panel && panel.hasAttribute && panel.hasAttribute('tabindex') ? panel : modalFocusables(box)[0]);
    if(target && target.focus) target.focus();
}
function closeModal(id) {
    const box = document.getElementById(id);
    if(box && box.classList) box.classList.add('hidden');
    const at = modalStack.findIndex(m => m.id === id);
    if(at < 0) return;
    const [entry] = modalStack.splice(at, 1);
    const back = entry.opener;
    if(!back || !back.focus || back.isConnected === false) return;
    // opened from the sidebar on a narrow screen: the sidebar is closed meanwhile, the menu button takes the focus
    const bar = back.closest ? back.closest('#app-sidebar') : null;
    if(bar && sidebarOffCanvas() && !bar.classList.contains('is-open')) {
        const menu = document.getElementById('sidebar-open-btn');
        if(menu && menu.focus) menu.focus();
        return;
    }
    if(modalVisible(back)) back.focus();
}
function modalKeydown(e) {
    const top = modalStack[modalStack.length - 1];
    if(!top) {
        if(e.key === 'Escape' && sidebarOffCanvas()) {
            const bar = document.getElementById('app-sidebar');
            if(bar && bar.classList && bar.classList.contains('is-open')) toggleSidebar(false);
        }
        return;
    }
    const box = document.getElementById(top.id);
    if(!box || box.classList.contains('hidden')) { modalStack.pop(); return; }
    if(e.key === 'Escape') {
        if(e.defaultPrevented) return;  // already handled (quick search)
        e.preventDefault();
        const close = Object.prototype.hasOwnProperty.call(MODAL_CLOSE, top.id) ? MODAL_CLOSE[top.id] : () => closeModal(top.id);
        if(close) close();
        return;
    }
    if(e.key !== 'Tab') return;
    const items = modalFocusables(box);
    if(!items.length) { e.preventDefault(); return; }
    const first = items[0], last = items[items.length - 1];
    const active = document.activeElement;
    const known = items.includes(active);  // not known: outside, or the panel itself (focused when opened)
    if(e.shiftKey && (!known || active === first)) { e.preventDefault(); last.focus(); }
    else if(!e.shiftKey && (active === last || !known && !box.contains(active))) { e.preventDefault(); first.focus(); }
}
if(typeof document !== 'undefined' && document.addEventListener) document.addEventListener('keydown', modalKeydown);

function toastKind(text) {
    const t = String(text).toLowerCase();
    if(/fehler|fehlgeschlagen|nicht möglich|keine berechtigung|ungültig|falsch|abgelehnt|gesperrt|verweigert|nicht erreichbar|nicht gefunden/.test(t)) return 'error';
    if(/hinweis|achtung|warnung|nicht alle|nicht vollständig|nicht offgeboardet/.test(t)) return 'warn';
    if(/erfolgreich|gespeichert|gesendet|angelegt|gelöscht|offgeboardet|verschoben|zurückgesetzt|übernommen|wiederhergestellt|verworfen/.test(t)) return 'success';
    return 'info';
}

function showToast(message, kind) {
    const stack = document.getElementById('toast-stack');
    const text = String(message == null ? '' : message);
    if(!stack || !stack.appendChild) return;
    kind = kind || toastKind(text);
    const icons = {success: 'fa-circle-check', error: 'fa-circle-exclamation', warn: 'fa-triangle-exclamation', info: 'fa-circle-info'};
    const el = document.createElement('div');
    el.className = 'toast toast-' + kind;
    el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    const icon = document.createElement('i');
    icon.className = 'fa-solid ' + icons[kind] + ' toast-icon';
    const body = document.createElement('div');
    body.className = 'toast-body';
    body.textContent = tr(text);
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'icon-btn';
    close.setAttribute('aria-label', 'Meldung schließen');
    close.innerHTML = '<i class="fa-solid fa-xmark"></i>';
    el.appendChild(icon); el.appendChild(body); el.appendChild(close);
    const remove = () => { el.classList.add('is-leaving'); setTimeout(() => el.remove(), 220); };
    close.onclick = remove;
    stack.appendChild(el);
    // Long messages and errors stay until they are closed
    const sticky = kind === 'error' || kind === 'warn' || text.length > 180 || text.includes('\n\n');
    if(!sticky) setTimeout(remove, 4500 + Math.min(text.length * 30, 4000));
    while(stack.children.length > 4) stack.removeChild(stack.firstChild);
}
if(typeof window !== 'undefined' && window.document) window.alert = showToast;

function setAvatar(name) {
    const el = document.getElementById('user-avatar');
    if(!el) return;
    const clean = String(name || '').split('\\').pop().split('@')[0];
    const parts = clean.split(/[.\s_-]+/).filter(Boolean);
    el.textContent = ((parts[0] || '?')[0] + (parts[1] ? parts[1][0] : '')).toUpperCase();
}

document.addEventListener("DOMContentLoaded", async () => {
    setLanguage(initialLanguage(), false);
    applyTheme(themePref());
    try { window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if (themePref() === 'system') applyTheme('system'); }); } catch(e) {}
    i18nWatch();
    await loadPublicConfig();
    await checkExistingSession();
    if (!appVisible()) showSessionEndedNotice();
});

async function checkExistingSession() {
    try {
        const res = await fetch('/api/me');
        if(res.ok) {
            const data = await res.json();
            currentUserRole = data.role;
            currentLoggedInUsername = data.user.toLowerCase();
            document.getElementById('login-screen').classList.add('hidden');
            document.getElementById('app-screen').classList.remove('hidden');
            document.getElementById('user-display').textContent = data.user;
            setAvatar(data.user);
            document.getElementById('role-display').textContent = data.role;
            showDirectory(data.directory);
            startIdleWatch(data.idleMinutes);
        startDashAutoRefresh();
            
            setupRoleVisibility(data.role);
            checkNews();
            await refreshAllLdapData();
        }
    } catch(e) {}
}

function setupRoleVisibility(role) {
    const offboardConfigBox = document.getElementById('offboard-admin-config');
    const pwdresetConfigBox = document.getElementById('pwdreset-admin-config');
    const usermgmtConfigBox = document.getElementById('usermgmt-admin-config');
    const smtpReadonlyNotice = document.getElementById('smtp-readonly-notice');
    const smtpActionButtons = document.getElementById('smtp-action-buttons');
    const smtpInputs = document.querySelectorAll('#tab-smtp input, #tab-smtp select');
    const navDelete = document.getElementById('nav-delete');
    if(navDelete) navDelete.style.display = role === "Administrator" ? '' : 'none';
    const navReports = document.getElementById('nav-reports');
    if(navReports) navReports.style.display = role === "Administrator" ? '' : 'none';
    const navCert = document.getElementById('nav-cert');
    if(navCert) navCert.style.display = role === "Administrator" ? '' : 'none';
    const navProcessing = document.getElementById('nav-processing');
    if(navProcessing) navProcessing.style.display = role === "Administrator" ? '' : 'none';
    const navDiagnose = document.getElementById('nav-diagnose');
    if(navDiagnose) navDiagnose.style.display = role === "Administrator" ? '' : 'none';
    // The structure of the whole domain (all OUs and groups) is for administrators only
    const navInfra = document.getElementById('nav-infra');
    if(navInfra) navInfra.style.display = role === "Administrator" ? '' : 'none';
    // Support card on the start page: only administrators see it
    const startCoffee = document.getElementById('start-coffee');
    if(startCoffee) startCoffee.style.display = role === "Administrator" ? '' : 'none';
    // Only an administrator reads the SMTP settings (the server refuses them to operators)
    const navSmtp = document.getElementById('nav-smtp');
    if(navSmtp) navSmtp.style.display = role === "Administrator" ? '' : 'none';
    // Start page: the deletion card needs the deletion list, which only administrators get
    const dashDelete = document.getElementById('dash-delete');
    if(dashDelete) dashDelete.style.display = role === "Administrator" ? '' : 'none';

    if(role !== "Administrator") {
        document.getElementById('btn-new-tpl').classList.add('hidden');
        const exBox = document.getElementById('exchange-admin-config');
        if(exBox) exBox.classList.add('hidden');
        if(offboardConfigBox) offboardConfigBox.classList.add('hidden');
        if(pwdresetConfigBox) pwdresetConfigBox.classList.add('hidden');
        if(usermgmtConfigBox) usermgmtConfigBox.classList.add('hidden');
        
        if(smtpReadonlyNotice) smtpReadonlyNotice.classList.remove('hidden');
        if(smtpActionButtons) smtpActionButtons.classList.add('hidden');
        smtpInputs.forEach(el => el.disabled = true);
    } else {
        if(offboardConfigBox) offboardConfigBox.classList.remove('hidden');
        const exBoxAdmin = document.getElementById('exchange-admin-config');
        if(exBoxAdmin) exBoxAdmin.classList.remove('hidden');
        if(pwdresetConfigBox) pwdresetConfigBox.classList.remove('hidden');
        if(usermgmtConfigBox) usermgmtConfigBox.classList.remove('hidden');
        
        if(smtpReadonlyNotice) smtpReadonlyNotice.classList.add('hidden');
        if(smtpActionButtons) smtpActionButtons.classList.remove('hidden');
        smtpInputs.forEach(el => el.disabled = false);
    }
}

// Only what the opened section needs is loaded. Settings come from small local files (fast),
// the account lists from the DC - the server reads those from its cache for up to 60 seconds
// per session. force=true ("Aktualisieren", "Neu einlesen") always reads fresh from the DC.
let currentTab = 'start';

// Every request to the server shows the progress bar (after a short delay). Bare fetch() calls in this
// script use window.fetch, so wrapping it once covers all modules.
let apiPending = 0;
let apiBarTimer = null;
function apiBusy(delta) {
    apiPending = Math.max(0, apiPending + delta);
    const bar = document.getElementById('api-progress');
    if(!bar) return;
    if(apiPending > 0) {
        if(!apiBarTimer && !bar.classList.contains('is-on')) {
            apiBarTimer = setTimeout(() => {
                apiBarTimer = null;
                if(apiPending > 0) { bar.classList.add('is-on'); bar.setAttribute('aria-hidden', 'false'); }
            }, 250);
        }
    } else {
        if(apiBarTimer) clearTimeout(apiBarTimer);
        apiBarTimer = null;
        bar.classList.remove('is-on');
        bar.setAttribute('aria-hidden', 'true');
    }
}
function wrapFetchForProgress(win) {
    if(!win || typeof win.fetch !== 'function' || win.__samonboardingFetch) return;
    const original = win.fetch.bind(win);
    win.__samonboardingFetch = true;
    win.fetch = (input, init) => {
        const url = String((input && input.url) || input || '');
        const track = url.startsWith('/api/') && !url.startsWith('/api/me');  // not the keep-alive ping
        if(track) apiBusy(1);
        const done = () => { if(track) apiBusy(-1); };
        return original(input, init).then(r => { done(); return r; }, e => { done(); throw e; });
    };
}
if(typeof window !== 'undefined') wrapFetchForProgress(window);
// Protection against double submission (double click, Enter + click): the same action never runs twice at once
const busyActions = new Set();
async function guarded(key, fn) {
    if(busyActions.has(key)) return;
    busyActions.add(key);
    try { return await fn(); } finally { busyActions.delete(key); }
}
// An error while loading one section must not prevent the others
async function safeLoad(fn, ...args) {
    try { await fn(...args); } catch(e) { console.warn('Laden fehlgeschlagen:', e); }
}
const INFRA_TABS = new Set(['hire', 'templates', 'infra', 'usermgmt', 'offboard', 'pwdreset', 'delete']);
const TAB_LISTS = {
    start: force => loadDashboard(force),
    usermgmt: force => loadUserMgmtUsers(force),
    offboard: async force => { await loadOffboardingUsers(force); await loadOffboardRecords(); },
    pwdreset: force => loadPwdResetUsers(force),
    delete: async force => { await loadDeletionUsers(force); await resumeDeletionJob(); },
};
function freshQuery(force) { return force === true ? '?frisch=1' : ''; }
async function refreshAllLdapData(force) {
    force = force === true;
    // The start page needs none of the settings below: its counters start at once and in parallel,
    // so they are visible right after sign-in instead of after OUs, groups and templates
    const dashboard = currentTab === 'start' ? safeLoad(loadDashboard, force) : null;
    // The page's own account list is what the user waits for: it starts at once, in parallel with the
    // settings below (the tables do not depend on them)
    const loadList = currentTab === 'start' ? null : TAB_LISTS[currentTab];
    const list = loadList ? safeLoad(loadList, force) : null;
    const settings = (async () => {
        // The AD structure is the largest query: only the pages that show or edit OUs/groups load it
        // (templates, onboarding, AD structure and the OU settings of the lists). The OU trees of the
        // settings need it first; the small settings files then load side by side.
        if(INFRA_TABS.has(currentTab)) await safeLoad(loadInfrastructure, force);
        await Promise.all([
            safeLoad(loadTemplates),
            currentUserRole === "Administrator" ? safeLoad(loadExchangeConfig) : null,
            safeLoad(loadOffboardingConfig),
            safeLoad(loadPwdResetConfig),
            safeLoad(loadUserMgmtConfig),
            safeLoad(loadSmtpConfig),
            safeLoad(loadDeletionConfig),
        ]);
    })();
    await Promise.all([dashboard, list, settings]);
    await Promise.all([safeLoad(loadReferenceCheck, force), safeLoad(loadHostNotices)]);
}

// Operational notes (administrators only): an outdated docker-compose.yml, a newer version on GitHub
async function loadHostNotices() {
    const box = document.getElementById('host-notice');
    if(!box) return;
    if(currentUserRole !== "Administrator") { box.classList.add('hidden'); return; }
    let notices = [];
    try {
        const res = await fetch('/api/host-notices');
        if(!res.ok) { box.classList.add('hidden'); return; }
        notices = ((await res.json()) || {}).notices || [];
    } catch(e) { box.classList.add('hidden'); return; }
    const parts = [];
    const compose = notices.find(n => n.kind === 'compose');
    if(compose) parts.push('<p class="font-semibold mb-1"><i class="fa-solid fa-circle-info mr-1"></i> <span>Die docker-compose.yml auf dem Server ist veraltet.</span></p>'
        + '<p class="text-xs"><span>Stand der Datei:</span> <span translate="no">' + esc(String(compose.have || '–')) + '</span>, <span>benötigt:</span> <span translate="no">' + esc(String(compose.need)) + '</span>. '
        + '<span>Abhilfe: im Ordner der docker-compose.yml „sh update.sh“ ausführen – oder die docker-compose.yml aus dem aktuellen Release herunterladen und „docker compose up -d“ ausführen. Die .env und die Daten bleiben unverändert.</span></p>');
    const update = notices.find(n => n.kind === 'update');
    if(update) parts.push(updateNoticeHtml(update));
    if(notices.some(n => n.kind === 'offboarding-target-nested')) parts.push('<p class="font-semibold mb-1"><i class="fa-solid fa-circle-info mr-1"></i> <span>Die OU für offgeboardete Konten liegt in einer Quell-OU.</span></p>'
        + '<p class="text-xs leading-6"><span>Offgeboardete Konten erscheinen dann weiter in den Listen und können erneut offgeboardet werden. Bitte unter „Austritt“ eine OU außerhalb der Quell-OUs wählen.</span></p>');
    if(notices.some(n => n.kind === 'ldaps-unverified')) parts.push('<p class="font-semibold mb-1"><i class="fa-solid fa-shield-halved mr-1"></i> <span>Das Zertifikat des Domain Controllers wird nicht geprüft.</span></p>'
        + '<p class="text-xs leading-6"><span>Die Verbindung läuft über LDAPS ohne Zertifikatsprüfung (LDAP_CERT_MODE=trust): Ein Gerät, das sich im Netz als Domain Controller ausgibt, könnte die Passwörter der Angemeldeten mitlesen. Abhilfe: in der .env</span> '
        + commandHtml('LDAP_CERT_MODE=auto') + ' <span>setzen (Zertifikat beim ersten Kontakt merken) und</span> ' + commandHtml('sudo docker compose up -d') + ' <span>ausführen (siehe README, Abschnitt Active Directory).</span></p>');
    const pending = notices.find(n => n.kind === 'dc-pending');
    if(pending) parts.push('<p class="font-semibold mb-1"><i class="fa-solid fa-server mr-1"></i> <span>Ein weiterer Domain Controller wartet auf Freigabe.</span></p>'
        + '<p class="text-xs leading-6"><span>Er hat ein selbst ausgestelltes Zertifikat. Bitte unter Einstellungen → Zertifikat (Vertrauenswürdige DC-Zertifikate) den Fingerabdruck mit dem Zertifikat auf dem DC vergleichen und ihn freigeben oder verwerfen.</span></p>');
    const html = parts.join('<hr class="my-3 border-sky-500/30">');
    if(!html) { box.classList.add('hidden'); box.innerHTML = ''; box.dataset.html = ''; return; }
    if(box.dataset.html !== html) { box.dataset.html = html; box.innerHTML = html; }  // do not re-announce unchanged notes
    box.classList.remove('hidden');
}

// Newer version on GitHub. Only version numbers come from the server; the link is built here and checked.
const RELEASE_PAGE = 'https://github.com/soleil0815/samonboarding' + '/releases/tag/v';
const RELEASE_RE = /^\d+\.\d+\.\d+(-s\d+)?$/;
const LINE_RE = /^\d+\.\d+$/;
function releaseLink(version) {
    return '<a class="underline hover:no-underline" href="' + esc(RELEASE_PAGE + version) + '" target="_blank" rel="noopener noreferrer"><span>Was ist neu?</span></a>';
}
function commandHtml(text) {
    // wraps only between the parts of a command line ("a && b"), never inside "up -d" or a version number
    const parts = String(text).split(' && ').map(p => '<span class="whitespace-nowrap">' + esc(p) + '</span>');
    return '<code translate="no" class="font-mono text-[11px] px-1.5 py-0.5 rounded bg-sky-500/10 border border-sky-500/30 inline-block max-w-full align-middle leading-4">' + parts.join(' &amp;&amp; ') + '</code>';
}
function updateNoticeHtml(n) {
    const latest = RELEASE_RE.test(String(n.latest || '')) ? n.latest : '';
    const outside = RELEASE_RE.test(String(n.outside || '')) ? n.outside : '';
    const target = String(n.outsideTarget || '');
    const line = LINE_RE.test(target) || RELEASE_RE.test(target) ? target : '';
    const installed = esc(String(n.installed || ''));
    let html = '';
    if(latest) {
        html += '<p class="font-semibold mb-1"><i class="fa-solid fa-circle-arrow-up mr-1"></i> '
            + '<span>' + (n.level === 'security' ? 'Sicherheitsupdate verfügbar:' : 'Neue Version verfügbar:') + '</span> <span translate="no">' + esc(latest) + '</span></p>'
            + '<p class="text-xs mb-2"><span>Installiert:</span> <span translate="no">' + installed + '</span>. '
            + (n.level === 'security' ? '<span>Gleiches Programm, aktualisierte Pakete mit Sicherheitskorrekturen.</span> ' : '')
            + releaseLink(latest) + '</p>';
        if(n.switch) {
            html += '<p class="text-xs leading-6"><span>Die .env legt genau eine Version fest (SAMONBOARDING_VERSION). Wechseln mit:</span> ' + commandHtml('sudo sh update.sh --version ' + latest) + '</p>';
        } else {
            html += '<p class="text-xs leading-6"><span>Aktualisieren im Ordner der docker-compose.yml:</span> ' + commandHtml('sudo sh update.sh')
                + ' <span>oder</span> ' + commandHtml('docker compose pull && docker compose up -d') + '</p>';
        }
    }
    if(outside && line) {
        html += '<p class="text-xs leading-6' + (latest ? ' mt-2' : '') + '">'
            + (latest ? '' : '<i class="fa-solid fa-circle-arrow-up mr-1"></i> ')
            + '<span>Neuere Versionsreihe außerhalb der festen Version (SAMONBOARDING_VERSION):</span> <span translate="no">' + esc(outside) + '</span>. '
            + releaseLink(outside) + ' <span>Wechseln mit:</span> ' + commandHtml('sudo sh update.sh --version ' + line) + '</p>';
    }
    return html;
}

// Settings refer to OUs/groups by DN. If one of them was renamed, moved or deleted in AD,
// the program shows a note here (administrators only, checked via the objectGUID).
const REF_KINDS = {moved: 'umbenannt oder verschoben', replaced: 'gelöscht und neu angelegt (anderes Objekt)', missing: 'nicht mehr vorhanden'};
async function loadReferenceCheck(force) {
    const box = document.getElementById('ref-warning');
    if(!box) return;
    if(currentUserRole !== "Administrator") { box.classList.add('hidden'); return; }
    let problems = [];
    try {
        const res = await fetch('/api/references' + freshQuery(force));
        if(!res.ok) { box.classList.add('hidden'); return; }
        problems = ((await res.json()) || {}).problems || [];
    } catch(e) { box.classList.add('hidden'); return; }
    if(!problems.length) { box.classList.add('hidden'); box.innerHTML = ''; box.dataset.html = ''; return; }
    const fixable = problems.some(p => p.kind !== 'missing');
    const html = '<p class="font-semibold mb-2"><i class="fa-solid fa-triangle-exclamation mr-1"></i> <span>Einstellungen verweisen auf geänderte OUs oder Gruppen</span></p>'
        + '<ul class="space-y-2 mb-3">' + problems.map(p => '<li' + (p.kind === 'replaced' ? ' data-replaced="' + esc(p.dn) + '"' : '') + '><span translate="no" class="font-mono text-xs break-all">' + esc(p.dn) + '</span> – <span>' + esc(REF_KINDS[p.kind] || p.kind) + '</span>'
            + (p.newDn ? '<br><span>Neu:</span> <span translate="no" class="font-mono text-xs break-all">' + esc(p.newDn) + '</span>' : '')
            + '<ul class="text-xs text-amber-300/80 ml-4 list-disc">' + (p.where || []).map(w => '<li><span>' + esc(w.label) + '</span>' + (w.template ? ' <span translate="no">„' + esc(w.template) + '“</span>' : '') + '</li>').join('') + '</ul></li>').join('') + '</ul>'
        + (fixable ? '<button data-on-click="repairReferences()" class="px-3 py-1.5 bg-amber-500/20 border border-amber-500/50 rounded-lg text-xs font-medium hover:bg-amber-500/30">Neue Namen übernehmen</button> ' : '')
        + (problems.some(p => p.kind === 'missing') ? '<span class="text-xs text-amber-300/80">Nicht mehr vorhandene Objekte bitte in den Einstellungen bzw. im Template von Hand ersetzen.</span>' : '');
    if(box.dataset.html !== html) { box.dataset.html = html; box.innerHTML = html; }  // otherwise the screen reader reads it out again on every change
    box.classList.remove('hidden');
}
let repairBusy = false;
async function repairReferences() {
    if(repairBusy) return;
    const box = document.getElementById('ref-warning');
    const replaced = [...(box ? box.querySelectorAll('[data-replaced]') : [])].map(el => el.dataset.replaced);
    if(replaced.length && !confirm('Diese Objekte wurden gelöscht und unter gleichem Namen neu angelegt. Das neue Objekt übernehmen?\n\n' + replaced.join('\n'))) return;
    repairBusy = true;
    try {
        const res = await fetch('/api/references/repair', {method: 'POST'});
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showToast(detailText(data.detail) || 'Verweise konnten nicht angepasst werden.', 'error'); return; }
        showToast('Verweise angepasst: ' + (data.fixed || []).length, 'success');
        // e.g. the OU for offboarded accounts would end up inside a source OU: that setting was left unchanged
        const skipped = data.skipped || [];
        if(skipped.length) alert(skipped.map(s => s.dn + ': ' + tr(s.skipped)).join('\n'));
        await refreshAllLdapData(true);
    } catch(e) {
        showToast('Verweise konnten nicht angepasst werden.', 'error');
    } finally { repairBusy = false; }
}

async function loadPublicConfig() {
    try {
        const res = await fetch('/api/public-config');
        if(res.ok) {
            const cfg = await res.json();
            if (cfg && cfg.domain) {
                document.getElementById('login-domain-text').textContent = cfg.domain;
                document.getElementById('header-domain-text').textContent = cfg.domain;
                document.title = cfg.domain + " - SAMONBOARDING v" + "__APP_VERSION__";
            }
            if (cfg && cfg.idleMinutes) {
                document.getElementById('login-session-hint').textContent = `Verschlüsselte Verbindung. Abmeldung nach ${Number(cfg.idleMinutes)} Minuten ohne Aktivität.`;
            }
        }
    } catch(e) {}
}

let adData = { ous: [], groups: [], users: [], countries: [] };
let templates = [];
let lastCreatedUser = {};

// The sign-in is a real form (button and Enter submit it), so that browsers recognise it and offer to save the
// password. It is still sent in the background - the page does not reload.
function submitLogin(event) {
    if(event && event.preventDefault) event.preventDefault();
    performLogin();
}

// Tell the browser that the sign-in worked: Chrome and Edge then offer to save the password (Firefox and Safari
// recognise the submitted form). Only after a successful sign-in - a wrong password is never offered for saving.
function rememberLogin(username, password) {
    try {
        if(typeof window !== 'undefined' && window.PasswordCredential && navigator.credentials && navigator.credentials.store) {
            navigator.credentials.store(new window.PasswordCredential({id: username, password, name: username})).catch(() => {});
        }
    } catch(e) { /* not supported - the form detection of the browser remains */ }
}

// ---------------------------------------------------------------
// Session: logout after inactivity (the server also checks on its own)
// ---------------------------------------------------------------
let idleLimitMs = 30 * 60000;
let lastActivity = Date.now();
let lastKeepAlive = Date.now();
let idleTimer = null;
let sessionEnding = false;

function appVisible() {
    const app = document.getElementById('app-screen');
    return !!app && !app.classList.contains('hidden');
}

// Several tabs share one session: activity in one tab counts for all (otherwise a forgotten tab
// would, after 30 minutes, also log out the tab that is currently in use)
const ACTIVITY_KEY = 'samonboarding.activity';
let lastShared = 0;
function sharedActivity() {
    try { return Number(localStorage.getItem(ACTIVITY_KEY)) || 0; } catch(e) { return 0; }
}

function noteActivity() {
    lastActivity = Date.now();
    if (lastActivity - lastShared > 10000) {
        lastShared = lastActivity;
        try { localStorage.setItem(ACTIVITY_KEY, String(lastActivity)); } catch(e) {}
    }
    // Whoever is active (e.g. filling in a long form) also stays logged in on the server
    if (appVisible() && lastActivity - lastKeepAlive > 5 * 60000) {
        lastKeepAlive = lastActivity;
        fetch('/api/me').catch(() => {});
    }
}

function startIdleWatch(minutes) {
    idleLimitMs = Math.max(1, Number(minutes) || 30) * 60000;
    lastActivity = lastKeepAlive = Date.now();
    if (idleTimer) return;
    ['pointerdown', 'keydown', 'wheel', 'touchstart', 'mousemove'].forEach(ev => document.addEventListener(ev, noteActivity, {passive: true}));
    idleTimer = setInterval(() => {
        if (appVisible() && Date.now() - Math.max(lastActivity, sharedActivity()) > idleLimitMs) sessionEnded(true);
    }, 15000);
}

async function sessionEnded(idle) {
    if (sessionEnding) return;
    sessionEnding = true;
    if (idle) { try { await fetch('/api/logout', {method: 'POST'}); } catch(e) {} }
    // Name the minutes only for inactivity; otherwise (maximum duration, logout in another tab) a general message
    try { sessionStorage.setItem('samonboarding.ended', idle ? String(Math.round(idleLimitMs / 60000)) : '0'); } catch(e) {}
    leavingOnPurpose = true;
    location.reload();
}

function showSessionEndedNotice() {
    let minutes = null;
    try { minutes = sessionStorage.getItem('samonboarding.ended'); sessionStorage.removeItem('samonboarding.ended'); } catch(e) {}
    if (minutes === '0') showToast('Ihre Sitzung ist beendet. Bitte erneut anmelden.', 'info');
    else if (minutes) showToast(`Sie wurden abgemeldet, weil ${minutes} Minuten lang nichts passiert ist.`, 'info');
}

// Sign-in takes a moment (bind and role check at the DC): show that something is happening
function setLoginBusy(on) {
    const btn = document.getElementById('btn-login');
    if(btn) {
        btn.disabled = on;
        btn.setAttribute('aria-busy', on ? 'true' : 'false');
        btn.innerHTML = on ? '<i class="fa-solid fa-circle-notch fa-spin mr-2" aria-hidden="true"></i><span>Anmeldung läuft …</span>' : '<span>Anmelden</span>';
    }
    const status = document.getElementById('login-status');
    if(status) status.classList.toggle('hidden', !on);
}

async function performLogin() {
    const btn = document.getElementById('btn-login');
    if(btn && btn.disabled) return;
    const username = document.getElementById('login-user').value;
    const password = document.getElementById('login-pass').value;
    setLoginBusy(true);
    let res;
    try {
        res = await fetch('/api/login', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({username, password}) });
    } catch(e) {
        setLoginBusy(false);
        alert('Der Server ist nicht erreichbar.');
        return;
    }
    setLoginBusy(false);
    if(res.ok) {
        const data = await res.json();
        rememberLogin(username, password);
        document.getElementById('login-pass').value = '';  // the password does not stay in the page
        currentUserRole = data.role;
        currentLoggedInUsername = data.user.toLowerCase();
        document.getElementById('login-screen').classList.add('hidden');
        document.getElementById('app-screen').classList.remove('hidden');
        document.getElementById('user-display').textContent = data.user;
        setAvatar(data.user);
        document.getElementById('role-display').textContent = data.role;
        showDirectory(data.directory);
        startIdleWatch(data.idleMinutes);
        startDashAutoRefresh();
        
        setupRoleVisibility(data.role);
        checkNews();
        await refreshAllLdapData();
    } else { 
        // e.g. a reverse proxy answering with an HTML error page: still show a message
        const err = await res.json().catch(() => ({}));
        alert(detailText(err.detail) || "Login fehlgeschlagen.", 'error');
    }
}

async function loadSmtpConfig() {
    const res = await fetch('/api/smtp-config');
    if(res.ok) {
        const cfg = await res.json();
        document.getElementById('smtp-enabled').checked = cfg.enabled;
        document.getElementById('smtp-displayname').value = cfg.displayName || '';
        document.getElementById('smtp-host').value = cfg.host || '';
        document.getElementById('smtp-port').value = cfg.port || 587;
        document.getElementById('smtp-user').value = cfg.username || '';
        document.getElementById('smtp-pass').value = cfg.password || '';
        document.getElementById('smtp-from').value = cfg.fromEmail || '';
        document.getElementById('smtp-cc').value = cfg.ccRecipients || '';
        document.getElementById('smtp-tls').value = cfg.tlsMode || 'Auto';
        document.getElementById('smtp-notify-offboarding').checked = cfg.notifyOffboarding || false;
        document.getElementById('smtp-notify-pwdreset').checked = cfg.notifyPwdReset || false;
        document.getElementById('smtp-notify-usermgmt').checked = cfg.notifyUserMgmt || false;
        document.getElementById('smtp-notify-deletion').checked = cfg.notifyDeletion || false;
    }
}

function smtpFormData() {
    return {
        enabled: document.getElementById('smtp-enabled').checked,
        displayName: document.getElementById('smtp-displayname').value,
        host: document.getElementById('smtp-host').value,
        port: parseInt(document.getElementById('smtp-port').value) || 587,
        username: document.getElementById('smtp-user').value,
        password: document.getElementById('smtp-pass').value,
        fromEmail: document.getElementById('smtp-from').value,
        ccRecipients: document.getElementById('smtp-cc').value,
        tlsMode: document.getElementById('smtp-tls').value,
        notifyOffboarding: document.getElementById('smtp-notify-offboarding').checked,
        notifyPwdReset: document.getElementById('smtp-notify-pwdreset').checked,
        notifyUserMgmt: document.getElementById('smtp-notify-usermgmt').checked,
        notifyDeletion: document.getElementById('smtp-notify-deletion').checked
    };
}

// With notifications on (and always for the test mail) a server and a valid sender address are needed - the
// server checks the same
const SMTP_ADDRESS_RE = /^[^@\s,;<>"]+@[^@\s,;<>"]+$/;
function checkSmtpForm(data, sending) {
    const problems = [];
    if(sending || data.enabled) {
        if(!String(data.host || '').trim()) problems.push(['smtp-host', 'Bitte den SMTP-Server eintragen.']);
        if(!SMTP_ADDRESS_RE.test(String(data.fromEmail || '').trim())) problems.push(['smtp-from', 'Bitte eine gültige Absender-Adresse eintragen.']);
    }
    return showFieldErrors(['smtp-host', 'smtp-from'], problems);
}

function saveSmtpConfig() { return busyRun('smtp-save', 'btn-save-smtp', 'Wird gespeichert …', _saveSmtpConfig); }
async function _saveSmtpConfig() {
    if(currentUserRole !== "Administrator") return alert("Keine Berechtigung.");
    const data = smtpFormData();
    if(!checkSmtpForm(data, false)) return;
    const res = await fetch('/api/smtp-config', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) });
    if(res.ok) {
        alert("SMTP-Einstellungen erfolgreich gespeichert!");
    } else {
        const err = await res.json().catch(() => ({}));
        alert(detailText(err.detail) || "Fehler beim Speichern der SMTP-Einstellungen.", 'error');
    }
}

const MAIL_MODES = ['required', 'optional', 'exchange', 'cloud'];

function currentMailMode() {
    const sel = document.getElementById('hire-template');
    const tpl = templates.find(t => t.id == (sel ? sel.value : null));
    return tpl && MAIL_MODES.includes(tpl.mailMode) ? tpl.mailMode : 'required';
}

function applyMailMode() {
    const mode = currentMailMode();
    const box = document.getElementById('hire-mail-box');
    const input = document.getElementById('hire-mail');
    const label = document.getElementById('lbl-mail-onboard');
    if(!box || !input) return;
    const hidden = mode === 'exchange' || mode === 'cloud';
    box.classList.toggle('hidden', hidden);
    input.required = mode === 'required';
    if(label) label.textContent = mode === 'required' ? 'E-Mail-Adresse *' : 'E-Mail-Adresse (optional)';
    if(hidden) input.value = '';
    if(mode !== 'required') clearFieldError('hire-mail');
}

function exchangeFormData() {
    return {
        enabled: document.getElementById('ex-enabled').checked,
        server: document.getElementById('ex-server').value.trim(),
        port: parseInt(document.getElementById('ex-port').value) || 443,
        ssl: document.getElementById('ex-ssl').checked,
        verifyCert: document.getElementById('ex-verify').checked,
        auth: document.getElementById('ex-auth').value,
        database: document.getElementById('ex-db').value.trim(),
        domainController: document.getElementById('ex-dc').value.trim()
    };
}

async function loadExchangeConfig() {
    try {
        const res = await fetch('/api/exchange-config');
        if(!res.ok) return;
        const c = await res.json();
        document.getElementById('ex-enabled').checked = !!c.enabled;
        document.getElementById('ex-server').value = c.server || '';
        document.getElementById('ex-port').value = c.port || 443;
        document.getElementById('ex-ssl').checked = c.ssl !== false;
        document.getElementById('ex-verify').checked = c.verifyCert !== false;
        document.getElementById('ex-auth').value = c.auth || 'negotiate';
        document.getElementById('ex-db').value = c.database || '';
        document.getElementById('ex-dc').value = c.domainController || '';
        document.getElementById('ex-status').textContent = c.verifyCert === false ? 'Achtung: Die Zertifikatsprüfung ist ausgeschaltet.' : '';
    } catch(e) {}
}

function saveExchangeConfig() { return busyRun('exchange-save', 'btn-save-exchange', 'Wird gespeichert …', _saveExchangeConfig); }
async function _saveExchangeConfig() {
    if(currentUserRole !== "Administrator") return alert("Keine Berechtigung.");
    const res = await fetch('/api/exchange-config', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(exchangeFormData()) });
    const result = await res.json().catch(() => ({}));
    if(res.ok) {
        alert("Exchange-Einstellungen gespeichert!");
        await loadExchangeConfig();
    } else {
        alert(detailText(result.detail) || "Fehler beim Speichern.", 'error');
    }
}

function testExchangeConfig() { return busyRun('exchange-test', 'btn-test-exchange', 'Wird geprüft …', _testExchangeConfig); }
async function _testExchangeConfig() {
    if(currentUserRole !== "Administrator") return alert("Keine Berechtigung.");
    const status = document.getElementById('ex-status');
    status.textContent = 'Verbindung wird geprüft...';
    let res, result;
    try {
        res = await fetch('/api/exchange-config/test', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(exchangeFormData()) });
        result = await res.json();
    } catch(e) {
        status.textContent = 'Verbindungsfehler.';
        return;
    }
    status.textContent = res.ok ? (result.message || 'Verbindung steht.') : (detailText(result.detail) || 'Verbindung fehlgeschlagen.');
}

async function loadMailDetect() {
    const box = document.getElementById('tpl-mail-detect');
    if(!box) return;
    let d = {};
    try {
        const res = await fetch('/api/onboarding-config/detect');
        if(res.ok) d = await res.json();
    } catch(e) {}
    const found = [];
    if(d.exchange) found.push('Exchange');
    if(d.entra) found.push('Azure/Entra-Synchronisation (MSOL_-Konto)');
    if(found.length) box.textContent = 'Erkannt: ' + found.join(' und ') + '. Empfehlung: „Exchange im eigenen Haus“ bzw. „Microsoft 365“.';
    else if(d.exchange === false && d.entra === false) box.textContent = 'Weder Exchange noch Azure/Entra-Synchronisation erkannt. Empfehlung: „Eigener Mailserver“.';
    else box.textContent = 'Automatische Erkennung nicht möglich (fehlende Rechte). Bitte selbst entscheiden.';
}

// Show the OU list: DNs are data (do not translate), the note shown without OUs is translated
function setOuSummary(el, dns) {
    if(!el) return;
    el.setAttribute('translate', dns.length ? 'no' : 'yes');
    el.textContent = dns.length ? dns.join(' | ') : 'Keine konfiguriert';
}

async function loadOffboardingConfig() {
    const res = await fetch('/api/offboarding-config');
    if(res.ok) {
        const cfg = await res.json();
        const srcSel = document.getElementById('off-cfg-source');
        const tgtSel = document.getElementById('off-cfg-target');
        const sourcesBadge = document.getElementById('off-summary-sources');
        const targetBadge = document.getElementById('off-summary-target');

        const sources = cfg.sourceOus || [];
        if(srcSel) adTreeSetSelected(srcSel.id, sources);
        if(tgtSel) tgtSel.value = cfg.targetOu || '';

        if(sourcesBadge) setOuSummary(sourcesBadge, sources);
        if(targetBadge) setOuSummary(targetBadge, cfg.targetOu ? [cfg.targetOu] : []);
    }
}

function saveOffboardingConfig() { return busyRun('offboard-config', 'btn-save-offboard', 'Wird gespeichert …', _saveOffboardingConfig); }
async function _saveOffboardingConfig() {
    const srcSel = document.getElementById('off-cfg-source');
    const sourceOus = srcSel ? adTreeGetSelected(srcSel.id) : [];

    const data = {
        sourceOus: sourceOus,
        targetOu: document.getElementById('off-cfg-target').value
    };
    const res = await fetch('/api/offboarding-config', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) });
    if(res.ok) {
        alert("Offboarding-Konfiguration erfolgreich gespeichert!");
        await refreshAllLdapData();
    } else {
        const err = await res.json().catch(() => ({}));
        alert(detailText(err.detail) || "Fehler beim Speichern der Konfiguration.", 'error');
    }
}

async function loadPwdResetConfig() {
    const res = await fetch('/api/pwdreset-config');
    if(res.ok) {
        const cfg = await res.json();
        const srcSel = document.getElementById('pwdreset-cfg-source');
        const sourcesBadge = document.getElementById('pwdreset-summary-sources');

        const sources = cfg.sourceOus || [];
        if(srcSel) adTreeSetSelected(srcSel.id, sources);
        if(sourcesBadge) setOuSummary(sourcesBadge, sources);
    }
}

function savePwdResetConfig() { return busyRun('pwdreset-config', 'btn-save-pwdreset', 'Wird gespeichert …', _savePwdResetConfig); }
async function _savePwdResetConfig() {
    const srcSel = document.getElementById('pwdreset-cfg-source');
    const sourceOus = srcSel ? adTreeGetSelected(srcSel.id) : [];

    const data = { sourceOus: sourceOus };
    const res = await fetch('/api/pwdreset-config', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) });
    if(res.ok) {
        alert("Passwort-Reset Konfiguration erfolgreich gespeichert!");
        await refreshAllLdapData();
    } else {
        const err = await res.json().catch(() => ({}));
        alert(detailText(err.detail) || "Fehler beim Speichern der Konfiguration.", 'error');
    }
}

async function loadUserMgmtConfig() {
    const res = await fetch('/api/usermgmt-config');
    if(res.ok) {
        const cfg = await res.json();
        const srcSel = document.getElementById('usermgmt-cfg-source');
        const tgtSel = document.getElementById('usermgmt-cfg-target');
        const grpSel = document.getElementById('usermgmt-cfg-groupou');

        const sources = cfg.sourceOus || [];
        const targets = cfg.targetOus || [];
        const groupOus = cfg.groupOus || [];
        globalAllowedTargetOus = targets;

        if(srcSel) adTreeSetSelected(srcSel.id, sources);
        if(tgtSel) adTreeSetSelected(tgtSel.id, targets);
        if(grpSel) adTreeSetSelected(grpSel.id, groupOus);

        setOuSummary(document.getElementById('usermgmt-summary-sources'), sources);
        setOuSummary(document.getElementById('usermgmt-summary-targets'), targets);
        setOuSummary(document.getElementById('usermgmt-summary-groups'), groupOus);
    }
}

function saveUserMgmtConfig() { return busyRun('usermgmt-config', 'btn-save-usermgmt', 'Wird gespeichert …', _saveUserMgmtConfig); }
async function _saveUserMgmtConfig() {
    const srcSel = document.getElementById('usermgmt-cfg-source');
    const tgtSel = document.getElementById('usermgmt-cfg-target');
    const grpSel = document.getElementById('usermgmt-cfg-groupou');

    const data = {
        sourceOus: srcSel ? adTreeGetSelected(srcSel.id) : [],
        targetOus: tgtSel ? adTreeGetSelected(tgtSel.id) : [],
        groupOus: grpSel ? adTreeGetSelected(grpSel.id) : []
    };

    const res = await fetch('/api/usermgmt-config', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) });
    if(res.ok) {
        alert("Benutzerverwaltungs-Konfiguration erfolgreich gespeichert!");
        await refreshAllLdapData();
    } else {
        const err = await res.json().catch(() => ({}));
        alert(detailText(err.detail) || "Fehler beim Speichern.", 'error');
    }
}

// Code audit 2026-11b: an account list that cannot be loaded says why (instead of "Lade Benutzer..." forever), and
// an empty list without configured OUs says that an administrator has to set them
function accountsText(n) { return n === 1 ? '1 Konto' : `${n} Konten`; }

async function showListProblem(tbodyId, cols, res, data) {
    const tbody = document.getElementById(tbodyId);
    if(!tbody) return;
    let text = '', hint = '';
    if(res && !res.ok) {
        let detail = '';
        try { detail = detailText((await res.json()).detail); } catch(e) { detail = ''; }
        text = typeof detail === 'string' && detail ? detail : 'Die Liste konnte nicht geladen werden.';
        hint = 'Später erneut versuchen oder die Seite neu laden.';
    } else if(data && data.warning && !(data.users || []).length) {
        text = data.warning;
        hint = currentUserRole === 'Administrator' ? 'Die OUs werden oben auf dieser Seite eingestellt.' : 'Bitte einen Administrator bitten, die OUs einzustellen.';
    }
    if(!text) return;
    tbody.innerHTML = `<tr><td colspan="${cols}" class="p-6 text-center text-amber-300/90"><i class="fa-solid fa-circle-exclamation mr-1" aria-hidden="true"></i> <span>${esc(text)}</span><div class="text-slate-500 text-xs mt-1">${esc(hint)}</div></td></tr>`;
}

async function loadUserMgmtUsers(force) {
    const res = await fetch('/api/usermgmt/users' + freshQuery(force));
    if(!res.ok) return showListProblem('usermgmt-user-list', 5, res);
    const data = await res.json();
    cachedUserMgmtUsers = data.users || [];
    renderUserMgmtTable(cachedUserMgmtUsers);
    showListProblem('usermgmt-user-list', 5, null, data);
}

function filterUserMgmtTable() {
    const query = document.getElementById('usermgmt-search').value.toLowerCase();
    const filtered = cachedUserMgmtUsers.filter(u => 
        u.name.toLowerCase().includes(query) || 
        u.sam.toLowerCase().includes(query) || 
        u.currentOu.toLowerCase().includes(query) ||
        u.groups.some(g => g.toLowerCase().includes(query))
    );
    renderUserMgmtTable(filtered);
}

function renderUserMgmtTable(users) {
    const tbody = document.getElementById('usermgmt-user-list');
    document.getElementById('usermgmt-count').textContent = accountsText(users.length);

    if(users.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" class="p-6 text-center text-slate-500 italic">Keine passenden Benutzer gefunden oder keine Quell-OUs konfiguriert.</td></tr>`;
        return;
    }

    let html = "";
    users.forEach(u => {
        let groupsHtml = '<span class="text-slate-500 italic">Keine</span>';
        if (u.groups && u.groups.length > 0) {
            const maxShow = 3;
            const displayed = u.groups.slice(0, maxShow).map(g => `<span class="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700 text-[10px] mr-1 inline-block my-0.5">${nt(g)}</span>`).join('');
            const overflow = u.groups.length > maxShow ? `<span class="text-[10px] text-slate-400" title="${esc(u.groups.join(', '))}">+${u.groups.length - maxShow} weitere</span>` : '';
            groupsHtml = displayed + overflow;
        }

        html += `
            <tr class="hover:bg-slate-900/40">
                <td class="p-3.5 text-slate-100 font-sans font-medium">${nt(u.name)}</td>
                <td class="p-3.5 text-cyan-400">${nt(u.sam)}</td>
                <td class="p-3.5 text-slate-300 truncate max-w-xs" title="${esc(u.currentOu)}">${nt(u.currentOu || '-')}</td>
                <td class="p-3.5 max-w-xs">${groupsHtml}</td>
                <td class="p-3.5 text-right space-x-2 whitespace-nowrap">
                    <button data-dn="${esc(u.dn)}" data-sam="${esc(u.sam)}" data-on-click="openMoveUserModal(this.dataset.dn, this.dataset.sam)" class="btn-primary px-3 py-1.5 text-white rounded-lg font-medium transition-all"><i class="fa-solid fa-folder-tree mr-1"></i> Verschieben</button>
                    <button data-dn="${esc(u.dn)}" data-sam="${esc(u.sam)}" data-on-click="openUserGroupsModal(this.dataset.dn, this.dataset.sam)" class="px-3 py-1.5 bg-amber-600 hover:bg-amber-500 text-white rounded-lg font-medium transition-all shadow"><i class="fa-solid fa-user-group mr-1"></i> Gruppen</button>
                </td>
            </tr>
        `;
    });
    tbody.innerHTML = html;
}

function esc(value) {
    return String(value === null || value === undefined ? '' : value).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]));
}

function openMoveUserModal(dn, sam) {
    document.getElementById('move-user-dn').value = dn;
    document.getElementById('move-user-name').textContent = sam || dn;
    const targetSelect = document.getElementById('move-target-ou');
    const ousToUse = adData.ous.filter(o => globalAllowedTargetOus.includes(o.dn));

    if (ousToUse.length === 0) {
        targetSelect.innerHTML = `<option value="">-- Keine Ziel-OUs vom Administrator freigegeben --</option>`;
    } else {
        targetSelect.innerHTML = ousToUse.map(ou => adOption(ou.dn, `${ou.name} (${ou.dn})`)).join('');
    }

    openModal('move-user-modal', this);
}

// An option with AD data: translate="no" on the option itself (a <span> inside <option> is dropped by the parser)
function adOption(value, text) {
    return `<option value="${esc(value)}" translate="no">${esc(text)}</option>`;
}

function submitMoveUser() { return busyRun('move', 'btn-move-submit', 'Wird verschoben …', _submitMoveUser); }
async function _submitMoveUser() {
    const userDn = document.getElementById('move-user-dn').value;
    const targetOu = document.getElementById('move-target-ou').value;

    if(!targetOu) {
        alert("Bitte wählen Sie eine gültige Ziel-OU aus.");
        return;
    }

    const res = await fetch('/api/usermgmt/move', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ userDn, targetOu }) });
    const result = await res.json().catch(() => ({}));
    if(res.ok) {
        closeModal('move-user-modal');
        alert(result.message || "Benutzer erfolgreich verschoben!");
        await refreshAllLdapData();
    } else {
        alert(detailText(result.detail) || "Fehler beim Verschieben.", 'error');
    }
}

let groupsRequest = 0;
async function openUserGroupsModal(dn, sam) {
    const opener = this;
    const mine = ++groupsRequest;  // only the most recently clicked person counts (discard slow responses)
    const res = await fetch(`/api/usermgmt/user-groups?userDn=${encodeURIComponent(dn)}`);
    if(mine !== groupsRequest) return;
    document.getElementById('groups-user-dn').value = dn;
    document.getElementById('groups-user-name').textContent = sam || dn;
    if(res.ok) {
        const data = await res.json();
        const memberOf = data.userMemberOf.map(x => x.toLowerCase());
        const available = data.availableGroups || [];

        let html = "";
        if(available.length === 0) {
            html = `<div translate="yes" class="text-slate-500 italic p-2">Keine Gruppen in den konfigurierten Gruppen-OUs gefunden.</div>`;
        } else {
            available.forEach(g => {
                const isMember = memberOf.includes(g.dn.toLowerCase());
                html += `
                    <label class="flex items-center gap-2.5 p-2 bg-slate-900 rounded-lg hover:bg-slate-800 cursor-pointer">
                        <input type="checkbox" name="group-chk" value="${esc(g.dn)}" ${isMember ? 'checked' : ''} data-original="${isMember}" class="w-4 h-4 rounded bg-slate-950 border-slate-800 text-amber-600">
                        <span class="text-slate-100 font-medium">${nt(g.name)}</span>
                        <span class="text-[10px] text-slate-500 font-mono ml-auto truncate max-w-xs">${nt(g.dn)}</span>
                    </label>
                `;
            });
        }
        document.getElementById('user-groups-checkboxes').innerHTML = html;
        openModal('user-groups-modal', opener);
    } else {
        alert("Fehler beim Laden der Gruppen.");
    }
}

function submitUpdateUserGroups() { return guarded('groups', _submitUpdateUserGroups); }
async function _submitUpdateUserGroups() {
    const userDn = document.getElementById('groups-user-dn').value;
    const checkboxes = document.querySelectorAll('input[name="group-chk"]');
    
    const addGroupDns = [];
    const removeGroupDns = [];

    checkboxes.forEach(chk => {
        const isChecked = chk.checked;
        const wasOriginal = chk.getAttribute('data-original') === 'true';
        if(isChecked && !wasOriginal) addGroupDns.push(chk.value);
        if(!isChecked && wasOriginal) removeGroupDns.push(chk.value);
    });

    const res = await fetch('/api/usermgmt/update-groups', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ userDn, addGroupDns, removeGroupDns }) });
    const result = await res.json().catch(() => ({}));
    if(res.ok) {
        closeModal('user-groups-modal');
        alert(result.message || "Gruppen erfolgreich aktualisiert!");
        await refreshAllLdapData();
    } else {
        alert(detailText(result.detail) || "Fehler beim Aktualisieren der Gruppen.", 'error');
    }
}

async function loadOffboardingUsers(force) {
    const res = await fetch('/api/offboarding/users' + freshQuery(force));
    if(!res.ok) return showListProblem('offboard-user-list', 7, res);
    const data = await res.json();
    cachedOffboardUsers = data.users || [];
    filterOffboardTable();
    showListProblem('offboard-user-list', 7, null, data);
}

const OFF_BATCH_MAX = 25;
const offSelected = new Set();

function offboardable(u) {
    return !u.disabled && !u.protected && u.sam.toLowerCase() !== currentLoggedInUsername;
}

function updateOffboardSelection() {
    const n = offSelected.size;
    const cnt = document.getElementById('off-sel-count');
    if(cnt) cnt.textContent = n;
    const btn = document.getElementById('off-batch-btn');
    if(btn) btn.disabled = n === 0 || busyActions.has('offboard-batch');
}

function toggleOffboardSelect(dn, on) {
    if(on) {
        if(offSelected.size >= OFF_BATCH_MAX) {
            alert(`Pro Durchlauf sind höchstens ${OFF_BATCH_MAX} Konten erlaubt.`);
            filterOffboardTable();
            return;
        }
        offSelected.add(dn);
    } else {
        offSelected.delete(dn);
    }
    updateOffboardSelection();
}

function visibleOffboardUsers() {
    const q = document.getElementById('offboard-search').value.toLowerCase();
    return cachedOffboardUsers.filter(u => offboardable(u) && (u.name.toLowerCase().includes(q) || u.sam.toLowerCase().includes(q) || (u.mail && u.mail.toLowerCase().includes(q))));
}

function toggleSelectAllOffboard(on) {
    const visible = visibleOffboardUsers();
    if(!on) visible.forEach(u => offSelected.delete(u.dn));
    else {
        let skipped = 0;
        visible.forEach(u => { if(offSelected.size < OFF_BATCH_MAX) offSelected.add(u.dn); else if(!offSelected.has(u.dn)) skipped++; });
        if(skipped) alert(`Es wurden ${OFF_BATCH_MAX} Konten ausgewählt, ${skipped} weitere nicht (Obergrenze pro Durchlauf).`);
    }
    filterOffboardTable();
}

function executeOffboardBatch() { return guarded('offboard-batch', _executeOffboardBatch); }
async function _executeOffboardBatch() {
    const dns = [...offSelected];
    if(dns.length === 0) return;
    const names = dns.map(dn => { const u = cachedOffboardUsers.find(x => x.dn === dn); return u ? `${u.name} (${u.sam})` : dn; });
    const shown = names.slice(0, 10).map(n => '- ' + n).join('\n') + (names.length > 10 ? `\n... und ${names.length - 10} weitere` : '');
    if(!confirm(`Möchten Sie ${dns.length} Konten wirklich offboarden?\n\n${shown}\n\n- Konten werden deaktiviert\n- Aus allen Gruppen entfernt\n- In die Ziel-OU verschoben\n- Keine Löschung!`)) return;
    const btn = document.getElementById('off-batch-btn');
    btn.disabled = true;
    let res, result;
    try {
        res = await fetch('/api/offboarding/execute-batch', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ userDns: dns }) });
        result = await res.json();
    } catch(e) {
        alert("Verbindungsfehler beim Offboarding.");
        updateOffboardSelection();
        return;
    }
    if(!res.ok) {
        alert(detailText(result.detail) || "Fehler beim Offboarding.", 'error');
        updateOffboardSelection();
        return;
    }
    let msg = `${result.done.length} von ${dns.length} Konten wurden offgeboardet.`;
    const groupIssues = result.done.filter(d => d.failedGroups && d.failedGroups.length);
    if(groupIssues.length) msg += `\n\nHinweis: Bei ${groupIssues.length} Konto/Konten konnten nicht alle Gruppen entfernt werden: ` + groupIssues.map(d => d.name).join(', ');
    if(result.failed.length) msg += `\n\nNICHT offgeboardet:\n` + result.failed.map(f => `- ${f.name}: ${f.error}`).join('\n');
    offSelected.clear();
    alert(msg);
    await refreshAllLdapData();
}

// ---------------------------------------------------------------
// Undo offboarding
// ---------------------------------------------------------------
let offRecords = [];
let restorePlan = null;

// Time of day in the language of the interface (not the browser's), like fmtDateTime
function fmtTime(iso) {
    const d = new Date(iso);
    if(isNaN(d.getTime())) return '';
    return d.toLocaleTimeString(uiLang === 'en' ? 'en-GB' : 'de-DE', {hour: '2-digit', minute: '2-digit'});
}

function fmtDateTime(iso, seconds) {
    const d = new Date(iso);
    if(isNaN(d.getTime())) return String(iso || '');
    const loc = uiLang === 'en' ? 'en-GB' : 'de-DE';
    return d.toLocaleDateString(loc) + ' ' + d.toLocaleTimeString(loc, Object.assign({hour: '2-digit', minute: '2-digit'}, seconds ? {second: '2-digit'} : {}));
}

async function loadOffboardRecords() {
    try {
        const res = await fetch('/api/offboarding/records');
        if(!res.ok) return;
        const data = await res.json();
        offRecords = data.records || [];
        const ret = document.getElementById('off-restore-retention');
        const days = Number(data.retentionDays) || 0;
        if(ret) {
            ret.textContent = days > 0 ? `Datenschutz: Einträge werden ${days} Tage nach dem Offboarding automatisch entfernt.` : '';
            ret.classList.toggle('hidden', days <= 0);
        }
    } catch(e) { offRecords = []; }
    renderOffboardRecords();
}

function renderOffboardRecords() {
    const tbody = document.getElementById('off-restore-list');
    const cnt = document.getElementById('off-restore-count');
    if(cnt) cnt.textContent = offRecords.length === 1 ? '1 Konto' : `${offRecords.length} Konten`;
    if(!tbody) return;
    if(offRecords.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="p-6 text-center text-slate-500">Keine offgeboardeten Konten gespeichert. Konten, die vor Version 1.19 offgeboardet wurden, lassen sich nicht automatisch wiederherstellen.</td></tr>';
        return;
    }
    tbody.innerHTML = offRecords.map(r => {
        const groups = r.groups && r.groups.length ? `<span translate="no">${r.groups.map(esc).join(', ')}</span>` : '<span class="text-slate-500">keine</span>';
        const dismiss = currentUserRole === 'Administrator'
            ? `<button data-on-click="dismissRecord(${Number(r.id)})" class="icon-btn" title="Eintrag verwerfen" aria-label="Eintrag verwerfen"><i class="fa-solid fa-xmark"></i></button>` : '';
        // an operator restored it; only groups an administrator has to assign are left (the groups column shows them)
        const partial = r.partial ? `<div class="mt-1"><span class="px-2 py-0.5 rounded bg-amber-500/10 text-amber-400 border border-amber-500/20 text-[10px]" title="Es fehlen nur noch Gruppen, die ein Administrator zuweisen muss.">Teilweise wiederhergestellt</span></div>` : '';
        return `<tr class="hover:bg-slate-900/40">
            <td class="p-3.5"><div class="text-slate-100 font-medium">${nt(r.name || r.sam)}</div><div class="text-cyan-300">${nt(r.sam)}</div>${partial}</td>
            <td class="p-3.5 font-mono text-[11px] text-slate-300">${nt(r.originalOu)}</td>
            <td class="p-3.5 text-slate-300 max-w-[14rem]">${groups}</td>
            <td class="p-3.5 text-slate-400 whitespace-nowrap">${esc(fmtDateTime(r.offboardedAt))}<div class="text-[11px] text-slate-500">von ${nt(r.offboardedBy || '-')}</div></td>
            <td class="p-3.5 text-right whitespace-nowrap"><button data-on-click="openRestore(${Number(r.id)})" class="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg font-medium"><i class="fa-solid fa-clock-rotate-left mr-1"></i> Wiederherstellen</button> ${dismiss}</td>
        </tr>`;
    }).join('');
}

async function openRestore(id, targetOu) {
    const body = document.getElementById('restore-body');
    const btn = document.getElementById('restore-exec-btn');
    if(!targetOu) openModal('restore-modal', this);  // with targetOu: another OU chosen in the open dialog
    body.innerHTML = '<div class="text-slate-400"><i class="fa-solid fa-spinner fa-spin mr-1"></i> Prüfe, was wiederhergestellt würde ...</div>';
    btn.disabled = true;
    restorePlan = null;
    let res, data;
    try {
        const q = targetOu ? '?targetOu=' + encodeURIComponent(targetOu) : '';
        res = await fetch(`/api/offboarding/records/${Number(id)}/preview${q}`);
        data = await res.json();
    } catch(e) {
        body.innerHTML = '<div class="text-rose-400">Verbindungsfehler.</div>';
        return;
    }
    if(!res.ok) { body.innerHTML = `<div class="text-rose-400">${esc(detailText(data.detail) || 'Vorschau fehlgeschlagen.')}</div>`; return; }
    restorePlan = data;
    renderRestorePlan();
    if(targetOu) { const sel = document.getElementById('restore-ou'); if(sel && sel.focus) sel.focus(); }  // the select was redrawn
}

function renderRestorePlan() {
    const p = restorePlan;
    const body = document.getElementById('restore-body');
    const options = [...new Set([p.originalOu, ...(p.ouOptions || []), p.targetOu])].filter(Boolean);
    // the OU is data (translate="no" on the option), only "(vorher)" is ours
    const ouSelect = `<select id="restore-ou" data-on-change="onRestoreOuChange()" class="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-slate-100 text-xs font-mono">${options.map(o => `<option value="${esc(o)}" translate="no" ${o === p.targetOu ? 'selected' : ''}>${esc(o)}${o === p.originalOu ? '  ' + esc(tr('(vorher)')) : ''}</option>`).join('')}</select>`;
    const stat = {add: ['fa-plus', 'text-emerald-400', 'wird wieder zugewiesen'], member: ['fa-check', 'text-slate-400', 'bereits Mitglied'], missing: ['fa-triangle-exclamation', 'text-amber-400', 'gibt es nicht mehr'], outside: ['fa-lock', 'text-amber-400', 'nur Administratoren (außerhalb der Gruppen-OUs)']};
    const groups = (p.groups || []).length
        ? p.groups.map(g => { const s = stat[g.status] || stat.add; return `<li class="flex items-center gap-2"><i class="fa-solid ${s[0]} ${s[1]} w-4 text-center"></i><span class="text-slate-100">${nt(g.name)}</span><span class="text-slate-500 text-xs">${s[2]}</span></li>`; }).join('')
        : '<li class="text-slate-500">Keine Gruppen gespeichert.</li>';
    const blockers = (p.blockers || []).map(b => `<div class="p-3 rounded-xl border border-rose-500/30 bg-rose-500/5 text-rose-300 text-xs">${esc(b)}</div>`).join('');
    const notes = (p.notes || []).map(n => `<div class="text-xs text-amber-300/90"><i class="fa-solid fa-circle-info mr-1"></i>${esc(n)}</div>`).join('');
    body.innerHTML = `
        <div><div class="text-slate-100 font-semibold text-base">${nt(p.name || p.sam)} <span class="text-cyan-300 font-normal text-sm">${nt(p.sam)}</span></div>
        <div class="text-xs text-slate-400">Offgeboardet am ${esc(fmtDateTime(p.offboardedAt))} von ${nt(p.offboardedBy || '-')}</div></div>
        <div><label class="field-label" for="restore-ou">Zurück in die OU</label>${ouSelect}</div>
        <div><div class="field-label">Gruppen</div><ul class="space-y-1.5">${groups}</ul></div>
        <div class="text-xs ${p.enable ? 'text-emerald-300' : 'text-slate-400'}"><i class="fa-solid ${p.enable ? 'fa-toggle-on' : 'fa-toggle-off'} mr-1"></i>${p.enable ? 'Das Konto wird wieder aktiviert. Das bisherige Passwort gilt weiter.' : 'Das Konto wird nicht aktiviert.'}</div>
        ${notes}${blockers}`;
    document.getElementById('restore-exec-btn').disabled = (p.blockers || []).length > 0;
}

function onRestoreOuChange() {
    if(!restorePlan) return;
    openRestore(restorePlan.id, document.getElementById('restore-ou').value);
}

// ---------------------------------------------------------------
// News: changelog of the installed version (comes from our own server, not from the internet).
// A small dot on the menu entry if a new version was installed since it was last read
// (orange for security updates). The read state is stored only in the browser.
// ---------------------------------------------------------------
const NEWS_KEY = 'samonboarding.newsSeen';
let newsData = null, newsLang = null, newsUnread = new Set();
function newsSeen() { try { return localStorage.getItem(NEWS_KEY) || ''; } catch(e) { return ''; } }
function setNewsSeen(v) { try { localStorage.setItem(NEWS_KEY, v); } catch(e) {} }
function versionParts(v) {  // '1.48.0-s2' -> [1, 48, 0, 2]: security update = same program, new packages
    const [base, s] = String(v || '').split('-s');
    const p = base.split('.').map(n => parseInt(n, 10) || 0);
    return [p[0] || 0, p[1] || 0, p[2] || 0, parseInt(s, 10) || 0];
}
function versionNewer(a, b) {
    const x = versionParts(a), y = versionParts(b);
    for(let i = 0; i < 4; i++) { if(x[i] !== y[i]) return x[i] > y[i]; }
    return false;
}
async function loadNews() {
    const lang = uiLang === 'en' ? 'en' : 'de';
    if(newsData && newsLang === lang) return newsData;
    try {
        const res = await fetch('/api/news?lang=' + lang);
        if(!res.ok) return null;
        newsData = await res.json(); newsLang = lang;
    } catch(e) { return null; }
    return newsData;
}
async function checkNews() {
    const dot = document.getElementById('news-dot');
    const data = await loadNews();
    if(!dot || !data) return;
    const seen = newsSeen();
    if(!seen) { setNewsSeen(data.version); return; }  // first use: no note about old versions
    const unread = (data.entries || []).filter(e => versionNewer(e.version, seen));
    newsUnread = new Set(unread.map(e => e.version));
    dot.classList.toggle('hidden', unread.length === 0);
    dot.classList.toggle('is-security', unread.some(e => (e.items || []).some(i => i.kind === 'security')));
}
function newsInline(text) {
    return esc(text).replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/\*([^*]+)\*/g, '<em>$1</em>');
}
function renderNews() {
    const list = document.getElementById('news-list');
    if(!list) return;
    const entries = (newsData && newsData.entries) || [];
    if(!entries.length) { list.innerHTML = '<p class="text-xs text-slate-500">' + esc(tr('Keine Neuigkeiten vorhanden.')) + '</p>'; return; }
    const chip = {fix: tr('Behoben'), security: tr('Sicherheit')};
    list.innerHTML = entries.map(e => '<div class="news-entry">'
        + '<p class="text-xs text-slate-400 mb-1.5"><span class="font-semibold text-slate-200" translate="no">' + esc(e.title) + '</span>'
        + (e.date ? ' · <span translate="no">' + esc(e.date) + '</span>' : '')
        + (newsUnread.has(e.version) ? ' <span class="news-chip news-chip-unread">' + esc(tr('Neu')) + '</span>' : '') + '</p>'
        + '<ul class="space-y-1" translate="no">' + (e.items || []).map(i => '<li>'
            + (chip[i.kind] ? '<span class="news-chip news-chip-' + esc(i.kind) + '">' + esc(chip[i.kind]) + '</span>' : '')
            + newsInline(i.text)
            + ((i.sub || []).length ? '<ul>' + i.sub.map(t => '<li>' + newsInline(t) + '</li>').join('') + '</ul>' : '')
            + '</li>').join('') + '</ul></div>').join('');
}
async function openNews() {
    toggleSidebar(false);
    openModal('news-modal', this);
    await loadNews();
    renderNews();
    if(newsData) setNewsSeen(newsData.version);
    const dot = document.getElementById('news-dot');
    if(dot) dot.classList.add('hidden');
}
function closeNews() {
    closeModal('news-modal');
    newsUnread = new Set();
}

async function openPrivacy() {
    toggleSidebar(false);
    const isAdmin = currentUserRole === 'Administrator' && !document.getElementById('app-screen').classList.contains('hidden');
    document.getElementById('privacy-admin').classList.toggle('hidden', !isAdmin);
    openModal('privacy-modal', this);
    try {
        const res = await fetch('/api/privacy-info');
        if(!res.ok) return;
        const d = await res.json();
        const span = (days) => days > 0 ? `${days} Tage` : 'unbegrenzt';
        document.getElementById('privacy-retention').textContent =
            `Aufbewahrung: Berichte ${span(Number(d.auditDays) || 0)}, Protokoll ${span(Number(d.logDays) || 0)}, Wiederherstellungs-Einträge ${span(Number(d.offboardDays) || 0)}. Abmeldung nach ${Number(d.sessionIdleMinutes) || 30} Minuten ohne Aktivität.`;
    } catch(e) {}
}

function closePrivacy() {
    closeModal('privacy-modal');
}

// ---------------------------------------------------------------
// Diagnose (administrators only): anonymous package for troubleshooting
// ---------------------------------------------------------------
function diagnoseBrowserInfo() {
    const info = {};
    try {
        info.userAgent = navigator.userAgent;
        info.sprache = uiLang;
        info.darstellung = themePref() + ' (' + (document.documentElement.getAttribute('data-theme') || 'light') + ')';
        info.fenster = window.innerWidth + '×' + window.innerHeight;
        info.bildschirm = (window.screen ? window.screen.width + '×' + window.screen.height : '') + ' @' + (window.devicePixelRatio || 1);
        info.zeitzone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    } catch(e) {}
    return info;
}
function diagnoseRequest(path) {
    return fetch(path, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({browser: diagnoseBrowserInfo()}),
    });
}
function renderDiagnoseHints(list) {
    const box = document.getElementById('diag-hints');
    if(!box) return;
    if(!list || !list.length) {
        box.innerHTML = '<div class="diag-hint is-ok"><i class="fa-solid fa-circle-check mt-0.5"></i><span>Keine Auffälligkeiten gefunden.</span></div>';
        return;
    }
    box.innerHTML = list.map(h => '<div class="diag-hint"><i class="fa-solid fa-triangle-exclamation mt-0.5"></i><span>' + esc(h) + '</span></div>').join('');
}
async function previewDiagnose() {
    await guarded('diagnose', async () => {
        const btn = document.getElementById('diag-preview-btn');
        if(btn) btn.disabled = true;
        try {
            const res = await diagnoseRequest('/api/diagnose/preview');
            const data = await res.json().catch(() => ({}));
            if(!res.ok) { showToast(detailText(data.detail) || 'Diagnosepaket konnte nicht erstellt werden.', 'error'); return; }
            document.getElementById('diag-text').textContent = data.text || '';
            document.getElementById('diag-file').textContent = data.fileName || '';
            renderDiagnoseHints((data.data || {}).auffaelligkeiten);
            document.getElementById('diag-preview-card').classList.remove('hidden');
        } catch(e) {
            showToast('Diagnosepaket konnte nicht erstellt werden.', 'error');
        } finally {
            if(btn) btn.disabled = false;
        }
    });
}
async function downloadDiagnose() {
    await guarded('diagnose', async () => {
        const btn = document.getElementById('diag-download-btn');
        if(btn) btn.disabled = true;
        try {
            const res = await diagnoseRequest('/api/diagnose/download');
            if(!res.ok) {
                const data = await res.json().catch(() => ({}));
                showToast(detailText(data.detail) || 'Diagnosepaket konnte nicht erstellt werden.', 'error');
                return;
            }
            const blob = await res.blob();
            const match = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '');
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = match ? match[1] : 'samonboarding-diagnose.zip';
            document.body.appendChild(a); a.click(); a.remove();
            setTimeout(() => URL.revokeObjectURL(a.href), 1000);
            showToast('Diagnosepaket heruntergeladen.', 'success');
        } catch(e) {
            showToast('Diagnosepaket konnte nicht erstellt werden.', 'error');
        } finally {
            if(btn) btn.disabled = false;
        }
    });
}

async function downloadPrivacyReport() {
    const input = document.getElementById('privacy-sam');
    const sam = input.value.trim();
    if(!sam) { showToast('Bitte einen Benutzernamen angeben.', 'error'); input.focus(); return; }
    const btn = document.getElementById('privacy-report-btn');
    btn.disabled = true;
    try {
        const res = await fetch('/api/privacy/report?sam=' + encodeURIComponent(sam));
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showToast(detailText(data.detail) || 'Auskunft fehlgeschlagen.', 'error'); return; }
        const blob = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'});
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'auskunft-' + sam.replace(/[^A-Za-z0-9._-]/g, '_') + '.json';
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        const n = (data.auditEntries || []).length + (data.offboardingRecords || []).length;
        showToast(n === 1 ? '1 Eintrag gefunden.' : `${n} Einträge gefunden.`, n ? 'success' : 'info');
    } catch(e) {
        showToast('Auskunft fehlgeschlagen.', 'error');
    } finally {
        btn.disabled = false;
    }
}

function closeRestore() {
    closeModal('restore-modal');
    restorePlan = null;
}

async function executeRestore() {
    const p = restorePlan;
    if(!p || (p.blockers || []).length) return;
    const btn = document.getElementById('restore-exec-btn');
    btn.disabled = true;
    let res, data;
    try {
        res = await fetch(`/api/offboarding/records/${Number(p.id)}/restore`, { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ targetOu: p.targetOu }) });
        data = await res.json();
    } catch(e) {
        btn.disabled = false;
        alert('Verbindungsfehler beim Wiederherstellen.');
        return;
    }
    if(!res.ok) {
        btn.disabled = false;
        alert(detailText(data.detail) || 'Fehler beim Wiederherstellen.', 'error');
        return;
    }
    closeRestore();
    const warn = (data.warnings || []).length ? '\n\nHinweis:\n' + data.warnings.join('\n') : '';
    alert((data.message || 'Konto wiederhergestellt.') + warn);
    await refreshAllLdapData();
}

async function dismissRecord(id) {
    if(currentUserRole !== 'Administrator') return;
    const r = offRecords.find(x => x.id === id);
    if(!confirm(`Eintrag für ${r ? (r.name || r.sam) : 'dieses Konto'} verwerfen?\n\nDas Konto selbst wird nicht verändert. Es lässt sich danach nur noch von Hand wiederherstellen.`)) return;
    const res = await fetch(`/api/offboarding/records/${Number(id)}/dismiss`, { method: 'POST' });
    const data = await res.json();
    if(!res.ok) { alert(detailText(data.detail) || 'Fehler beim Verwerfen.', 'error'); return; }
    alert('Eintrag verworfen.');
    await loadOffboardRecords();
}

// Sorting by last logon: '' = as delivered (by name), 'asc' = oldest first ("never" at the top), 'desc' = newest first
let offSort = '';

function sortOffboardUsers(users) {
    if(!offSort) return users;
    const time = u => u.lastLogon ? Date.parse(u.lastLogon) : -Infinity;
    const dir = offSort === 'asc' ? 1 : -1;
    return users.slice().sort((a, b) => (time(a) - time(b)) * dir || a.name.localeCompare(b.name));
}

function toggleOffboardSort() {
    setOffboardSort(offSort === '' ? 'asc' : offSort === 'asc' ? 'desc' : '');
}

function setOffboardSort(mode) {
    offSort = mode;
    const icon = document.getElementById('off-sort-icon');
    if(icon) icon.className = 'fa-solid ' + (offSort === 'asc' ? 'fa-sort-up text-cyan-400' : offSort === 'desc' ? 'fa-sort-down text-cyan-400' : 'fa-sort text-slate-500');
    const head = document.getElementById('off-sort-head');
    if(head) head.setAttribute('aria-sort', offSort === 'asc' ? 'ascending' : offSort === 'desc' ? 'descending' : 'none');
    filterOffboardTable();
}

// Last logon as date plus "x days ago"; the value is approximate (lastLogonTimestamp, synchronised every 9-14 days)
function lastLogonCell(iso) {
    if(!iso) return `<span class="text-slate-500 italic">nie</span>`;
    const d = new Date(iso);
    if(isNaN(d.getTime())) return '-';
    const loc = uiLang === 'en' ? 'en-GB' : 'de-DE';
    const days = Math.max(0, Math.floor((Date.now() - d.getTime()) / 86400000));
    const ago = days === 0 ? 'heute' : days === 1 ? 'vor 1 Tag' : `vor ${days} Tagen`;
    const tone = days >= 90 ? 'text-amber-400' : 'text-slate-400';
    return `<span class="text-slate-300">${d.toLocaleDateString(loc)}</span><br><span class="${tone} text-[10px]">${ago}</span>`;
}

// Only the accounts the start page card "no logon for 90 days" counts (set when coming from the card)
let offInactiveOnly = false;
function countedAsInactive(u) {
    return !!u.inactive && offboardable(u);
}
function setInactiveFilter(on) {
    offInactiveOnly = !!on;
    const chip = document.getElementById('off-inactive-filter');
    if(chip) chip.classList.toggle('hidden', !offInactiveOnly);
}
function clearInactiveFilter() {
    setInactiveFilter(false);
    filterOffboardTable();
}

function filterOffboardTable() {
    const query = document.getElementById('offboard-search').value.toLowerCase();
    const filtered = cachedOffboardUsers.filter(u =>
        (!offInactiveOnly || countedAsInactive(u)) &&
        (u.name.toLowerCase().includes(query) || u.sam.toLowerCase().includes(query) || (u.mail && u.mail.toLowerCase().includes(query)))
    );
    renderOffboardTable(sortOffboardUsers(filtered));
}

function renderOffboardTable(users) {
    const tbody = document.getElementById('offboard-user-list');
    const countBadge = document.getElementById('offboard-count');
    countBadge.textContent = accountsText(users.length);
    const known = new Set(cachedOffboardUsers.filter(offboardable).map(u => u.dn));
    [...offSelected].forEach(dn => { if(!known.has(dn)) offSelected.delete(dn); });
    updateOffboardSelection();

    if(users.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="p-6 text-center text-slate-500 italic">Keine passenden Benutzer gefunden.</td></tr>`;
        return;
    }

    let html = "";
    users.forEach(u => {
        const statusBadge = u.disabled ? 
            `<span class="px-2 py-0.5 rounded bg-rose-500/10 text-rose-400 border border-rose-500/20 text-[10px]">Deaktiviert</span>` : 
            `<span class="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[10px]">Aktiv</span>`;
        
        let actionBtn = "";
        if(u.disabled) {
            actionBtn = `<span class="text-slate-500 italic">Bereits deaktiviert</span>`;
        } else if(u.sam.toLowerCase() === currentLoggedInUsername) {
            actionBtn = `<span class="text-amber-400 italic text-[11px]">Eigenes Konto</span>`;
        } else if(u.protected) {
            actionBtn = `<span class="text-amber-400 italic text-[11px]" title="${esc(u.protected)}"><i class="fa-solid fa-lock mr-1"></i> Geschützt: ${esc(u.protected)}</span>`;
        } else {
            actionBtn = `<button data-dn="${esc(u.dn)}" data-sam="${esc(u.sam)}" data-on-click="executeOffboard(this.dataset.dn, this.dataset.sam)" class="px-3 py-1.5 bg-rose-600 hover:bg-rose-500 text-white rounded-lg font-medium transition-all shadow"><i class="fa-solid fa-user-slash mr-1"></i> Offboarding</button>`;
        }

        const selBox = offboardable(u)
            ? `<input type="checkbox" data-dn="${esc(u.dn)}" ${offSelected.has(u.dn) ? 'checked' : ''} data-on-change="toggleOffboardSelect(this.dataset.dn, this.checked)" aria-label="${esc(u.name || u.sam)} auswählen" class="off-sel accent-cyan-500">`
            : '';
        html += `
            <tr class="hover:bg-slate-900/40">
                <td class="p-3.5">${selBox}</td>
                <td class="p-3.5 text-slate-100 font-sans font-medium">${nt(u.name)}</td>
                <td class="p-3.5 text-cyan-400">${nt(u.sam)}</td>
                <td class="p-3.5 text-slate-300">${nt(u.mail || '-')}</td>
                <td class="p-3.5 whitespace-nowrap">${lastLogonCell(u.lastLogon)}</td>
                <td class="p-3.5">${statusBadge}</td>
                <td class="p-3.5 text-right">${actionBtn}</td>
            </tr>
        `;
    });
    tbody.innerHTML = html;
}

async function loadPwdResetUsers(force) {
    const res = await fetch('/api/pwdreset/users' + freshQuery(force));
    if(!res.ok) return showListProblem('pwdreset-user-list', 4, res);
    const data = await res.json();
    cachedPwdResetUsers = data.users || [];
    renderPwdResetTable(cachedPwdResetUsers);
    showListProblem('pwdreset-user-list', 4, null, data);
}

function filterPwdResetTable() {
    const query = document.getElementById('pwdreset-search').value.toLowerCase();
    const filtered = cachedPwdResetUsers.filter(u => 
        u.name.toLowerCase().includes(query) || u.sam.toLowerCase().includes(query) || (u.mail && u.mail.toLowerCase().includes(query))
    );
    renderPwdResetTable(filtered);
}

function renderPwdResetTable(users) {
    const tbody = document.getElementById('pwdreset-user-list');
    const countBadge = document.getElementById('pwdreset-count');
    countBadge.textContent = accountsText(users.length);

    if(users.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="p-6 text-center text-slate-500 italic">Keine passenden Benutzer gefunden.</td></tr>`;
        return;
    }

    let html = "";
    users.forEach(u => {
        let statusBadges = u.disabled ? 
            `<span class="px-2 py-0.5 rounded bg-rose-500/10 text-rose-400 border border-rose-500/20 text-[10px] mr-1">Deaktiviert</span>` : 
            `<span class="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[10px] mr-1">Aktiv</span>`;
        
        if(u.locked) {
            statusBadges += `<span class="px-2 py-0.5 rounded bg-amber-500/10 text-amber-400 border border-amber-500/20 text-[10px]">Gesperrt</span>`;
        }

        html += `
            <tr class="hover:bg-slate-900/40">
                <td class="p-3.5 text-slate-100 font-sans font-medium">${nt(u.name)}</td>
                <td class="p-3.5 text-cyan-400">${nt(u.sam)}</td>
                <td class="p-3.5">${statusBadges}</td>
                <td class="p-3.5 text-right">
                    <button data-dn="${esc(u.dn)}" data-sam="${esc(u.sam)}" data-locked="${u.locked ? 'true' : 'false'}" data-on-click="openPwdResetModal(this.dataset.dn, this.dataset.sam, this.dataset.locked)" class="btn-primary px-3 py-1.5 text-white rounded-lg font-medium transition-all"><i class="fa-solid fa-key mr-1"></i> Passwort zurücksetzen</button>
                </td>
            </tr>
        `;
    });
    tbody.innerHTML = html;
}

function openPwdResetModal(dn, sam, isLocked) {
    document.getElementById('pwdreset-target-dn').value = dn;
    document.getElementById('pwdreset-target-name').textContent = sam || dn;
    document.getElementById('pwdreset-mode').value = 'auto';
    document.getElementById('pwdreset-new').value = '';
    document.getElementById('pwdreset-confirm').value = '';
    document.getElementById('pwdreset-force').checked = true;
    document.getElementById('pwdreset-unlock').checked = isLocked === true || isLocked === 'true';  // data attribute: text
    clearFieldError('pwdreset-new');
    clearFieldError('pwdreset-confirm');
    togglePwdResetMode();
    openModal('pwdreset-modal', this);
}

function togglePwdResetMode() {
    const mode = document.getElementById('pwdreset-mode').value;
    document.getElementById('pwdreset-manual-box').classList.toggle('hidden', mode !== 'manual');
}

function submitPwdReset() { return busyRun('pwdreset', 'btn-pwdreset-submit', 'Wird zurückgesetzt …', _submitPwdReset); }
async function _submitPwdReset() {
    const userDn = document.getElementById('pwdreset-target-dn').value;
    const mode = document.getElementById('pwdreset-mode').value;
    const forceChange = document.getElementById('pwdreset-force').checked;
    const unlockAccount = document.getElementById('pwdreset-unlock').checked;
    let newPassword = "";

    if(mode === 'manual') {
        newPassword = document.getElementById('pwdreset-new').value;
        const confirmPwd = document.getElementById('pwdreset-confirm').value;
        const problems = [];
        if(!newPassword) problems.push(['pwdreset-new', 'Bitte geben Sie ein neues Passwort ein.']);
        else if(newPassword !== confirmPwd) problems.push(['pwdreset-confirm', 'Die Passwörter stimmen nicht überein.']);
        if(!showFieldErrors(['pwdreset-new', 'pwdreset-confirm'], problems)) return;
    }

    const data = { userDn, mode, newPassword, forceChange, unlockAccount };
    const res = await fetch('/api/pwdreset/execute', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) });
    const result = await res.json().catch(() => ({}));

    if(res.ok) {
        closeModal('pwdreset-modal');

        lastCreatedUser = {
            sam: result.sam || userDn.split(',')[0].replace('CN=', ''),
            upn: result.upn || '-',
            mail: result.mail || '-',
            pwd: result.newPassword
        };

        resultFrom = 'pwdreset';
        document.getElementById('res-title').textContent = "Passwort erfolgreich zurückgesetzt!";
        document.getElementById('res-sam').textContent = lastCreatedUser.sam;
        document.getElementById('res-upn').textContent = lastCreatedUser.upn;
        document.getElementById('res-mail').textContent = lastCreatedUser.mail || '-';
        document.getElementById('res-pwd').textContent = lastCreatedUser.pwd;
        if (result.warnings && result.warnings.length) setTimeout(() => alert("Hinweis:\n" + result.warnings.join("\n")), 300);
        openModal('result-modal');

        await refreshAllLdapData();
    } else {
        alert(detailText(result.detail) || "Fehler beim Zurücksetzen des Passworts.", 'error');
    }
}

function executeOffboard(userDn, samName) { return guarded('offboard', () => _executeOffboard(userDn, samName)); }
async function _executeOffboard(userDn, samName) {
    if(!confirm(`Möchten Sie den Benutzer '${samName}' wirklich offboarden?\n\n- Konto wird deaktiviert\n- Aus allen Gruppen entfernt\n- In die Ziel-OU verschoben\n- Keine Löschung!`)) return;
    
    const res = await fetch('/api/offboarding/execute', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ userDn }) });
    const result = await res.json();
    if(res.ok) {
        alert(result.message || "Offboarding erfolgreich durchgeführt!");
        await refreshAllLdapData();
    } else {
        alert(detailText(result.detail) || "Fehler beim Offboarding.", 'error');
    }
}

// The test mail uses the values in the form (not the saved ones); an empty password field means the stored password
function testSmtpConfig() { return busyRun('smtp-test', 'btn-test-smtp', 'Wird gesendet …', _testSmtpConfig); }
async function _testSmtpConfig() {
    if(currentUserRole !== "Administrator") return alert("Keine Berechtigung.");
    const data = smtpFormData();
    if(!checkSmtpForm(data, true)) return;
    const res = await fetch('/api/smtp-test', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) });
    const result = await res.json().catch(() => ({}));
    if(res.ok) {
        alert(result.message || "Test-Mail erfolgreich gesendet!");
    } else {
        alert(detailText(result.detail) || "Fehler beim Senden der Test-Mail.", 'error');
    }
}

function showDirectory(dir) {
    const el = document.getElementById('dir-display');
    if(!el) return;
    const label = dir && dir.label ? dir.label : '';
    el.textContent = label ? label + (dir.host ? ' · ' + dir.host : '') : '';
}

async function performLogout() { try { await fetch('/api/logout', {method: 'POST'}); } catch(e) {} finally { leavingOnPurpose = true; location.reload(); } }

// ---------------------------------------------------------------
// Manual (help): Markdown from the server, rendered safely (everything is escaped,
// only a small subset of Markdown is supported, links only internal or https)
// ---------------------------------------------------------------
const manualCache = {};
let manualLang = null;

function manualSlug(text) {
    return String(text).toLowerCase().replace(/[^\p{L}\p{N}\s-]/gu, '').trim().replace(/\s/g, '-');
}

function manualEmphasis(html) {
    return html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/(^|[^*\w])\*([^*\s][^*]*)\*(?!\w)/g, '$1<em>$2</em>');
}

function manualInline(text) {
    // Placeholders for code and links so that bold/italic never touch addresses or code
    const parts = [];
    const hold = html => { parts.push(html); return '\u0000' + (parts.length - 1) + '\u0000'; };
    let out = esc(String(text).replace(/\u0000/g, ''));
    out = out.replace(/`([^`]+)`/g, (_, c) => hold(`<code>${c}</code>`));
    out = out.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, label, href) => {
        const raw = href.replace(/&amp;/g, '&');
        const inner = manualEmphasis(label);
        if (raw.startsWith('#')) return hold(`<a href="${esc(raw)}" data-anchor="${esc(raw.slice(1))}">${inner}</a>`);
        if (/^https:\/\/[^\s"'<>]+$/.test(raw)) return hold(`<a href="${esc(raw)}" target="_blank" rel="noopener noreferrer">${inner}</a>`);
        return inner;
    });
    out = manualEmphasis(out);
    // Placeholders can be nested in link texts (code in a link) - repeat until nothing is left to replace
    for (let i = 0; i < 3 && out.includes('\u0000'); i++) out = out.replace(/\u0000(\d+)\u0000/g, (_, n) => parts[Number(n)]);
    return out;
}

function manualRender(md) {
    const lines = String(md || '').replace(/\r/g, '').split('\n');
    const out = [];
    const usedIds = new Set();
    const headingId = text => {
        const base = 'm-' + manualSlug(text);
        let id = base;
        for (let n = 2; usedIds.has(id); n++) id = base + '-' + n;
        usedIds.add(id);
        return id;
    };
    let i = 0;
    const isTableSep = l => /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$/.test(l);
    const cells = l => l.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(c => c.trim());
    const listRe = /^(\s*)([-*]|\d+\.)\s+(.*)$/;
    while (i < lines.length) {
        const line = lines[i];
        if (/^\s*$/.test(line)) { i++; continue; }
        if (/^```/.test(line)) {
            const buf = [];
            i++;
            while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i++]);
            i++;
            out.push(`<pre><code>${esc(buf.join('\n'))}</code></pre>`);
            continue;
        }
        const h = /^(#{1,4})\s+(.*)$/.exec(line);
        if (h) {
            const level = h[1].length;
            out.push(`<h${level} id="${esc(headingId(h[2]))}">${manualInline(h[2])}</h${level}>`);
            i++;
            continue;
        }
        if (/^-{3,}\s*$/.test(line)) { out.push('<hr>'); i++; continue; }
        if (/^\s*\|/.test(line) && i + 1 < lines.length && isTableSep(lines[i + 1])) {
            const head = cells(line);
            i += 2;
            const rows = [];
            while (i < lines.length && /^\s*\|/.test(lines[i])) rows.push(cells(lines[i++]));
            out.push('<div class="table-wrap"><table><thead><tr>' + head.map(c => `<th>${manualInline(c)}</th>`).join('') +
                '</tr></thead><tbody>' + rows.map(r => '<tr>' + head.map((_, k) => `<td>${manualInline(r[k] || '')}</td>`).join('') + '</tr>').join('') +
                '</tbody></table></div>');
            continue;
        }
        if (/^>\s?/.test(line)) {
            const buf = [];
            while (i < lines.length && /^>\s?/.test(lines[i])) buf.push(lines[i++].replace(/^>\s?/, ''));
            out.push(`<blockquote>${manualInline(buf.join(' '))}</blockquote>`);
            continue;
        }
        if (listRe.test(line)) {
            // List with one level of nesting (indented items)
            const items = [];
            let ordered = /\d/.test(listRe.exec(line)[2]);
            while (i < lines.length && (listRe.test(lines[i]) || /^\s{2,}\S/.test(lines[i]))) {
                const m = listRe.exec(lines[i]);
                if (m && m[1].length < 2) items.push({text: m[3], sub: [], subOrdered: false});
                else if (m && items.length) { const it = items[items.length - 1]; if (!it.sub.length) it.subOrdered = /\d/.test(m[2]); it.sub.push(m[3]); }
                else if (items.length) { const it = items[items.length - 1]; if (it.sub.length) it.sub[it.sub.length - 1] += ' ' + lines[i].trim(); else it.text += ' ' + lines[i].trim(); }
                i++;
            }
            const tag = ordered ? 'ol' : 'ul';
            out.push(`<${tag}>` + items.map(it => `<li>${manualInline(it.text)}` +
                (it.sub.length ? `<${it.subOrdered ? 'ol' : 'ul'}>` + it.sub.map(x => `<li>${manualInline(x)}</li>`).join('') + `</${it.subOrdered ? 'ol' : 'ul'}>` : '') +
                '</li>').join('') + `</${tag}>`);
            continue;
        }
        const buf = [];
        while (i < lines.length && !/^\s*$/.test(lines[i]) && !/^(#{1,4}\s|```|>|\s*\|)/.test(lines[i]) && !listRe.test(lines[i]) && !/^-{3,}\s*$/.test(lines[i])) buf.push(lines[i++].trim());
        if (buf.length) out.push(`<p>${manualInline(buf.join(' '))}</p>`);
        else i++;
    }
    // Sections per H2 (for the search)
    const html = out.join('\n');
    const parts = html.split(/(?=<h2 )/);
    return parts.map((p, k) => k === 0 ? `<section data-intro="1">${p}</section>` : `<section>${p}</section>`).join('\n');
}

async function loadManual() {
    const body = document.getElementById('manual-body');
    if (!body) return;
    const lang = uiLang === 'en' ? 'en' : 'de';
    if (manualLang === lang && body.dataset.loaded === '1') return;
    try {
        if (!manualCache[lang]) {
            const res = await fetch('/api/manual?lang=' + lang);
            if (!res.ok) throw new Error(String(res.status));
            manualCache[lang] = await res.text();
        }
        body.innerHTML = manualRender(manualCache[lang]);
        body.dataset.loaded = '1';
        manualLang = lang;
        const search = document.getElementById('manual-search');
        if (search && search.value) filterManual(search.value);
    } catch(e) {
        body.innerHTML = `<p>${esc(lang === 'en' ? 'The manual could not be loaded.' : 'Das Handbuch konnte nicht geladen werden.')}</p>`;
    }
}

function manualClick(ev) {
    const a = ev.target && ev.target.closest ? ev.target.closest('a[data-anchor]') : null;
    if (!a) return;
    ev.preventDefault();
    const target = document.getElementById('m-' + a.dataset.anchor);
    if (target) {
        const search = document.getElementById('manual-search');
        if (search && search.value) { search.value = ''; filterManual(''); }
        target.scrollIntoView({behavior: 'smooth', block: 'start'});
    }
}

function filterManual(query) {
    const body = document.getElementById('manual-body');
    if (!body || !body.querySelectorAll) return;
    const q = String(query || '').trim().toLowerCase();
    let hits = 0;
    body.querySelectorAll('section').forEach(sec => {
        const show = !q || (!sec.dataset.intro && sec.textContent.toLowerCase().includes(q));
        sec.classList.toggle('is-hidden', !show && !(!q && sec.dataset.intro));
        if (show && q) hits++;
    });
    const none = document.getElementById('manual-nohit');
    if (none) none.classList.toggle('hidden', !q || hits > 0);
}

// Error messages belong to the page they came from: switching pages clears them
function clearErrorToasts() {
    const stack = document.getElementById('toast-stack');
    if(!stack || !stack.querySelectorAll) return;
    stack.querySelectorAll('.toast-error').forEach(t => t.remove());
}

async function switchTab(targetTab) {
    clearErrorToasts();
    ['start', 'hire', 'usermgmt', 'offboard', 'delete', 'pwdreset', 'templates', 'smtp', 'infra', 'reports', 'cert', 'processing', 'diagnose', 'faq'].forEach(tab => {
        const el = document.getElementById('tab-' + tab);
        if(el) el.classList.toggle('hidden', tab !== targetTab);
        const btn = document.getElementById('nav-' + tab);
        if(btn) {
            btn.classList.toggle('is-active', tab === targetTab);
            if(tab === targetTab) btn.setAttribute('aria-current', 'page'); else btn.removeAttribute('aria-current');
        }
    });
    toggleSidebar(false);
    if(targetTab !== 'offboard') setInactiveFilter(false);  // the filter only applies when coming from the start page card
    const main = document.querySelector('.app-main');
    if(main) main.scrollTop = 0;
    currentTab = targetTab;
    if(targetTab === 'reports') { await loadReports(); return; }
    if(targetTab === 'cert') { await Promise.all([loadCertificate(), loadDcPins()]); return; }
    if(targetTab === 'processing') { await loadProcessingRecord(); return; }
    if(targetTab === 'diagnose') return;  // built only on request (preview/download)
    if(targetTab === 'faq') { await loadManual(); return; }

    await refreshAllLdapData();
}

// ---------------------------------------------------------------
// Start page: what needs doing. The server counts live with LDAP filters on the DC (GET /api/dashboard, never
// cached) and sends only numbers - no account lists
// ---------------------------------------------------------------
function greeting(hour) {
    if(hour < 5) return 'Guten Abend';
    if(hour < 11) return 'Guten Morgen';
    if(hour < 18) return 'Guten Tag';
    return 'Guten Abend';
}

// Numbers count up to their value (from 0 on the first read, otherwise from the previous value), so it is
// visible that a new result has arrived. Only display: the value itself is set at once in data-value.
const COUNT_MS = 900;
const countTimers = new WeakMap();
function reducedMotion() {
    try { return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches); } catch(e) { return false; }
}
function countTo(el, target) {
    const prev = countTimers.get(el);
    if(prev) prev.cancelled = true;
    const from = /^\d+$/.test(String(el.textContent)) ? Number(el.textContent) : 0;
    el.dataset && (el.dataset.value = String(target));
    const raf = typeof requestAnimationFrame === 'function' ? requestAnimationFrame : null;
    if(!raf || from === target || reducedMotion()) { el.textContent = String(target); return; }
    const job = {cancelled: false};
    countTimers.set(el, job);
    const start = Date.now();
    const step = () => {
        if(job.cancelled) return;
        const t = Math.min(1, (Date.now() - start) / COUNT_MS);
        const eased = 1 - Math.pow(1 - t, 3);  // fast at first, slowing down towards the end
        el.textContent = String(Math.round(from + (target - from) * eased));
        if(t < 1) raf(step); else countTimers.delete(el);
    };
    raf(step);
}

function setDashCard(key, num, sub, calm) {
    const n = document.getElementById('dash-' + key + '-num');
    if(n) {
        if(/^\d+$/.test(String(num))) countTo(n, Number(num));
        else { const prev = countTimers.get(n); if(prev) prev.cancelled = true; n.textContent = num; }
    }
    const s = document.getElementById('dash-' + key + '-sub');
    if(s && sub !== null) s.textContent = sub;
    const card = document.getElementById('dash-' + key);
    if(card) card.classList.toggle('is-calm', !!calm);
}

function setNavBadge(tab, count) {
    const b = document.getElementById('nav-badge-' + tab);
    if(!b) return;
    b.textContent = count > 99 ? '99+' : String(count || '');
    b.classList.toggle('hidden', !count);
}

let dashLoading = false;
let dashShown = false;
async function loadDashboard(force) {
    if(dashLoading) return;
    dashLoading = true;
    try { await loadDashboardNow(force); } finally { dashLoading = false; }
}

async function loadDashboardNow(force) {
    const g = document.getElementById('start-greeting');
    if(g) g.textContent = greeting(new Date().getHours());
    const nm = document.getElementById('start-name');
    if(nm) nm.textContent = currentLoggedInUsername ? ', ' + currentLoggedInUsername : '';
    const admin = currentUserRole === 'Administrator';
    const cards = ['inactive', 'locked', 'delete'];
    cards.forEach(k => {
        const card = document.getElementById('dash-' + k);
        if(card) card.setAttribute('aria-busy', 'true');
        const num = document.getElementById('dash-' + k + '-num');
        if(num && num.classList) num.classList.toggle('is-empty', num.textContent === '–');
    });
    const busy = document.getElementById('dash-busy');
    if(busy && busy.classList && dashShown) busy.classList.remove('hidden');  // refresh of numbers already shown
    // While waiting something visibly moves: the seconds count up - on the cards during the first read,
    // next to "refreshing" afterwards (honest: it is the waiting time, not a fake number)
    const began = Date.now();
    const tick = () => {
        const secs = Math.floor((Date.now() - began) / 1000);
        if(!dashShown) cards.forEach(k => {
            const sub = document.getElementById('dash-' + k + '-sub');
            if(sub) sub.textContent = secs > 0 ? `Wird vom DC gelesen … ${secs} s` : 'Wird vom DC gelesen …';
        });
        const label = document.getElementById('dash-busy-text');
        if(label) label.textContent = secs > 0 ? `aktualisiert … ${secs} s` : 'aktualisiert …';
    };
    tick();
    const ticker = typeof setInterval === 'function' ? setInterval(tick, 1000) : null;
    // Only numbers: the DC counts with search filters, the browser never receives account lists here
    let data = null;
    try {
        const res = await fetch('/api/dashboard');
        if(res.ok) data = await res.json();
    } catch(e) { data = null; }
    if(ticker) clearInterval(ticker);
    cards.forEach(k => { const card = document.getElementById('dash-' + k); if(card) card.setAttribute('aria-busy', 'false'); });
    if(busy && busy.classList) busy.classList.add('hidden');
    renderDashboard(data, admin);
    if(data) dashShown = true;
}

// One card from one answer section: {count, never?} | {warning} | {error} | null (no answer)
function dashSection(key, part, notSet, sub, calmSub) {
    if(!part || part.error) { setDashCard(key, '–', 'Liste nicht lesbar', true); return 0; }
    if(part.warning) { setDashCard(key, '–', notSet, true); return 0; }
    const n = Number(part.count) || 0;
    setDashCard(key, String(n), n ? sub(part) : calmSub, !n);
    return n;
}

function renderDashboard(data, admin) {
    const asof = document.getElementById('dash-asof');
    if(asof) {
        if(data) {
            const t = new Date().toLocaleTimeString(uiLang === 'en' ? 'en-GB' : 'de-DE', {hour: '2-digit', minute: '2-digit'});
            asof.textContent = `Stand ${t} · aktualisiert sich jede Minute`;
        } else {
            asof.textContent = 'Der DC ist gerade nicht erreichbar – neuer Versuch in einer Minute.';
        }
    }
    const d = data || {};
    const inactive = dashSection('inactive', d.inactive, 'Noch nicht eingerichtet: Quell-OUs unter „Austritt“ festlegen',
        p => p.never ? `davon ${p.never} nie angemeldet` : 'Aktive Konten in den Offboarding-OUs, ältestes zuerst',
        'Aktive Konten in den Offboarding-OUs, ältestes zuerst');
    const locked = dashSection('locked', d.locked, 'Noch nicht eingerichtet: Quell-OUs unter „Passwort zurücksetzen“ festlegen',
        () => 'Zu viele falsche Passwörter', 'Alles in Ordnung');
    const deletable = admin ? dashSection('delete', d.deletion, 'Die Löschfunktion ist nicht aktiviert.', () => 'Deaktivierte Konten', 'Deaktivierte Konten') : 0;
    setNavBadge('offboard', inactive);
    setNavBadge('pwdreset', locked);
    setNavBadge('delete', deletable);
}

// Live without clicking: while the start page is open and the browser tab is visible, the counters
// are read fresh from the DC every minute and when returning to the tab - nothing is kept in the
// browser. Without user activity for 10 minutes it stops, so an unattended screen does not keep
// the session alive (every request extends it on the server).
const DASH_REFRESH_MS = 60000;
const DASH_ACTIVE_MS = 10 * 60000;
function dashAutoRefreshDue(now) {
    if(currentTab !== 'start' || !appVisible()) return false;
    if(typeof document.visibilityState === 'string' && document.visibilityState !== 'visible') return false;
    const box = document.getElementById('palette');
    if(box && box.classList && !box.classList.contains('hidden')) return false;
    return now - Math.max(lastActivity || 0, sharedActivity() || 0) < DASH_ACTIVE_MS;
}
function dashAutoRefresh() {
    if(dashAutoRefreshDue(Date.now())) safeLoad(loadDashboard, true);
}
let dashTimer = null;
function startDashAutoRefresh() {
    if(dashTimer) return;
    dashTimer = setInterval(dashAutoRefresh, DASH_REFRESH_MS);
    document.addEventListener('visibilitychange', dashAutoRefresh);
}

// Card "no logon for 90 days": open the offboarding list, oldest logon first, showing only the accounts the card
// counts (enabled, older than 90 days, not protected, not one's own) - the filter can be removed in the list
async function openInactiveAccounts() {
    setInactiveFilter(true);
    setOffboardSort('asc');
    await switchTab('offboard');
}

// ---------------------------------------------------------------
// Quick search (Ctrl+K / Cmd+K): people and pages in one place
// ---------------------------------------------------------------
const PALETTE_PAGES = [
    {tab: 'start', label: 'Start', icon: 'fa-house'},
    {tab: 'hire', label: 'Neuer Mitarbeiter', sub: 'Onboarding', icon: 'fa-user-plus'},
    {tab: 'usermgmt', label: 'Benutzerverwaltung', sub: 'OU und Gruppen', icon: 'fa-users'},
    {tab: 'pwdreset', label: 'Passwort zurücksetzen', icon: 'fa-key'},
    {tab: 'offboard', label: 'Austritt', sub: 'Offboarding', icon: 'fa-user-minus'},
    {tab: 'delete', label: 'Konten löschen', icon: 'fa-trash-can'},
    {tab: 'templates', label: 'Templates', icon: 'fa-layer-group'},
    {tab: 'smtp', label: 'E-Mail-Benachrichtigung', icon: 'fa-envelope'},
    {tab: 'infra', label: 'AD-Struktur', icon: 'fa-sitemap'},
    {tab: 'reports', label: 'Berichte', icon: 'fa-clipboard-list'},
    {tab: 'cert', label: 'Zertifikat', icon: 'fa-certificate'},
    {tab: 'processing', label: 'Verarbeitungsverzeichnis', sub: 'Datenschutz', icon: 'fa-file-shield'},
    {tab: 'diagnose', label: 'Diagnose', sub: 'Diagnosepaket', icon: 'fa-stethoscope'},
    {tab: 'faq', label: 'Handbuch', icon: 'fa-book'},
];
let palettePeople = [];
let paletteItems = [];
let paletteIndex = 0;

function visiblePage(tab) {
    const btn = document.getElementById('nav-' + tab);
    return !!btn && btn.style.display !== 'none';
}

// People are searched by the DC (POST /api/people): from 2 characters, 250 ms after the last key,
// at most 10 hits. Only the newest answer counts; nothing is kept after the search is closed.
let paletteQuery = '';
let paletteSearching = false;
let paletteSeq = 0;
let paletteTimer = null;
const PALETTE_MIN = 2;
const PALETTE_DELAY = 250;

function paletteInput() {
    const q = document.getElementById('palette-input').value.trim();
    if(paletteTimer) clearTimeout(paletteTimer);
    paletteTimer = null;
    if(q.length < PALETTE_MIN) {
        paletteSeq++;
        palettePeople = []; paletteQuery = ''; paletteSearching = false;
    } else {
        paletteSearching = true;
        paletteTimer = setTimeout(() => searchPeople(q), PALETTE_DELAY);
    }
    renderPalette();
}

async function searchPeople(q) {
    const seq = ++paletteSeq;
    let people = [];
    try {
        const res = await fetch('/api/people', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({q})});
        if(res.ok) people = ((await res.json()) || {}).people || [];
    } catch(e) { people = []; }
    if(seq !== paletteSeq) return;  // a newer search is under way
    palettePeople = people;
    paletteQuery = q;
    paletteSearching = false;
    renderPalette();
}

async function openPalette() {
    const box = document.getElementById('palette');
    if(!box) return;
    const opener = this && this.nodeType === 1 ? this : document.activeElement;
    toggleSidebar(false);
    const input = document.getElementById('palette-input');
    input.value = '';
    openModal('palette', opener);  // focuses the search field
    paletteSeq++;
    palettePeople = []; paletteQuery = ''; paletteSearching = false;
    renderPalette();
}

function closePalette() {
    closeModal('palette');
    if(paletteTimer) clearTimeout(paletteTimer);
    paletteTimer = null;
    paletteSeq++;
    palettePeople = []; paletteQuery = '';
}

function renderPalette() {
    const input = document.getElementById('palette-input');
    const list = document.getElementById('palette-list');
    if(!input || !list) return;
    const q = input.value.trim().toLowerCase();
    const pages = PALETTE_PAGES.filter(p => visiblePage(p.tab) && (!q || tr(p.label).toLowerCase().includes(q) || p.label.toLowerCase().includes(q)
        || (p.sub && p.sub.toLowerCase().includes(q))));
    const people = paletteQuery && paletteQuery.toLowerCase() === q ? palettePeople : [];
    paletteItems = [...people.map(p => ({kind: 'person', p})), ...pages.map(p => ({kind: 'page', p}))];
    paletteIndex = Math.min(paletteIndex, Math.max(0, paletteItems.length - 1));
    if(!q) paletteIndex = 0;
    let html = '';
    let i = 0;
    if(people.length) {
        html += '<p class="palette-group">Personen</p>';
        people.forEach(p => {
            const initials = String(p.name).split(/\s+/).filter(Boolean).slice(0, 2).map(w => w[0]).join('').toUpperCase();
            const where = {usermgmt: 'Benutzerverwaltung', offboard: 'Austritt', pwdreset: 'Passwort zurücksetzen'}[p.tab];
            html += `<button type="button" role="option" id="pal-${i}" class="palette-item${i === paletteIndex ? ' is-active' : ''}" data-on-click="paletteChoose(${i})" data-on-mousemove="paletteHover(${i})">`
                + `<span class="p-icon" translate="no">${esc(initials || '?')}</span><span class="min-w-0"><span translate="no">${esc(p.name)}</span>`
                + `<span class="p-sub"><span translate="no">${esc(p.sam)}${p.mail ? ' · ' + esc(p.mail) : ''}</span>${p.disabled ? ' · <span>deaktiviert</span>' : ''} · <span>öffnet</span> <span>${esc(where)}</span></span></span></button>`;
            i++;
        });
    } else if(paletteSearching) {
        html += '<p class="palette-empty">Suche im AD …</p>';
    } else if(q.length >= PALETTE_MIN && !pages.length) {
        html += '<p class="palette-empty">Keine Person und keine Seite gefunden.</p>';
    }
    if(pages.length) {
        html += '<p class="palette-group">Seiten</p>';
        pages.forEach(p => {
            html += `<button type="button" role="option" id="pal-${i}" class="palette-item${i === paletteIndex ? ' is-active' : ''}" data-on-click="paletteChoose(${i})" data-on-mousemove="paletteHover(${i})">`
                + `<span class="p-icon"><i class="fa-solid ${p.icon}" aria-hidden="true"></i></span><span class="min-w-0"><span>${esc(p.label)}</span>${p.sub ? `<span class="p-sub">${esc(p.sub)}</span>` : ''}</span></button>`;
            i++;
        });
    }
    list.innerHTML = html;
    input.setAttribute('aria-activedescendant', paletteItems.length ? 'pal-' + paletteIndex : '');
}

function paletteHover(i) {
    if(i === paletteIndex) return;
    paletteIndex = i;
    document.querySelectorAll('.palette-item').forEach((el, k) => el.classList.toggle('is-active', k === i));
}

function paletteKey(e) {
    if(e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        if(!paletteItems.length) return;
        paletteIndex = (paletteIndex + (e.key === 'ArrowDown' ? 1 : -1) + paletteItems.length) % paletteItems.length;
        renderPalette();
        const el = document.getElementById('pal-' + paletteIndex);
        if(el && el.scrollIntoView) el.scrollIntoView({block: 'nearest'});
    } else if(e.key === 'Enter') {
        e.preventDefault();
        paletteChoose(paletteIndex);
    } else if(e.key === 'Escape') {
        e.preventDefault();
        closePalette();
    }
}

const PALETTE_SEARCH = {
    usermgmt: ['usermgmt-search', () => filterUserMgmtTable()],
    offboard: ['offboard-search', () => filterOffboardTable()],
    pwdreset: ['pwdreset-search', () => filterPwdResetTable()],
};

async function paletteChoose(i) {
    const item = paletteItems[i];
    if(!item) return;
    closePalette();
    if(item.kind === 'page') { await switchTab(item.p.tab); return; }
    const [id, apply] = PALETTE_SEARCH[item.p.tab];
    const field = document.getElementById(id);
    if(field) field.value = item.p.sam || item.p.name;
    await switchTab(item.p.tab);
    if(field) { field.value = item.p.sam || item.p.name; apply(); }
}

if(document.addEventListener) document.addEventListener('keydown', e => {
    if((e.ctrlKey || e.metaKey) && !e.altKey && String(e.key).toLowerCase() === 'k') {
        if(typeof appVisible === 'function' && !appVisible()) return;
        e.preventDefault();
        const box = document.getElementById('palette');
        if(box && !box.classList.contains('hidden')) closePalette(); else openPalette();
    }
});

// ---------------------------------------------------------------
// Reports (administrators only): changes and log
// ---------------------------------------------------------------
let reportKind = 'audit';
let reportRows = [];
let reportNext = null;
let reportSummary = null;
const REPORT_ACTIONS = {
    'login': 'Anmeldung', 'logout': 'Abmeldung', 'onboard': 'Konto angelegt', 'offboarding': 'Offboarding',
    'offboarding-batch': 'Offboarding (mehrere)', 'offboarding-restore': 'Konto wiederhergestellt',
    'offboarding-record-dismiss': 'Wiederherstellungs-Eintrag verworfen', 'pwdreset': 'Passwort zurückgesetzt',
    'update-groups': 'Gruppen geändert', 'move-user': 'Konto verschoben',
    'deletion-simulate': 'Löschung simuliert', 'deletion-simulate-batch': 'Löschung simuliert (mehrere)',
    'deletion-execute': 'Konto gelöscht', 'deletion-batch': 'Konten gelöscht (mehrere)',
    'deletion-password-fail': 'Falsches Passwort bei Bestätigung', 'deletion-test': 'Speicherorte getestet',
    'template-save': 'Template gespeichert', 'template-delete': 'Template gelöscht', 'template-duplicate': 'Template kopiert',
    'exchange-test': 'Exchange-Verbindung getestet', 'privacy-report': 'Datenschutz-Auskunft erstellt', 'processing-record-save': 'Verarbeitungsverzeichnis gespeichert',
    'reports-delete': 'Berichte gelöscht', 'tls-upload': 'Zertifikat hochgeladen', 'tls-self-signed': 'Selbstsigniertes Zertifikat erzeugt', 'diagnose-package': 'Diagnosepaket erstellt'
};
const REPORT_LEVELS = {INFO: ['Info', 'rep-info'], WARNING: ['Warnung', 'rep-warn'], ERROR: ['Fehler', 'rep-fail'], CRITICAL: ['Fehler', 'rep-fail']};

function reportActionLabel(action) {
    if(REPORT_ACTIONS[action]) return REPORT_ACTIONS[action];
    if(action.startsWith('config-')) return 'Einstellungen gespeichert';
    return action;
}

function setReportKind(kind) {
    reportKind = kind;
    document.getElementById('rep-kind-audit').classList.toggle('is-on', kind === 'audit');
    document.getElementById('rep-kind-log').classList.toggle('is-on', kind === 'log');
    document.getElementById('rep-filter-audit').classList.toggle('hidden', kind !== 'audit');
    document.getElementById('rep-filter-log').classList.toggle('hidden', kind !== 'log');
    document.getElementById('rep-del-label').textContent = kind === 'audit' ? 'Änderungen löschen …' : 'Protokoll löschen …';
    loadReports();
}

function reportDetails(details) {
    const keys = Object.keys(details || {});
    if(!keys.length) return '';
    return keys.map(k => {
        const v = details[k];
        const text = Array.isArray(v) ? v.join(', ') : (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
        return `<b translate="no">${esc(k)}</b> <span translate="no">${esc(text.length > 300 ? text.slice(0, 300) + ' …' : text)}</span>`;
    }).join(' · ');
}

function renderReports() {
    const head = document.getElementById('rep-head');
    const body = document.getElementById('rep-body');
    if(!head || !body) return;
    const cols = reportKind === 'audit' ? ['Zeit', 'Benutzer', 'Aktion', 'Ziel und Details', 'Ergebnis'] : ['Zeit', 'Stufe', 'Quelle', 'Meldung'];
    head.innerHTML = cols.map(c => `<th class="p-3.5">${esc(c)}</th>`).join('');
    if(!reportRows.length) {
        const hint = reportKind === 'log' ? '<div class="mt-1 text-[11px]">Hier stehen technische Meldungen des Programms: Start, erkannter Verzeichnisdienst, gesendete E-Mails, Warnungen und Fehler. Was Benutzer getan haben, steht unter „Änderungen“.</div>' : '';
        body.innerHTML = `<tr><td colspan="${cols.length}" class="p-6 text-center text-slate-500">Keine Einträge gefunden.${hint}</td></tr>`;
    } else if(reportKind === 'audit') {
        body.innerHTML = reportRows.map(r => `<tr class="align-top hover:bg-slate-900/40">
            <td class="p-3.5 text-slate-400 whitespace-nowrap">${esc(fmtDateTime(r.ts, true))}</td>
            <td class="p-3.5 text-slate-100 font-medium">${nt(r.actor || '-')}</td>
            <td class="p-3.5 text-slate-200">${esc(reportActionLabel(r.action))}<div class="text-[11px] text-slate-500 font-mono" translate="no">${esc(r.action)}</div></td>
            <td class="p-3.5 max-w-[28rem]"><div class="font-mono text-[11px] text-slate-300 break-all">${nt(r.target || '')}</div><div class="rep-details mt-0.5">${reportDetails(r.details)}</div></td>
            <td class="p-3.5"><span class="rep-badge ${r.ok ? 'rep-ok' : 'rep-fail'}">${esc(r.ok ? 'Erfolgreich' : 'Fehlgeschlagen')}</span></td>
        </tr>`).join('');
    } else {
        body.innerHTML = reportRows.map(r => {
            const lv = REPORT_LEVELS[r.level] || [r.level, 'rep-info'];
            return `<tr class="align-top hover:bg-slate-900/40">
                <td class="p-3.5 text-slate-400 whitespace-nowrap">${esc(fmtDateTime(r.ts, true))}</td>
                <td class="p-3.5"><span class="rep-badge ${lv[1]}">${esc(lv[0])}</span></td>
                <td class="p-3.5 font-mono text-[11px] text-slate-400" translate="no">${esc(r.source)}</td>
                <td class="p-3.5 text-slate-200 whitespace-pre-wrap break-words max-w-[36rem]" translate="no">${esc(r.message)}</td>
            </tr>`;
        }).join('');
    }
    const more = document.getElementById('rep-more');
    if(more) more.classList.toggle('hidden', !reportNext);
    const info = document.getElementById('rep-info');
    const s = reportSummary && reportSummary[reportKind];
    if(info) info.textContent = s ? `${reportRows.length} von ${s.count} angezeigt` : '';
    const ret = document.getElementById('rep-retention');
    if(ret && reportSummary) {
        const d = (n) => n > 0 ? `${n} Tagen` : 'nie (unbegrenzt)';
        ret.textContent = `Automatisch gelöscht werden Änderungen nach ${d(reportSummary.audit.retentionDays)} und das Protokoll nach ${d(reportSummary.log.retentionDays)}. Hier können Sie Einträge vorher löschen.`;
    }
}

async function loadReports(append) {
    const q = (document.getElementById('rep-search').value || '').trim();
    const filter = document.getElementById(reportKind === 'audit' ? 'rep-filter-audit' : 'rep-filter-log').value;
    const params = new URLSearchParams({q: q, limit: '100'});
    params.set(reportKind === 'audit' ? 'result' : 'level', filter);
    if(append && reportNext) params.set('before', String(reportNext));
    const kind = reportKind;
    try {
        const [res, sum] = await Promise.all([
            fetch(`/api/reports/${kind}?` + params.toString()),
            append ? Promise.resolve(null) : fetch('/api/reports/summary')
        ]);
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showToast(detailText(data.detail) || 'Berichte konnten nicht geladen werden.', 'error'); return; }
        if(kind !== reportKind) return;
        if(sum && sum.ok) reportSummary = await sum.json();
        reportRows = append ? reportRows.concat(data.entries || []) : (data.entries || []);
        reportNext = data.nextBefore || null;
    } catch(e) {
        showToast('Berichte konnten nicht geladen werden.', 'error');
    }
    renderReports();
}

// ---------------------------------------------------------------
// Record of processing activities (Art. 30 GDPR): the server fills in what the program knows (texts in both
// languages), the administrator adds the rest. Printed from the state of the form.
// ---------------------------------------------------------------
let procData = null;      // last answer of the server
let procValues = {};      // what the form shows, also while it is hidden
let procRevision = 0;     // the saved state the form is based on
const procText = t => t ? (uiLang === 'en' ? t.en : t.de) : '';

function procDirty() {
    return !!procData && procData.fields.some(f => (procValues[f.key] || '').trim() !== (procData.values[f.key] || ''));
}
function procMissing() {
    return procData ? procData.fields.filter(f => f.required && !(procValues[f.key] || '').trim()) : [];
}

async function loadProcessingRecord() {
    try {
        const res = await fetch('/api/privacy/record');
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showToast(detailText(data.detail) || 'Das Verarbeitungsverzeichnis konnte nicht geladen werden.', 'error'); return; }
        // Unsaved input stays, together with the state it is based on: saving then notices a change by someone else
        if(procDirty()) procData = Object.assign({}, data, {values: procData.values, savedAt: procData.savedAt});
        else { procData = data; procValues = Object.assign({}, data.values); procRevision = data.revision; }
        renderProcessingRecord();
    } catch(e) { showToast('Das Verarbeitungsverzeichnis konnte nicht geladen werden.', 'error'); }
}

function procFieldHtml(f) {
    const id = 'proc-f-' + f.key;
    const css = 'w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-slate-100 text-sm focus:border-cyan-500 focus:outline-none';
    const common = `id="${id}" data-key="${esc(f.key)}" maxlength="${Number(f.max)}" aria-describedby="${id}-hint" autocomplete="off" data-on-input="procInput(this)" class="${css}"`;
    const value = esc(procValues[f.key] || '');
    const placeholder = f.suggestion ? ` placeholder="${esc(procText(f.suggestion))}"` : '';
    const need = f.required ? ` <span class="text-slate-500 font-normal">(${esc(tr('nötig'))})</span>` : '';
    return `<div class="${f.long ? 'md:col-span-2' : ''}"><label for="${id}" class="field-label">${esc(procText(f.label))}${need}</label>`
        + (f.long ? `<textarea ${common} rows="${f.suggestion ? 4 : 3}"${placeholder}>\n${value}</textarea>` : `<input type="text" ${common} value="${value}"${placeholder}>`)
        + `<p id="${id}-hint" class="text-xs text-slate-500 mt-1">${esc(procText(f.hint))}</p></div>`;
}

function procInput(el) {
    procValues[el.dataset.key] = el.value;
    renderProcStatus();
}

function renderProcStatus() {
    const missing = procMissing().length;
    const saved = procData.savedAt ? `${tr('Gespeichert am')} ${fmtDateTime(procData.savedAt)}` : tr('Noch nicht gespeichert');
    document.getElementById('proc-status').innerHTML =
        (missing ? `<span class="rep-badge rep-warn">${esc(missing === 1 ? tr('1 nötige Angabe fehlt') : tr(`${missing} nötige Angaben fehlen`))}</span>`
            : `<span class="rep-badge rep-ok">${esc(tr('Alle nötigen Angaben vorhanden'))}</span>`)
        + (procDirty() ? `<span class="rep-badge rep-info">${esc(tr('Änderungen nicht gespeichert'))}</span>` : '')
        + `<span translate="no">${esc(saved)}</span>`;
}

// One section filled in by the program: text, list, table (used on the page and in print)
function procAutoHtml(s) {
    let html = '';
    if(s.text) html += `<p>${esc(procText(s.text))}</p>`;
    if(s.list) html += '<ul>' + s.list.map(t => `<li>${esc(procText(t))}</li>`).join('') + '</ul>';
    if(s.table) html += '<table><thead><tr>' + s.table.head.map(t => `<th>${esc(procText(t))}</th>`).join('') + '</tr></thead><tbody>'
        + s.table.rows.map(r => '<tr>' + r.map(t => `<td>${esc(procText(t))}</td>`).join('') + '</tr>').join('') + '</tbody></table>';
    return html;
}

function renderProcessingRecord() {
    if(!procData) return;
    const doc = procData.document;
    document.getElementById('proc-hints-box').classList.toggle('hidden', !doc.hints.length);
    document.getElementById('proc-hints').innerHTML = doc.hints.map(h =>
        `<div class="diag-hint"><i class="fa-solid fa-circle-info mt-0.5"></i><span>${esc(procText(h))}</span></div>`).join('');
    document.getElementById('proc-fields').innerHTML = procData.fields.map(procFieldHtml).join('');
    document.getElementById('proc-auto').innerHTML = doc.sections.map(s => [s, procAutoHtml(s)]).filter(x => x[1])
        .map(x => `<h4>${esc(procText(x[0].title))}</h4>${x[1]}`).join('');
    renderProcStatus();
}

function saveProcessingRecord() {
    if(!procData) return;
    return busyRun('processing-record', 'proc-save-btn', 'Wird gespeichert …', async () => {
        const sent = Object.assign({}, procValues);
        try {
            const res = await fetch('/api/privacy/record', {method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({revision: procRevision, values: sent})});
            const data = await res.json().catch(() => ({}));
            if(!res.ok) { showToast(detailText(data.detail) || 'Das Verarbeitungsverzeichnis konnte nicht gespeichert werden.', 'error'); return; }
            procRevision = data.revision;
            procData.values = data.values;  // typed on while saving: stays in the form as an unsaved change
            procData.savedAt = data.savedAt;
            renderProcStatus();
            showToast('Verarbeitungsverzeichnis gespeichert.', 'success');
        } catch(e) { showToast('Das Verarbeitungsverzeichnis konnte nicht gespeichert werden.', 'error'); }
    });
}

function procPrintField(f, plain) {
    const value = (procValues[f.key] || '').trim();
    let html = '';
    if(value) html = `<div class="given">${esc(value)}</div>`;
    else if(f.suggestion) html = `<div class="given">${esc(procText(f.suggestion))}</div><div class="open">${esc(tr('Vorschlag des Programms – noch zu prüfen'))}</div>`;
    else if(f.required) html = `<div class="open">${esc(tr('noch auszufüllen'))}</div>`;
    if(!html) return '';
    return plain ? html : `<div class="field"><div class="label">${esc(procText(f.label))}</div><div>${html}</div></div>`;
}

function processingRecordHtml() {
    const T = text => esc(tr(text));
    const doc = procData.document;
    const byKey = {};
    procData.fields.forEach(f => { byKey[f.key] = f; });
    const sections = doc.sections.map(s => [s, procAutoHtml(s) + (s.fields || []).map(k => procPrintField(byKey[k], s.plain)).join('')])
        .filter(x => x[1]).map((x, i) => `<section><h2>${i + 1}. ${esc(procText(x[0].title))}</h2>${x[1]}</section>`).join('');
    const today = new Date().toLocaleDateString(uiLang === 'en' ? 'en-GB' : 'de-DE');
    const draft = procDirty() || !procData.savedAt;
    const sign = who => `<div class="sign"><div class="line"></div>${T('Ort, Datum')}, ${T(who)}</div>`;
    return `<!DOCTYPE html>
        <html lang="${uiLang}">
        <head>
            <meta charset="UTF-8">
            <title>${T('Verzeichnis von Verarbeitungstätigkeiten')} - SAMONBOARDING</title>
            <style>
                @page { size: A4; margin: 18mm 16mm; }
                body { font-family: Arial, sans-serif; font-size: 14px; margin: 0; color: #1e293b; line-height: 1.5; }
                @media screen { body { max-width: 800px; margin: 32px auto; padding: 0 20px; } }
                header { border-bottom: 2px solid #0284c7; padding-bottom: 12px; margin-bottom: 18px; }
                h1 { margin: 0; color: #0284c7; font-size: 22px; }
                header p { margin: 4px 0 0; color: #475569; font-size: 13px; }
                .draft { display: inline-block; margin-top: 8px; padding: 3px 10px; border: 1px solid #b45309; border-radius: 6px; color: #b45309; font-weight: bold; font-size: 13px; }
                h2 { font-size: 15px; margin: 20px 0 6px; color: #0f172a; break-after: avoid; }
                p { margin: 0 0 6px; }
                ul { margin: 0 0 6px; padding-left: 20px; }
                table { width: 100%; border-collapse: collapse; margin-bottom: 8px; }
                th, td { text-align: left; vertical-align: top; border: 1px solid #cbd5e1; padding: 5px 8px; font-size: 13px; overflow-wrap: break-word; }
                td:first-child { width: 26%; }
                th { background: #f1f5f9; }
                tr, li, .sign { break-inside: avoid; }
                .field { display: flex; gap: 12px; margin: 6px 0; }
                .label { width: 190px; flex: none; font-weight: bold; color: #475569; }
                .field > div:last-child { flex: 1; min-width: 0; }
                .given { white-space: pre-wrap; overflow-wrap: anywhere; }
                .open { color: #b45309; font-style: italic; }
                .signs { display: flex; gap: 40px; margin-top: 56px; }
                .sign { flex: 1; font-size: 12px; color: #475569; }
                .line { border-bottom: 1px solid #475569; margin-bottom: 4px; }
                footer { margin-top: 28px; font-size: 12px; color: #64748b; }
            </style>
        </head>
        <body>
            <header>
                <h1>${T('Verzeichnis von Verarbeitungstätigkeiten')}</h1>
                <p>${T('nach Art. 30 Abs. 1 DSGVO')} · ${T('Stand')} ${esc(today)}</p>
                ${draft ? `<div class="draft">${T('Entwurf – nicht gespeichert')}</div>` : ''}
            </header>
            ${sections}
            <div class="signs">${sign('Unterschrift Verantwortlicher')}${sign('Unterschrift Datenschutzbeauftragter')}</div>
            <footer>${T('Erstellt mit')} SAMONBOARDING ${esc(doc.version)}. ${T('Fristen, Empfänger und Maßnahmen entsprechen den Einstellungen am Tag des Ausdrucks.')}</footer>
        </body>
        </html>`;
}

function printProcessingRecord() {
    if(!procData) return;
    const printWindow = window.open('', '_blank');
    if(!printWindow) {
        alert(tr('Das Fenster zum Drucken wurde blockiert. Bitte Pop-ups für diese Seite erlauben.'));
        return;
    }
    printWindow.document.write(processingRecordHtml());
    printWindow.document.close();
    // Print from here: the new window inherits the page's CSP, an inline script there would be blocked
    printWindow.focus();
    printWindow.print();
}

// F5 or closing the tab must not silently throw away what was typed. Signing out and the idle sign-out do not ask:
// the page has to disappear then
let leavingOnPurpose = false;
if(typeof window !== 'undefined' && window.addEventListener) window.addEventListener('beforeunload', e => {
    if(!leavingOnPurpose && procDirty()) { e.preventDefault(); e.returnValue = ''; }
});

// ---------------------------------------------------------------
// HTTPS certificate (administrators only)
// ---------------------------------------------------------------
let certMode = 'pfx';

function setCertMode(mode) {
    certMode = mode;
    ['pfx', 'pem'].forEach(m => {
        document.getElementById('cert-mode-' + m).classList.toggle('is-on', m === mode);
        document.getElementById('cert-fields-' + m).classList.toggle('hidden', m !== mode);
        document.getElementById('cert-hint-' + m).classList.toggle('hidden', m !== mode);
    });
}

function renderCertificate(c) {
    const badge = document.getElementById('cert-badge');
    const dl = document.getElementById('cert-current');
    if(!c || !dl) return;
    const expired = c.daysLeft < 0, soon = !expired && c.daysLeft <= (c.warnDays || 30);
    badge.className = 'rep-badge ' + (expired ? 'rep-fail' : (c.selfSigned || soon ? 'rep-warn' : 'rep-ok'));
    badge.textContent = expired ? 'Abgelaufen' : (c.selfSigned ? 'Selbstsigniert' : 'Eigenes Zertifikat');
    const days = expired ? `abgelaufen seit ${-c.daysLeft} Tagen` : `noch ${c.daysLeft} Tage`;
    const rows = [
        ['Ausgestellt für', `<span class="font-mono text-slate-200" translate="no">${esc(c.subject)}</span>`],
        ['Aussteller', `<span class="font-mono text-slate-200" translate="no">${esc(c.issuer)}</span>`],
        ['Namen im Zertifikat', `<span class="font-mono text-slate-200 break-all" translate="no">${esc((c.names || []).join(', ') || '-')}</span>`],
        ['Gültig bis', `<span class="${expired ? 'text-rose-300' : (soon ? 'text-amber-300' : 'text-slate-200')}">${esc(fmtDateTime(c.notAfter))} (${esc(days)})</span>`],
        ['Schlüssel', `<span class="text-slate-200" translate="no">${esc(c.keyType)}</span>`],
        ['Zwischenzertifikate', `<span class="text-slate-200">${Number(c.chainLength) || 0}</span>`],
        ['Fingerabdruck (SHA-256)', `<span class="font-mono text-[10px] text-slate-400 break-all" translate="no">${esc(c.fingerprint)}</span>`]
    ];
    dl.innerHTML = rows.map(([k, v]) => `<div><dt class="text-slate-500 mb-0.5">${esc(k)}</dt><dd>${v}</dd></div>`).join('');
    const names = document.getElementById('cert-ss-names');
    if(names && !names.value) names.value = ((c.hostnames && c.hostnames.length) ? c.hostnames : (c.selfSigned ? c.names : [])).join(', ');
}

async function loadCertificate() {
    try {
        const res = await fetch('/api/tls/info');
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showToast(detailText(data.detail) || 'Zertifikat konnte nicht gelesen werden.', 'error'); return; }
        renderCertificate(data.certificate);
    } catch(e) { showToast('Zertifikat konnte nicht gelesen werden.', 'error'); }
}

function readFileBase64(input) {
    const file = input && input.files && input.files[0];
    if(!file) return Promise.resolve('');
    if(file.size > 1024 * 1024) return Promise.reject(new Error('Die Datei ist zu groß (höchstens 1 MB).'));
    return new Promise((resolve, reject) => {
        const r = new FileReader();
        r.onload = () => {
            const bytes = new Uint8Array(r.result);
            let bin = '';
            for(let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
            resolve(btoa(bin));
        };
        r.onerror = () => reject(new Error('Die Datei konnte nicht gelesen werden.'));
        r.readAsArrayBuffer(file);
    });
}

function showCertResult(kind, html) {
    const box = document.getElementById('cert-result');
    const cls = kind === 'ok' ? 'border-emerald-500/30 bg-emerald-500/5 text-emerald-200' : (kind === 'warn' ? 'border-amber-500/30 bg-amber-500/5 text-amber-200' : 'border-rose-500/30 bg-rose-500/5 text-rose-300');
    box.className = `p-4 rounded-xl border text-xs space-y-1 ${cls}`;
    box.innerHTML = html;
}

async function uploadCertificate() {
    const btn = document.getElementById('cert-upload-btn');
    btn.disabled = true;
    try {
        const body = {password: document.getElementById('cert-password').value};
        if(certMode === 'pfx') {
            body.pfx = await readFileBase64(document.getElementById('cert-pfx'));
            if(!body.pfx) { showToast('Bitte eine PFX/P12-Datei auswählen.', 'error'); return; }
        } else {
            body.cert = await readFileBase64(document.getElementById('cert-file'));
            body.key = await readFileBase64(document.getElementById('cert-key'));
            body.chain = await readFileBase64(document.getElementById('cert-chain'));
            if(!body.cert) { showToast('Bitte das Zertifikat auswählen.', 'error'); return; }
        }
        const res = await fetch('/api/tls/upload', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showCertResult('error', `<p><i class="fa-solid fa-circle-exclamation mr-1"></i>${esc(tr(detailText(data.detail) || 'Übernahme fehlgeschlagen.'))}</p>`); return; }
        renderCertificate(data.certificate);
        ['cert-pfx', 'cert-file', 'cert-key', 'cert-chain', 'cert-password'].forEach(id => { const el = document.getElementById(id); if(el) el.value = ''; });
        const warns = (data.warnings || []).map(w => `<p><i class="fa-solid fa-triangle-exclamation mr-1"></i>${esc(tr(w))}</p>`).join('');
        const live = data.live ? 'Das Zertifikat ist ab sofort aktiv. Seite neu laden, damit der Browser es verwendet.' : 'Gespeichert. Es wird nach einem Neustart des Containers aktiv.';
        showCertResult(warns ? 'warn' : 'ok', `<p><i class="fa-solid fa-circle-check mr-1"></i>${esc(tr(live))}</p>${warns}`);
        showToast('Zertifikat übernommen.', 'success');
    } catch(e) {
        showCertResult('error', `<p>${esc(tr(e.message || 'Übernahme fehlgeschlagen.'))}</p>`);
    } finally {
        btn.disabled = false;
    }
}

async function createSelfSigned() {
    const names = (document.getElementById('cert-ss-names').value || '').split(',').map(n => n.trim()).filter(Boolean);
    if(!confirm('Ein neues selbstsigniertes Zertifikat erzeugen und sofort verwenden? Das bisherige wird als .prev aufbewahrt.')) return;
    try {
        const res = await fetch('/api/tls/self-signed', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({names})});
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showToast(detailText(data.detail) || 'Erzeugen fehlgeschlagen.', 'error'); return; }
        renderCertificate(data.certificate);
        showToast(data.live ? 'Selbstsigniertes Zertifikat erzeugt und aktiv.' : 'Selbstsigniertes Zertifikat erzeugt. Aktiv nach Neustart.', 'success');
    } catch(e) { showToast('Erzeugen fehlgeschlagen.', 'error'); }
}

// ---------------------------------------------------------------
// Trusted DC certificates (pinned on first contact, dc_pins.py)
// ---------------------------------------------------------------
const DC_TRANSPORT_TEXT = {
    'ldaps': 'LDAPS (verschlüsselt, Zertifikat geprüft)',
    'ldap-sealed-kerberos': 'Port 389, verschlüsselt mit Kerberos (der DC weist sich aus)',
    'ldap-sealed-ntlm': 'Port 389, verschlüsselt mit NTLM (ohne Zertifikat)',
    'ldap-plain': 'Port 389, UNVERSCHLÜSSELT (LDAP_ALLOW_PLAIN)'
};

function fingerprintHtml(fp) {
    const f = String(fp || '').toLowerCase();
    return `<span class="font-mono text-[11px] text-slate-200" translate="no">${esc(f.slice(0, 32))}<br>${esc(f.slice(32))}</span>`;
}

function renderDcPins(data) {
    const mode = document.getElementById('dcpins-mode');
    const rows = document.getElementById('dcpins-rows');
    if(!mode || !rows) return;
    let transport = DC_TRANSPORT_TEXT[data.transport] || '';
    if(data.transport === 'ldaps' && data.mode === 'trust') transport = 'LDAPS (verschlüsselt, Zertifikat NICHT geprüft – LDAP_CERT_MODE=trust)';
    if(data.transport === 'ldaps' && data.mode === 'verify') transport = 'LDAPS (verschlüsselt, Zertifikat geprüft mit LDAP_CA_FILE)';
    const parts = [];
    if(transport) parts.push(`<span>Verbindung zum DC:</span> <span class="${data.transport === 'ldap-plain' || (data.transport === 'ldaps' && data.mode === 'trust') ? 'text-amber-300' : 'text-slate-200'}">${esc(transport)}</span>`);
    if(data.mode === 'verify') parts.push('<span>Das Zertifikat wird mit der CA-Datei aus <span class="font-mono" translate="no">LDAP_CA_FILE</span> geprüft – gemerkte Zertifikate werden dann nicht verwendet.</span>');
    if(data.mode === 'trust') parts.push('<span class="text-amber-300">Automatisches Merken ist ausgeschaltet (<span class="font-mono" translate="no">LDAP_CERT_MODE=trust</span>).</span>');
    mode.innerHTML = parts.join('<br>');
    const pins = data.pins || [];
    rows.innerHTML = pins.length ? pins.map(p => `<tr class="border-t border-slate-800 align-top">
        <td class="py-2 pr-3 font-mono text-slate-200" translate="no">${esc(p.host)}</td>
        <td class="py-2 pr-3 text-slate-200 break-words max-w-[22rem]"><span translate="no">${esc(p.subject)}</span> <span class="text-slate-500">(${p.isCa ? 'CA' : 'DC'})</span></td>
        <td class="py-2 pr-3">${fingerprintHtml(p.fingerprint)}</td>
        <td class="py-2 pr-3 text-slate-200 whitespace-nowrap">${esc(String(p.notAfter || '').slice(0, 10))}</td>
        <td class="py-2 text-slate-200 whitespace-nowrap">${esc(p.lastSeen ? fmtDateTime(p.lastSeen) : '')}</td></tr>`).join('')
        : `<tr><td colspan="5" class="py-3 text-slate-500"><span>${data.mode === 'auto' ? 'Noch kein Zertifikat gemerkt – das passiert bei der nächsten Anmeldung über LDAPS.' : 'Keine gemerkten Zertifikate.'}</span></td></tr>`;
    const box = document.getElementById('dcpins-pending');
    const waiting = data.pending || [];
    box.classList.toggle('hidden', !waiting.length);
    document.getElementById('dcpins-pending-rows').innerHTML = waiting.map(p => `<tr class="border-t border-amber-500/20 align-top">
        <td class="py-2 pr-3 font-mono text-slate-200" translate="no">${esc(p.host)}</td>
        <td class="py-2 pr-3 text-slate-200 break-words max-w-[22rem]"><span translate="no">${esc(p.subject)}</span><br><span class="text-slate-500" translate="no">${esc((p.names || []).join(', '))}</span></td>
        <td class="py-2 pr-3">${fingerprintHtml(p.fingerprint)}</td>
        <td class="py-2 whitespace-nowrap"><button type="button" data-host="${esc(p.host)}" data-fp="${esc(p.fingerprint)}" data-on-click="decideDcPin(this.dataset.host, this.dataset.fp, 'approve')" class="btn-primary px-3 py-1.5 rounded-lg text-[11px] font-semibold text-white">Freigeben</button>
            <button type="button" data-host="${esc(p.host)}" data-on-click="decideDcPin(this.dataset.host, '', 'discard')" class="ml-1 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-lg text-[11px] text-slate-200">Verwerfen</button></td></tr>`).join('');
}

async function loadDcPins() {
    try {
        const res = await fetch('/api/dc-pins');
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showToast(detailText(data.detail) || 'DC-Zertifikate konnten nicht gelesen werden.', 'error'); return; }
        renderDcPins(data);
    } catch(e) { showToast('DC-Zertifikate konnten nicht gelesen werden.', 'error'); }
}

async function decideDcPin(host, fingerprint, action) {
    const question = action === 'approve'
        ? `Zertifikat von ${host} freigeben?\n\nFingerabdruck (SHA-256):\n${fingerprint}\n\nNur freigeben, wenn er mit dem Zertifikat auf dem DC übereinstimmt.`
        : `Wartenden Eintrag ${host} verwerfen? Meldet sich der DC wieder, wartet er erneut auf Freigabe.`;
    if(!confirm(question)) return;
    try {
        const res = await fetch('/api/dc-pins/decide', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({host, fingerprint, action})});
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showToast(detailText(data.detail) || 'Das hat nicht geklappt.', 'error'); await loadDcPins(); return; }
        showToast(action === 'approve' ? 'DC freigegeben – sein Zertifikat ist jetzt gemerkt.' : 'Wartender Eintrag verworfen.', 'success');
        await loadDcPins();
        if(typeof loadHostNotices === 'function') loadHostNotices();
    } catch(e) { showToast('Das hat nicht geklappt.', 'error'); }
}

function openReportsDelete() {
    const age = Number(document.getElementById('rep-del-age').value) || 0;
    const text = reportKind === 'audit'
        ? (age ? `Alle Änderungen löschen, die älter als ${age} Tage sind?` : 'Wirklich alle Änderungen löschen?')
        : (age ? `Alle Protokoll-Einträge löschen, die älter als ${age} Tage sind?` : 'Wirklich alle Protokoll-Einträge löschen?');
    document.getElementById('rep-del-text').textContent = text;
    document.getElementById('rep-del-pass').value = '';
    openModal('reports-delete-modal', this);
}

function closeReportsDelete() {
    closeModal('reports-delete-modal');
    document.getElementById('rep-del-pass').value = '';
}

async function executeReportsDelete() {
    const btn = document.getElementById('rep-del-exec');
    const password = document.getElementById('rep-del-pass').value;
    if(!password) { showToast('Bitte das Passwort zur Bestätigung eingeben.', 'error'); return; }
    btn.disabled = true;
    try {
        const res = await fetch('/api/reports/delete', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({kind: reportKind, olderThanDays: Number(document.getElementById('rep-del-age').value) || 0, password: password})
        });
        const data = await res.json().catch(() => ({}));
        if(!res.ok) { showToast(detailText(data.detail) || 'Löschen fehlgeschlagen.', 'error'); return; }
        closeReportsDelete();
        showToast(data.removed === 1 ? '1 Eintrag gelöscht.' : `${data.removed} Einträge gelöscht.`, 'success');
        await loadReports();
    } catch(e) {
        showToast('Löschen fehlgeschlagen.', 'error');
    } finally {
        btn.disabled = false;
    }
}

// ---------------------------------------------------------------
// Delete accounts (administrators only) - configuration and simulation
// ---------------------------------------------------------------
let cachedDeleteUsers = [];
let delPlan = null;
const DEL_LOCATIONS = [
    {kind: 'profile', key: 'del-profile', attr: true, suffixes: true},
    {kind: 'folderRedirection', key: 'del-redir', attr: false, suffixes: false},
    {kind: 'home', key: 'del-home', attr: true, suffixes: false}
];

// Never translate AD data (names, DNs, paths)
function nt(value) {
    return `<span translate="no">${esc(value)}</span>`;
}

function fmtBytes(n) {
    n = Number(n) || 0;
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while(n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n : n.toFixed(1)) + ' ' + units[i];
}

async function loadDeletionConfig() {
    if(currentUserRole !== "Administrator") return;
    const res = await fetch('/api/deletion-config');
    if(!res.ok) return;
    const cfg = await res.json();
    document.getElementById('del-enabled').checked = !!cfg.enabled;
    const offTarget = document.getElementById('off-cfg-target');
    document.getElementById('del-cfg-ou').value = cfg.disabledOu || (offTarget ? offTarget.value : '') || '';
    DEL_LOCATIONS.forEach(loc => {
        const c = cfg[loc.kind] || {};
        document.getElementById(loc.key + '-enabled').checked = !!c.enabled;
        document.getElementById(loc.key + '-roots').value = (c.roots || []).join('\n');
        if(loc.attr) document.getElementById(loc.key + '-attr').checked = c.useAdAttr !== false;
        if(loc.suffixes) document.getElementById(loc.key + '-suffixes').value = (c.suffixes || []).join(', ');
        document.getElementById(loc.key + '-take').checked = !!c.takeOwnership;
    });
}

function saveDeletionConfig() { return busyRun('deletion-config', 'btn-save-deletion', 'Wird gespeichert …', _saveDeletionConfig); }
function deletionFormData() {
    const data = {
        enabled: document.getElementById('del-enabled').checked,
        disabledOu: document.getElementById('del-cfg-ou').value
    };
    DEL_LOCATIONS.forEach(loc => {
        data[loc.kind] = {
            enabled: document.getElementById(loc.key + '-enabled').checked,
            roots: document.getElementById(loc.key + '-roots').value.split('\n').map(x => x.trim()).filter(Boolean),
            useAdAttr: loc.attr ? document.getElementById(loc.key + '-attr').checked : false,
            suffixes: loc.suffixes ? document.getElementById(loc.key + '-suffixes').value.split(/[\s,;]+/).filter(Boolean) : [],
            takeOwnership: document.getElementById(loc.key + '-take').checked
        };
    });
    return data;
}

async function _saveDeletionConfig() {
    if(currentUserRole !== "Administrator") return alert("Keine Berechtigung.");
    const data = deletionFormData();
    const res = await fetch('/api/deletion-config', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) });
    if(res.ok) {
        alert("Konfiguration gespeichert!");
        await refreshAllLdapData();
    } else {
        const err = await res.json().catch(() => ({}));
        alert(detailText(err.detail) || "Fehler beim Speichern der Konfiguration.", 'error');
    }
}

// Tests the base paths in the form (not the saved ones), so a path can be checked before saving
function testDeletionPaths() { return busyRun('deletion-test', 'btn-test-deletion', 'Wird geprüft …', _testDeletionPaths); }
async function _testDeletionPaths() {
    const box = document.getElementById('del-test-result');
    box.innerHTML = '<div class="text-slate-400">Teste Verbindung...</div>';
    let res, data;
    try {
        res = await fetch('/api/deletion/test', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(deletionFormData()) });
        data = await res.json().catch(() => ({}));
    } catch(e) { box.innerHTML = '<div class="text-rose-400">Verbindungsfehler.</div>'; return; }
    if(!res.ok) { box.innerHTML = `<div class="text-rose-400">${esc(detailText(data.detail) || 'Fehler beim Test.')}</div>`; return; }
    box.innerHTML = data.results.map(r => `<div class="p-2.5 rounded-xl border ${r.ok ? 'border-emerald-500/30 bg-emerald-500/5' : 'border-rose-500/30 bg-rose-500/5'}">
        <span class="${r.ok ? 'text-emerald-400' : 'text-rose-400'}">${r.ok ? '✔' : '✖'}</span> <strong class="text-slate-200">${esc(r.label)}</strong> <span class="text-slate-300">${nt(r.root)}</span>
        <div class="text-[11px] text-slate-400 mt-0.5">${esc(r.message)}${r.ok ? ' (' + r.entries + ' Einträge)' : ''}</div></div>`).join('');
}

async function loadDeletionUsers(force) {
    if(currentUserRole !== "Administrator") return;
    const res = await fetch('/api/deletion/users' + freshQuery(force));
    if(!res.ok) return;
    const data = await res.json();
    cachedDeleteUsers = data.users || [];
    renderDeletionTable(cachedDeleteUsers, data.warning);
}

function filterDeletionTable() {
    const q = document.getElementById('del-search').value.toLowerCase();
    renderDeletionTable(cachedDeleteUsers.filter(u => (u.name || '').toLowerCase().includes(q) || (u.sam || '').toLowerCase().includes(q)));
}

const DEL_BATCH_MAX = 25;
const delSelected = new Set();
let delBatchPlan = null;
let delJobTimer = null;
let delView = 0;  // changes whenever the page shows something else: a reply still on its way must not overwrite it

function updateDeletionSelection() {
    const n = delSelected.size;
    const cnt = document.getElementById('del-sel-count');
    if(cnt) cnt.textContent = n;
    const btn = document.getElementById('del-batch-sim-btn');
    if(btn) btn.disabled = n === 0;
}

function toggleDeletionSelect(dn, on) {
    if(on) {
        if(delSelected.size >= DEL_BATCH_MAX) {
            alert(`Pro Durchlauf sind höchstens ${DEL_BATCH_MAX} Konten erlaubt.`);
            filterDeletionTable();
            return;
        }
        delSelected.add(dn);
    } else {
        delSelected.delete(dn);
    }
    updateDeletionSelection();
}

function toggleSelectAllDeletion(on) {
    const q = document.getElementById('del-search').value.toLowerCase();
    const visible = cachedDeleteUsers.filter(u => u.disabled && !u.self && !u.protected && ((u.name || '').toLowerCase().includes(q) || (u.sam || '').toLowerCase().includes(q)));
    if(!on) visible.forEach(u => delSelected.delete(u.dn));
    else {
        let skipped = 0;
        visible.forEach(u => { if(delSelected.size < DEL_BATCH_MAX) delSelected.add(u.dn); else if(!delSelected.has(u.dn)) skipped++; });
        if(skipped) alert(`Es wurden ${DEL_BATCH_MAX} Konten ausgewählt, ${skipped} weitere nicht (Obergrenze pro Durchlauf).`);
    }
    filterDeletionTable();
}

function renderDeletionTable(users, warning) {
    const tbody = document.getElementById('del-user-list');
    document.getElementById('del-count').textContent = accountsText(users.length);
    if(users.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" class="p-6 text-center text-slate-500 italic">${esc(warning || 'Keine Konten gefunden.')}</td></tr>`;
        return;
    }
    const known = new Set(cachedDeleteUsers.map(u => u.dn));
    [...delSelected].forEach(dn => { if(!known.has(dn)) delSelected.delete(dn); });
    updateDeletionSelection();
    tbody.innerHTML = users.map(u => {
        let status = '<span class="text-emerald-400">Deaktiviert</span>';
        let box = `<input type="checkbox" data-dn="${esc(u.dn)}" ${delSelected.has(u.dn) ? 'checked' : ''} data-on-change="toggleDeletionSelect(this.dataset.dn, this.checked)" aria-label="${esc(u.name || u.sam)} auswählen" class="del-sel accent-cyan-500">`;
        let action = `<button data-dn="${esc(u.dn)}" data-on-click="simulateDeletion(this.dataset.dn)" class="px-3 py-1.5 bg-amber-600 hover:bg-amber-500 text-white rounded-lg font-medium transition-all shadow"><i class="fa-solid fa-flask mr-1"></i> Simulation</button>`;
        if(u.self) { status = '<span class="text-slate-500">Eigenes Konto</span>'; action = ''; box = ''; }
        else if(u.protected) { status = `<span class="text-amber-400" title="${esc(u.protected)}"><i class="fa-solid fa-lock mr-1"></i>Geschützt: ${esc(u.protected)}</span>`; action = ''; box = ''; }
        else if(!u.disabled) { status = '<span class="text-amber-400">Noch aktiv</span>'; action = ''; box = ''; }
        return `<tr class="hover:bg-slate-900/40"><td class="p-3.5">${box}</td><td class="p-3.5 text-slate-100 font-sans">${nt(u.name)}</td><td class="p-3.5 text-slate-300">${nt(u.sam)}</td><td class="p-3.5">${status}</td><td class="p-3.5 text-right">${action}</td></tr>`;
    }).join('');
}

const DEL_STATUS = {
    found: ['Vorhanden', 'text-emerald-400'],
    takeover: ['Besitz nötig', 'text-amber-400'],
    missing: ['Nicht vorhanden', 'text-slate-500'],
    denied: ['Kein Zugriff', 'text-rose-400'],
    error: ['Fehler', 'text-rose-400'],
    skipped: ['Übersprungen', 'text-amber-400']
};

function delSimRows(targets) {
    return targets.map(t => {
        const st = DEL_STATUS[t.status] || [t.status, 'text-slate-400'];
        const notes = [t.message && !['found', 'missing'].includes(t.status) ? t.message : '', ...(t.warnings || [])].filter(Boolean).map(m => `<div class="text-[11px] text-amber-300/90 font-sans">${esc(m)}</div>`).join('');
        const numbers = t.status === 'found' ? `${t.files}${t.truncated ? '+' : ''} Dateien, ${t.dirs} Ordner, ${esc(fmtBytes(t.size))}${t.links ? ', ' + t.links + ' Verknüpfung(en)' : ''}` : (t.status === 'takeover' ? 'Inhalt vorab nicht zählbar' : '');
        return `<tr><td class="p-3 text-slate-200 font-sans">${esc(t.label)}</td>
            <td class="p-3"><div class="text-slate-300 break-all">${nt(t.path || '-')}</div><div class="text-[10px] text-slate-500 font-sans">Quelle: ${esc(t.source)}</div>${notes}</td>
            <td class="p-3 ${st[1]}">${esc(st[0])}</td><td class="p-3 text-slate-300">${numbers}</td></tr>`;
    }).join('');
}

async function simulateDeletion(userDn) {
    delView++;
    if(delJobTimer) { clearTimeout(delJobTimer); delJobTimer = null; }  // do not let it overwrite the display of a batch run
    const box = document.getElementById('del-sim-result');
    box.innerHTML = '<div class="text-xs text-slate-400">Simulation läuft (kann bei großen Profilen etwas dauern)...</div>';
    const res = await fetch('/api/deletion/simulate', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ userDn }) });
    const data = await res.json();
    if(!res.ok) { box.innerHTML = `<div class="p-4 rounded-xl border border-rose-500/30 bg-rose-500/5 text-xs text-rose-300">${esc(detailText(data.detail) || 'Fehler bei der Simulation.')}</div>`; return; }
    const a = data.account, sum = data.summary;
    const rows = delSimRows(data.targets);
    const warn = (data.warnings || []).map(w => `<li>${esc(w)}</li>`).join('');
    delPlan = data.planId ? { dn: a.dn, planId: data.planId, sam: a.sam } : null;
    let deleteBox = '';
    if(data.planId) {
        const until = data.planExpiresAt ? fmtTime(data.planExpiresAt) : '';
        const skipped = data.targets.filter(t => t.status === 'skipped').length;
        deleteBox = `<div class="p-4 rounded-xl border border-rose-500/40 bg-rose-500/5 text-xs space-y-3">
            <div class="text-rose-300 font-semibold"><i class="fa-solid fa-triangle-exclamation mr-1"></i> Endgültig löschen</div>
            <p class="text-slate-300">Das AD-Konto <strong>${nt(a.sam)}</strong> und alle oben als „Vorhanden“ oder „Besitz nötig“ gezeigten Ordner werden <strong>unwiderruflich</strong> gelöscht. ${skipped ? 'Übersprungene Ordner bleiben bestehen. ' : ''}Vor dem Löschen wird der Zustand erneut geprüft; hat sich etwas geändert, passiert nichts.</p>
            <label for="del-confirm-sam" class="block text-slate-300">Zur Bestätigung den Benutzernamen <strong translate="no" class="font-mono text-slate-100">${esc(a.sam)}</strong> und Ihr Passwort eingeben:</label>
            <div class="flex flex-wrap gap-2 items-center">
                <input type="text" id="del-confirm-sam" data-on-input="onDelConfirmInput()" autocomplete="off" placeholder="Benutzernamen zur Bestätigung eintippen: ${esc(a.sam)}" class="flex-1 min-w-[12rem] bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-slate-100 text-xs font-mono focus:border-rose-500 focus:outline-none">
                <input type="password" id="del-confirm-pw" data-on-input="onDelConfirmInput()" autocomplete="current-password" aria-label="Ihr Passwort" placeholder="Ihr Passwort" class="flex-1 sm:flex-none min-w-[10rem] sm:w-44 bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-slate-100 text-xs font-mono focus:border-rose-500 focus:outline-none">
                <button id="del-exec-btn" data-on-click="executeDeletion()" disabled class="px-4 py-2.5 bg-rose-600 hover:bg-rose-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-xl font-semibold shadow"><i class="fa-solid fa-trash-can mr-1"></i> Endgültig löschen</button>
            </div>
            <div class="text-[11px] text-slate-500">Der Plan ist nur kurz gültig${until ? ' (bis ' + esc(until) + ')' : ''}.</div>
        </div>`;
    } else if((data.blockers || []).length) {
        deleteBox = `<div class="p-4 rounded-xl border border-rose-500/30 bg-rose-500/5 text-xs space-y-1">
            <div class="text-rose-300 font-semibold"><i class="fa-solid fa-ban mr-1"></i> Löschen nicht möglich</div>
            <ul class="list-disc pl-5 text-rose-200/90 break-all">${data.blockers.map(b => `<li>${esc(b)}</li>`).join('')}</ul>
            <div class="text-slate-400">Ursache beheben (Rechte, Verknüpfungen, Erreichbarkeit) und die Simulation wiederholen.</div>
        </div>`;
    }
    box.innerHTML = `
        <div class="card p-5 space-y-2 text-xs">
            <h3 class="font-bold text-amber-400"><i class="fa-solid fa-flask mr-1"></i> Simulationsergebnis – es wurde nichts verändert</h3>
            <div class="font-mono space-y-1">
                <div><span class="text-slate-400">AD-Konto:</span> <strong class="text-slate-100">${nt(a.name)}</strong> (${nt(a.sam)}) – würde gelöscht</div>
                <div class="text-slate-400 break-all">${nt(a.dn)}</div>
                <div class="text-slate-400">Gruppenmitgliedschaften: ${a.groups.length}${a.groups.length ? ' (' + esc(a.groups.join(', ')) + ')' : ''}</div>
            </div>
        </div>
        <div class="card overflow-x-auto">
            <table class="w-full text-left text-xs font-mono">
                <thead class="table-head"><tr><th class="p-3">Ort</th><th class="p-3">Pfad</th><th class="p-3">Status</th><th class="p-3">Inhalt</th></tr></thead>
                <tbody class="divide-y divide-slate-800/60">${rows || '<tr><td colspan="4" class="p-4 text-slate-500 italic font-sans">Keine Speicherorte aktiviert.</td></tr>'}</tbody>
            </table>
        </div>
        <div class="p-4 rounded-xl bg-slate-900/80 border border-slate-800 text-xs space-y-1">
            <div class="text-slate-200"><strong>Zusammenfassung:</strong> ${sum.folders} Ordner gefunden, ${sum.files} Dateien, ${esc(fmtBytes(sum.size))}${sum.allDeletable ? '' : ' – <span class="text-rose-400">nicht alles wäre löschbar (fehlende Zugriffsrechte)</span>'}</div>
            ${sum.takeovers ? `<div class="text-amber-300/90">Bei ${sum.takeovers} Ordner(n) ohne Zugriff würde vor dem Löschen der Besitz übernommen (Administratoren erhalten Vollzugriff).</div>` : ''}
            ${sum.links ? `<div class="text-slate-400">${sum.links} Verknüpfung(en): Es wird nur die Verknüpfung entfernt, nie der Inhalt des Ziels.</div>` : ''}
            ${warn ? `<ul class="list-disc pl-5 text-amber-300/90">${warn}</ul>` : ''}
            <div class="text-slate-500">Stand: ${esc(fmtDateTime(data.simulatedAt, true))}</div>
        </div>${deleteBox}`;
    const confirmInput = document.getElementById('del-confirm-sam');
    if(confirmInput) confirmInput.focus();
}

function onDelConfirmInput() {
    const ok = delPlan && document.getElementById('del-confirm-sam').value.trim().toLowerCase() === delPlan.sam.toLowerCase() && document.getElementById('del-confirm-pw').value.length > 0;
    document.getElementById('del-exec-btn').disabled = !ok;
}

const DEL_RESULT = {
    deleted: ['Gelöscht', 'text-emerald-400'],
    missing: ['Nicht mehr vorhanden', 'text-slate-400'],
    failed: ['Fehlgeschlagen', 'text-rose-400']
};


// ---------------------------------------------------------------
// Batch deletion: simulate several accounts and delete them one after another
// ---------------------------------------------------------------
function delBox() { return document.getElementById('del-sim-result'); }
function delErr(msg) { return `<div class="p-4 rounded-xl border border-rose-500/30 bg-rose-500/5 text-xs text-rose-300">${esc(msg)}</div>`; }

async function simulateBatch() {
    if(currentUserRole !== "Administrator" || delSelected.size === 0) return;
    delView++;
    if(delJobTimer) { clearTimeout(delJobTimer); delJobTimer = null; }
    delPlan = null; delBatchPlan = null;
    const box = delBox();
    box.innerHTML = `<div class="text-xs text-slate-400"><i class="fa-solid fa-spinner fa-spin mr-1"></i> Simulation für ${delSelected.size} Konto/Konten läuft (kann bei großen Profilen etwas dauern)...</div>`;
    let res, data;
    try {
        res = await fetch('/api/deletion/simulate-batch', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ userDns: [...delSelected] }) });
        data = await res.json();
    } catch(e) { box.innerHTML = delErr('Verbindung unterbrochen: ' + e.message); return; }
    if(!res.ok) { box.innerHTML = delErr(detailText(data.detail) || 'Fehler bei der Simulation.'); return; }
    const ready = data.items.filter(i => i.state === 'ready');
    delBatchPlan = data.planId ? { planId: data.planId, count: ready.length, sams: ready.map(i => i.sam) } : null;
    const cards = data.items.map(i => {
        if(i.state !== 'ready') {
            const why = [i.error, ...(i.blockers || [])].filter(Boolean).map(m => `<div class="text-[11px] text-rose-300/90 font-sans break-all">${esc(m)}</div>`).join('');
            return `<div class="p-3 rounded-xl border border-rose-500/30 bg-rose-500/5 text-xs"><span class="text-rose-400 font-semibold">Blockiert</span> <strong class="text-slate-200">${nt(i.name || i.dn)}</strong> ${i.sam ? `<span class="text-slate-400 font-mono">(${nt(i.sam)})</span>` : ''}${why}${i.targets ? `<details class="mt-2"><summary class="cursor-pointer text-slate-400">Pfade anzeigen</summary>${delSimTable(i.targets)}</details>` : ''}</div>`;
        }
        const sm = i.summary;
        const extra = [sm.takeovers ? `${sm.takeovers}× Besitzübernahme` : '', sm.links ? `${sm.links} Verknüpfung(en)` : '', ...(i.warnings || [])].filter(Boolean).map(x => tr(x)).join(' · ');
        return `<div class="p-3 rounded-xl border border-emerald-500/30 bg-emerald-500/5 text-xs"><span class="text-emerald-400 font-semibold">Bereit</span> <strong class="text-slate-200">${nt(i.name)}</strong> <span class="text-slate-400 font-mono">(${nt(i.sam)})</span>
            <div class="text-slate-300 font-mono mt-1">${sm.folders} Ordner, ${sm.files} Dateien, ${esc(fmtBytes(sm.size))}</div>${extra ? `<div class="text-[11px] text-amber-300/90 font-sans">${esc(extra)}</div>` : ''}
            <details class="mt-2"><summary class="cursor-pointer text-slate-400">Pfade anzeigen</summary>${delSimTable(i.targets)}</details></div>`;
    }).join('');
    let confirmBox = '';
    if(delBatchPlan) {
        const until = data.planExpiresAt ? fmtTime(data.planExpiresAt) : '';
        confirmBox = `<div class="p-4 rounded-xl border border-rose-500/40 bg-rose-500/5 text-xs space-y-3">
            <div class="text-rose-300 font-semibold"><i class="fa-solid fa-triangle-exclamation mr-1"></i> ${ready.length} Konto/Konten endgültig löschen</div>
            <p class="text-slate-300">Gelöscht werden die als „Bereit“ markierten Konten samt ihrer Ordner – <strong>unwiderruflich</strong>. Blockierte Konten bleiben unberührt. Jedes Konto wird vor dem Löschen erneut geprüft und einzeln abgearbeitet; bei einem Fehler bleibt dieses Konto bestehen, die übrigen laufen weiter.</p>
            <div class="flex flex-wrap gap-2 items-center">
                <input type="text" id="del-batch-count" data-on-input="onDelBatchInput()" autocomplete="off" inputmode="numeric" aria-label="Anzahl der Konten zur Bestätigung" placeholder="Anzahl eintippen: ${ready.length}" class="w-52 bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-slate-100 text-xs font-mono focus:border-rose-500 focus:outline-none">
                <input type="password" id="del-batch-pw" data-on-input="onDelBatchInput()" autocomplete="current-password" aria-label="Ihr Passwort" placeholder="Ihr Passwort" class="w-44 bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-slate-100 text-xs font-mono focus:border-rose-500 focus:outline-none">
                <button id="del-batch-btn" data-on-click="executeBatch()" disabled class="px-4 py-2.5 bg-rose-600 hover:bg-rose-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-xl font-semibold shadow"><i class="fa-solid fa-trash-can mr-1"></i> Endgültig löschen</button>
            </div>
            <div class="text-[11px] text-slate-500">Der Plan ist nur kurz gültig${until ? ' (bis ' + esc(until) + ')' : ''}.</div>
        </div>`;
    } else {
        confirmBox = `<div class="p-4 rounded-xl border border-rose-500/30 bg-rose-500/5 text-xs text-rose-300"><i class="fa-solid fa-ban mr-1"></i> Keines der Konten kann gelöscht werden. Ursachen beheben und die Simulation wiederholen.</div>`;
    }
    box.innerHTML = `
        <div class="card p-5 space-y-3 text-xs">
            <h3 class="font-bold text-amber-400"><i class="fa-solid fa-flask mr-1"></i> Sammel-Simulation – es wurde nichts verändert</h3>
            <div class="text-slate-300">${ready.length} von ${data.items.length} Konten sind bereit.</div>
            <div class="space-y-2">${cards}</div>
        </div>${confirmBox}`;
    const c = document.getElementById('del-batch-count');
    if(c) c.focus();
}

function delSimTable(targets) {
    return `<table class="w-full text-left text-xs font-mono mt-2"><tbody class="divide-y divide-slate-800/60">${delSimRows(targets || [])}</tbody></table>`;
}

function onDelBatchInput() {
    const ok = delBatchPlan && document.getElementById('del-batch-count').value.trim() === String(delBatchPlan.count) && document.getElementById('del-batch-pw').value.length > 0;
    document.getElementById('del-batch-btn').disabled = !ok;
}

function executeBatch() { return guarded('delete-batch', _executeBatch); }
async function _executeBatch() {
    if(currentUserRole !== "Administrator" || !delBatchPlan) return;
    const countText = document.getElementById('del-batch-count').value.trim();
    const password = document.getElementById('del-batch-pw').value;
    if(countText !== String(delBatchPlan.count)) return alert('Die eingegebene Anzahl stimmt nicht.');
    if(!confirm(`${delBatchPlan.count} Konto/Konten und die gezeigten Ordner jetzt ENDGÜLTIG löschen?\n\nDas kann nicht rückgängig gemacht werden.`)) return;
    const box = delBox();
    const savedHtml = box.innerHTML;
    let res, data;
    try {
        res = await fetch('/api/deletion/execute-batch', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ planId: delBatchPlan.planId, confirmCount: Number(countText), password }) });
        data = await res.json();
    } catch(e) { delBatchPlan = null; box.innerHTML = delErr('Verbindung unterbrochen: ' + e.message + '. Bitte unter „Berichte“ prüfen, was erledigt wurde.'); return; }
    if(!res.ok && isPasswordError(res, data)) {
        box.innerHTML = savedHtml;
        document.getElementById('del-batch-count').value = countText;
        const pw = document.getElementById('del-batch-pw');
        pw.value = ''; pw.focus();
        onDelBatchInput();
        alert(detailText(data.detail) || 'Das Passwort ist falsch.', 'error');
        return;
    }
    delBatchPlan = null;
    if(!res.ok) { box.innerHTML = delErr(detailText(data.detail) || 'Löschen konnte nicht gestartet werden.'); return; }
    delSelected.clear();
    updateDeletionSelection();
    delView++;
    pollDeletionJob(data.jobId, 0, delView);
}

const DEL_JOB_STATUS = {
    pending: ['Wartet', 'text-slate-500'],
    running: ['Läuft…', 'text-amber-300'],
    success: ['Gelöscht', 'text-emerald-400'],
    partial: ['Unvollständig – Konto besteht weiter', 'text-amber-400'],
    error: ['Nicht gelöscht', 'text-rose-400'],
    // the program was stopped during the deletion (found at the next start): folders may be partly deleted
    interrupted: ['Unterbrochen – bitte Simulation wiederholen', 'text-amber-400']
};

async function pollDeletionJob(jobId, failures, view) {
    const box = delBox();
    let job;
    try {
        const res = await fetch('/api/deletion/job/' + encodeURIComponent(jobId));
        if(view !== delView) return;  // meanwhile a simulation (or something else) is shown: leave it alone
        if(!res.ok) throw new Error('HTTP ' + res.status);
        job = await res.json();
    } catch(e) {
        if(view !== delView) return;
        if(failures >= 5) { box.innerHTML = delErr('Der Fortschritt kann nicht mehr abgefragt werden (' + e.message + '). Der Löschauftrag läuft auf dem Server weiter – Ergebnis unter „Berichte“ prüfen.'); return; }
        delJobTimer = setTimeout(() => pollDeletionJob(jobId, failures + 1, view), 2000);
        return;
    }
    if(view !== delView) return;
    renderDeletionJob(job);
    if(job.finished) { delJobTimer = null; await loadDeletionUsers(); return; }
    delJobTimer = setTimeout(() => pollDeletionJob(jobId, 0, view), 1500);
}

const DEL_RUNNING_NOTE = 'Sie können die Seite verlassen; das Ergebnis erscheint hier und per E-Mail (falls eingerichtet).';

function dismissButton(job) {
    return `<div class="flex justify-end"><button type="button" data-job="${esc(job.id)}" data-on-click="dismissDeletionJob(this.dataset.job)" class="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-lg text-xs text-slate-300">Ergebnis ausblenden</button></div>`;
}

async function dismissDeletionJob(jobId) {
    delView++;
    try { await fetch('/api/deletion/job/' + encodeURIComponent(jobId) + '/dismiss', { method: 'POST' }); } catch(e) { /* only hides it */ }
    const box = delBox();
    if(box) box.innerHTML = '';
}

function renderDeletionJob(job) {
    if(job.kind === 'single') {
        const item = (job.items || [])[0] || {};
        delBox().innerHTML = job.finished
            ? singleResultHtml(item) + dismissButton(job)
            : `<div class="p-4 rounded-xl border border-amber-500/30 bg-amber-500/5 text-xs text-amber-200 space-y-1"><div><i class="fa-solid fa-spinner fa-spin mr-1"></i> <span>Löschvorgang läuft auf dem Server:</span> <strong translate="no">${esc(item.name || item.sam || '')}</strong> <span translate="no" class="font-mono">(${esc(item.sam || '')})</span>.</div><div>${esc(DEL_RUNNING_NOTE)}</div></div>`;
        return;
    }
    const pct = job.total ? Math.round(job.done * 100 / job.total) : 0;
    const rows = job.items.map(i => {
        const st = DEL_JOB_STATUS[i.status] || [i.status, 'text-slate-400'];
        const folders = (i.results || []).filter(r => ['deleted', 'failed'].includes(r.status));
        const errs = (i.results || []).flatMap(r => (r.errors || []).map(e => `<div class="text-[11px] text-rose-300/90 font-sans break-all">${esc(e)}</div>`)).join('');
        const detail = i.status === 'success' ? `${folders.length} Ordner, ${(i.results || []).reduce((n, r) => n + r.files, 0)} Dateien` + ((i.results || []).some(r => r.takeovers) ? `, Besitz übernommen: ${(i.results || []).reduce((n, r) => n + r.takeovers, 0)}×` : '') : (i.status === 'pending' || i.status === 'running' ? '' : String(i.message || ''));
        return `<tr><td class="p-3 text-slate-200 font-sans">${nt(i.name)}<div class="text-slate-500 font-mono text-[11px]">${nt(i.sam)}</div></td><td class="p-3 ${st[1]}">${esc(st[0])}</td><td class="p-3 text-slate-300 font-sans break-all">${esc(detail)}${errs}</td></tr>`;
    }).join('');
    const ok = job.items.filter(i => i.status === 'success').length;
    const head = job.finished
        ? `<div class="p-4 rounded-xl border ${ok === job.total ? 'border-emerald-500/30 bg-emerald-500/5 text-emerald-300' : 'border-amber-500/40 bg-amber-500/5 text-amber-200'} text-xs font-semibold">${ok === job.total ? '✔' : '⚠'} ${ok} von ${job.total} Konten gelöscht.${ok === job.total ? '' : ' Bei den übrigen bleibt das AD-Konto bestehen – Ursachen beheben und neu simulieren.'}</div>`
        : `<div class="p-4 rounded-xl border border-amber-500/30 bg-amber-500/5 text-xs text-amber-200 space-y-2"><div><i class="fa-solid fa-spinner fa-spin mr-1"></i> Löschauftrag läuft auf dem Server: ${job.done} von ${job.total}${job.current ? ' – aktuell ' + esc(job.current) : ''}.</div><div>${esc(DEL_RUNNING_NOTE)}</div><div class="h-2 bg-slate-800 rounded"><div class="h-2 bg-amber-500 rounded" style="width:${pct}%"></div></div></div>`;
    delBox().innerHTML = `${head}
        <div class="card overflow-hidden">
            <table class="w-full text-left text-xs font-mono">
                <thead class="table-head"><tr><th class="p-3">Konto</th><th class="p-3">Ergebnis</th><th class="p-3">Details</th></tr></thead>
                <tbody class="divide-y divide-slate-800/60">${rows}</tbody>
            </table>
        </div>${job.finished ? dismissButton(job) : ''}`;
}

// After reloading (or signing in again): show the running or recently finished deletion of this administrator
async function resumeDeletionJob() {
    if(currentUserRole !== "Administrator" || delJobTimer || delPlan || delBatchPlan) return;
    const box = delBox();
    if(!box || box.innerHTML.trim()) return;  // something is shown already (e.g. a simulation)
    const view = delView;
    let data;
    try {
        const res = await fetch('/api/deletion/jobs');
        if(!res.ok) return;
        data = await res.json();
    } catch(e) { return; }
    // the answer may come late (the account list is loaded first): check again that nothing else is shown now
    if(view !== delView || delJobTimer || delPlan || delBatchPlan || box.innerHTML.trim()) return;
    const job = (data.jobs || [])[0];
    if(job) pollDeletionJob(job.id, 0, view);
}

function isPasswordError(res, data) {
    return res.status === 429 || ((res.status === 403 || res.status === 400) && /Passwort/.test((data && data.detail) || ''));
}

async function executeDeletion() {
    if(currentUserRole !== "Administrator" || !delPlan) return;
    const typed = document.getElementById('del-confirm-sam').value.trim();
    const password = document.getElementById('del-confirm-pw').value;
    if(typed.toLowerCase() !== delPlan.sam.toLowerCase()) return alert("Die Bestätigung stimmt nicht mit dem Benutzernamen überein.");
    if(!confirm(`Konto '${delPlan.sam}' und die gezeigten Ordner jetzt ENDGÜLTIG löschen?\n\nDas kann nicht rückgängig gemacht werden.`)) return;
    const plan = delPlan;
    const box = document.getElementById('del-sim-result');
    const savedHtml = box.innerHTML;
    box.innerHTML = `<div class="text-xs text-amber-300"><i class="fa-solid fa-spinner fa-spin mr-1"></i> Löschvorgang wird gestartet …</div>`;
    let res, data;
    try {
        res = await fetch('/api/deletion/execute', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ userDn: plan.dn, planId: plan.planId, confirmSam: typed, password }) });
        data = await res.json();
    } catch(e) {
        delPlan = null;
        box.innerHTML = `<div class="p-4 rounded-xl border border-rose-500/30 bg-rose-500/5 text-xs text-rose-300">Verbindung unterbrochen: ${esc(e.message)}. Läuft der Löschvorgang schon, erscheint er hier beim nächsten Öffnen der Seite; sonst unter „Berichte“ prüfen und die Simulation wiederholen.</div>`;
        return;
    }
    if(!res.ok && isPasswordError(res, data)) {
        // The plan is still valid on the server: bring the form back and let the user enter it again
        box.innerHTML = savedHtml;
        const sam = document.getElementById('del-confirm-sam');
        if(sam) sam.value = typed;
        const pw = document.getElementById('del-confirm-pw');
        if(pw) { pw.value = ''; pw.focus(); }
        onDelConfirmInput();
        alert(detailText(data.detail) || 'Das Passwort ist falsch.', 'error');
        return;
    }
    delPlan = null;
    if(!res.ok) {
        box.innerHTML = `<div class="p-4 rounded-xl border border-rose-500/30 bg-rose-500/5 text-xs text-rose-300 space-y-1"><div class="font-semibold">Es wurde nicht (vollständig) gelöscht.</div><div>${esc(detailText(data.detail) || 'Fehler beim Löschen.')}</div></div>`;
        await loadDeletionUsers();
        return;
    }
    // runs on the server as a job (like the batch deletion): the page can be closed, it finds the job again
    delView++;
    pollDeletionJob(data.jobId, 0, delView);
}

// Result of a single deletion (job of kind "single")
function singleResultHtml(item) {
    if(item.status === 'interrupted') {
        return `<div class="p-4 rounded-xl border border-amber-500/40 bg-amber-500/5 text-xs text-amber-200 space-y-1"><div class="font-semibold">Unterbrochen – bitte Simulation wiederholen</div><div translate="no" class="font-mono">${esc(item.name || '')} (${esc(item.sam || '')})</div><div>${esc(item.message || '')}</div></div>`;
    }
    if(item.status === 'error') {
        return `<div class="p-4 rounded-xl border border-rose-500/30 bg-rose-500/5 text-xs text-rose-300 space-y-1"><div class="font-semibold">Es wurde nicht (vollständig) gelöscht.</div><div>${esc(item.message || 'Fehler beim Löschen.')}</div></div>`;
    }
    const rows = (item.results || []).map(r => {
        const st = DEL_RESULT[r.status] || [r.status, 'text-slate-400'];
        const errs = (r.errors || []).map(e => `<div class="text-[11px] text-rose-300/90 font-sans break-all">${esc(e)}</div>`).join('');
        const more = r.errorCount > (r.errors || []).length ? `<div class="text-[11px] text-slate-500 font-sans">… und ${r.errorCount - r.errors.length} weitere Fehler</div>` : '';
        return `<tr><td class="p-3 text-slate-200 font-sans">${esc(r.label)}</td><td class="p-3"><div class="text-slate-300 break-all">${nt(r.path)}</div>${errs}${more}</td><td class="p-3 ${st[1]}">${esc(st[0])}</td><td class="p-3 text-slate-300"><span>${r.files} Dateien, ${r.dirs} Ordner${r.links ? ', ' + r.links + ' Verknüpfung(en)' : ''}</span>${r.takeovers ? `<div class="text-[11px] text-amber-300/90 font-sans">Besitz übernommen: ${r.takeovers}×</div>` : ''}</td></tr>`;
    }).join('');
    const ok = item.status === 'success';
    return `
        <div class="p-4 rounded-xl border ${ok ? 'border-emerald-500/30 bg-emerald-500/5 text-emerald-300' : 'border-amber-500/40 bg-amber-500/5 text-amber-200'} text-xs font-semibold"><span aria-hidden="true">${ok ? '✔' : '⚠'}</span> <span>${esc(item.message)}</span></div>
        <div class="card overflow-x-auto">
            <table class="w-full text-left text-xs font-mono">
                <thead class="table-head"><tr><th class="p-3">Ort</th><th class="p-3">Pfad</th><th class="p-3">Ergebnis</th><th class="p-3">Menge</th></tr></thead>
                <tbody class="divide-y divide-slate-800/60">${rows || '<tr><td colspan="4" class="p-4 text-slate-500 italic font-sans">Keine Ordner betroffen.</td></tr>'}</tbody>
            </table>
        </div>`;
}

// What each page needs from the AD structure: OUs always (small); all groups and all users of the domain
// (the large part) only where they are shown - the rest keeps what was loaded before
const INFRA_GROUPS = new Set(['hire', 'templates', 'infra']);
const INFRA_USERS = new Set(['templates']);
function infraQuery(tab, force) {
    const q = [`gruppen=${INFRA_GROUPS.has(tab) ? 1 : 0}`, `benutzer=${INFRA_USERS.has(tab) ? 1 : 0}`];
    if(tab === 'infra') q.push('struktur=1');  // the page "AD-Struktur": administrators only (the server checks)
    if(force === true) q.push('frisch=1');
    return '?' + q.join('&');
}

async function loadInfrastructure(force) {
    const res = await fetch('/api/ad/infrastructure' + infraQuery(currentTab, force));
    if(!res.ok) {
        const data = await res.json().catch(() => ({}));
        if(res.status === 403) showToast(detailText(data.detail) || 'Nur Administratoren.', 'error');
        return;
    }
    adData = Object.assign({}, adData, await res.json());
    if (adData.error && !window._infraErrShown) {
        window._infraErrShown = true;
        alert("AD-Abfrage fehlgeschlagen: " + adData.error);
    }
    populateDropdowns();
    renderInfraView();
}

// ---------------------------------------------------------------
// AD tree with checkboxes (replaces the multi-select lists)
// ---------------------------------------------------------------
const AD_BS = String.fromCharCode(92);
const AD_TREE_DEFS = {
    'off-cfg-source':       {subtree: true},
    'pwdreset-cfg-source':  {subtree: true},
    'usermgmt-cfg-source':  {subtree: true},
    'usermgmt-cfg-target':  {subtree: false},
    'usermgmt-cfg-groupou': {subtree: true},
    'tpl-groups':           {subtree: false, group: true}
};
const AD_TREES = {};

function adSplitDn(dn) {
    const parts = [];
    let cur = '', escaped = false;
    for (const ch of String(dn || '')) {
        if (escaped) { cur += ch; escaped = false; }
        else if (ch === AD_BS) { cur += ch; escaped = true; }
        else if (ch === ',') { parts.push(cur); cur = ''; }
        else { cur += ch; }
    }
    parts.push(cur);
    return parts;
}

function adDnKey(dn) {
    return adSplitDn(dn).map(p => p.trim().toLowerCase()).join(',');
}

function adUnescape(value) {
    let out = '', escaped = false;
    for (const ch of String(value)) {
        if (escaped) { out += ch; escaped = false; }
        else if (ch === AD_BS) { escaped = true; }
        else { out += ch; }
    }
    return out;
}

function adRdnValue(part) {
    const i = part.indexOf('=');
    return adUnescape(i >= 0 ? part.slice(i + 1) : part).trim();
}

function adEl(tag, cls, text) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
}

function adBuildTree(t) {
    const itemByKey = new Map();
    t.items.forEach(it => { if (it && it.dn) itemByKey.set(adDnKey(it.dn), it); });
    const nodes = new Map();
    const roots = [];

    const getNode = (parts) => {
        const key = parts.map(p => p.trim().toLowerCase()).join(',');
        let n = nodes.get(key);
        if (n) return n;
        const isDomain = parts.every(p => p.trim().toUpperCase().startsWith('DC='));
        const item = itemByKey.get(key) || null;
        n = {
            key: key,
            dn: parts.join(','),
            item: item,
            domain: isDomain,
            children: [],
            parent: null,
            label: isDomain ? parts.map(adRdnValue).join('.') : ((item && item.name) || adRdnValue(parts[0]))
        };
        nodes.set(key, n);
        const parentParts = isDomain ? [] : parts.slice(1);
        if (parentParts.length) {
            n.parent = getNode(parentParts);
            n.parent.children.push(n);
        } else {
            roots.push(n);
        }
        return n;
    };

    itemByKey.forEach(it => getNode(adSplitDn(it.dn)));

    const sortList = (list) => {
        list.sort((a, b) => ((b.children.length > 0) - (a.children.length > 0)) || a.label.localeCompare(b.label, 'de', {sensitivity: 'base'}));
        list.forEach(n => sortList(n.children));
    };
    sortList(roots);
    return {nodes: nodes, roots: roots};
}

function adTreeExpandSelected(t) {
    if (!t.tree) return;
    t.selected.forEach((dn, key) => {
        const n = t.tree.nodes.get(key);
        for (let p = n ? n.parent : null; p; p = p.parent) t.expanded.add(p.key);
    });
}

function adTreeRender(t) {
    if (!t.tree) t.tree = adBuildTree(t);
    const q = t.query.trim().toLowerCase();
    const scrollTop = t.list.scrollTop;
    t.list.textContent = '';

    const visibleCache = new Map();
    const isVisible = (n) => {
        if (visibleCache.has(n.key)) return visibleCache.get(n.key);
        let v = !q || n.label.toLowerCase().includes(q) || n.dn.toLowerCase().includes(q);
        n.children.forEach(c => { if (isVisible(c)) v = true; });
        visibleCache.set(n.key, v);
        return v;
    };
    const hasSelectedAncestor = (n) => {
        for (let p = n.parent; p; p = p.parent) {
            if (p.item && t.selected.has(p.key)) return true;
        }
        return false;
    };

    const renderNode = (n, depth) => {
        if (!isVisible(n)) return;
        const open = q ? true : t.expanded.has(n.key);
        const row = adEl('div', 'flex items-center gap-1 rounded-md pr-1 py-0.5 hover:bg-slate-800/60');
        row.style.paddingLeft = (depth * 14 + 2) + 'px';

        if (n.children.length) {
            const btn = adEl('button', 'w-4 h-4 shrink-0 text-slate-500 hover:text-cyan-400 leading-none', open ? '\u25BE' : '\u25B8');
            btn.type = 'button';
            btn.setAttribute('translate', 'yes');  // tooltip in our language inside the list of AD names
            btn.title = open ? 'Zuklappen' : 'Aufklappen';
            btn.addEventListener('click', () => {
                if (t.expanded.has(n.key)) t.expanded.delete(n.key); else t.expanded.add(n.key);
                adTreeRender(t);
            });
            row.appendChild(btn);
        } else {
            row.appendChild(adEl('span', 'w-4 shrink-0'));
        }

        const lab = adEl('label', 'flex items-center gap-1.5 min-w-0 flex-1 cursor-pointer');
        if (n.item) {
            const cb = adEl('input', 'accent-cyan-500 shrink-0');
            cb.type = 'checkbox';
            cb.checked = t.selected.has(n.key);
            cb.addEventListener('change', () => {
                if (cb.checked) t.selected.set(n.key, n.item.dn); else t.selected.delete(n.key);
                adTreeRender(t);
            });
            lab.appendChild(cb);
        } else if (n.children.length) {
            lab.addEventListener('click', () => {
                if (t.expanded.has(n.key)) t.expanded.delete(n.key); else t.expanded.add(n.key);
                adTreeRender(t);
            });
        }
        const icon = n.domain ? '\uD83C\uDF10' : (n.item && t.group ? '\uD83D\uDC65' : '\uD83D\uDCC1');
        lab.appendChild(adEl('span', 'shrink-0', icon));
        const name = adEl('span', (n.item ? 'text-slate-100' : 'text-slate-500') + ' truncate', n.label);
        name.title = n.dn;
        lab.appendChild(name);
        row.appendChild(lab);

        if (t.subtree && n.item && !t.selected.has(n.key) && hasSelectedAncestor(n)) {
            const badge = adEl('span', 'ml-auto text-[9px] text-cyan-500/70 shrink-0', 'enthalten');
            badge.setAttribute('translate', 'yes');  // our word inside the list of AD names (translate="no")
            badge.title = 'Durch eine übergeordnete OU bereits abgedeckt';
            row.appendChild(badge);
        }
        t.list.appendChild(row);
        if (open) n.children.forEach(c => renderNode(c, depth + 1));
    };
    t.tree.roots.forEach(r => renderNode(r, 0));

    const orphans = [];
    t.selected.forEach((dn, key) => {
        const n = t.tree.nodes.get(key);
        if (!n || !n.item) orphans.push([key, dn]);
    });
    if (orphans.length) {
        { const gone = adEl('div', 'mt-2 px-1 text-[11px] text-amber-400', 'Nicht (mehr) im AD gefunden'); gone.setAttribute('translate', 'yes'); t.list.appendChild(gone); }
        orphans.forEach(([key, dn]) => {
            const lab = adEl('label', 'flex items-center gap-1.5 px-1 py-0.5 cursor-pointer text-amber-300');
            const cb = adEl('input', 'accent-amber-500 shrink-0');
            cb.type = 'checkbox';
            cb.checked = true;
            cb.addEventListener('change', () => { t.selected.delete(key); adTreeRender(t); });
            lab.appendChild(cb);
            const span = adEl('span', 'truncate', dn);
            span.title = dn;
            lab.appendChild(span);
            t.list.appendChild(lab);
        });
    }
    if (!t.tree.roots.length && !orphans.length) {
        const empty = adEl('div', 'p-3 text-center text-slate-500', 'Keine Einträge geladen');
        empty.setAttribute('translate', 'yes');
        t.list.appendChild(empty);
    }
    t.count.textContent = t.selected.size + ' ausgewählt';
    t.list.scrollTop = scrollTop;
}

function adTreeEnsure(id) {
    if (AD_TREES[id]) return AD_TREES[id];
    const host = document.getElementById(id);
    if (!host) return null;
    const def = AD_TREE_DEFS[id] || {subtree: true};
    const t = {
        id: id, host: host, subtree: !!def.subtree, group: !!def.group,
        items: [], tree: null, selected: new Map(), expanded: new Set(), query: '', initExpanded: false
    };
    AD_TREES[id] = t;

    host.textContent = '';
    host.className = 'bg-slate-950 border border-slate-800 rounded-xl overflow-hidden';

    const bar = adEl('div', 'flex items-center gap-1 p-1.5 border-b border-slate-800 bg-slate-900/60');
    const search = adEl('input', 'flex-1 min-w-0 bg-slate-950 border border-slate-800 rounded-lg px-2 py-1 text-xs text-slate-100');
    search.type = 'text';
    search.placeholder = 'Suchen …';
    search.setAttribute('aria-label', 'In der Liste suchen');
    search.addEventListener('input', () => { t.query = search.value; adTreeRender(t); });
    const btnOpen = adEl('button', 'px-1.5 py-1 text-slate-400 hover:text-cyan-400', '\u229E');
    btnOpen.type = 'button';
    btnOpen.title = 'Alle aufklappen';
    btnOpen.addEventListener('click', () => {
        if (!t.tree) return;
        t.tree.nodes.forEach(n => { if (n.children.length) t.expanded.add(n.key); });
        adTreeRender(t);
    });
    const btnClose = adEl('button', 'px-1.5 py-1 text-slate-400 hover:text-cyan-400', '\u229F');
    btnClose.type = 'button';
    btnClose.title = 'Alle zuklappen';
    btnClose.addEventListener('click', () => {
        t.expanded.clear();
        if (t.tree) t.tree.roots.forEach(r => t.expanded.add(r.key));
        adTreeRender(t);
    });
    bar.appendChild(search);
    bar.appendChild(btnOpen);
    bar.appendChild(btnClose);

    t.list = adEl('div', 'max-h-64 overflow-auto p-1 text-xs font-mono');
    t.list.setAttribute('translate', 'no');

    const foot = adEl('div', 'flex items-center justify-between gap-2 px-2 py-1 border-t border-slate-800 text-[10px] text-slate-500');
    t.count = adEl('span', '', '0 ausgewählt');
    if (t.subtree) {
        const hint = adEl('span', 'truncate', 'Unter-OUs sind enthalten');
        foot.appendChild(t.count);
        foot.appendChild(hint);
    } else {
        foot.appendChild(t.count);
    }
    const clear = adEl('button', 'text-slate-400 hover:text-rose-400 shrink-0', 'Leeren');
    clear.type = 'button';
    clear.addEventListener('click', () => { t.selected.clear(); adTreeRender(t); });
    foot.appendChild(clear);

    host.appendChild(bar);
    host.appendChild(t.list);
    host.appendChild(foot);
    adTreeRender(t);
    return t;
}

function adTreeSetItems(id, items) {
    const t = adTreeEnsure(id);
    if (!t) return;
    t.items = items || [];
    t.tree = adBuildTree(t);
    if (!t.initExpanded && t.items.length) {
        t.initExpanded = true;
        t.tree.roots.forEach(r => t.expanded.add(r.key));
        if (t.tree.nodes.size <= 40) t.tree.nodes.forEach(n => { if (n.children.length) t.expanded.add(n.key); });
    }
    adTreeExpandSelected(t);
    adTreeRender(t);
}

function adTreeSetSelected(id, dns) {
    const t = adTreeEnsure(id);
    if (!t) return;
    t.selected = new Map((dns || []).map(dn => [adDnKey(dn), dn]));
    adTreeExpandSelected(t);
    adTreeRender(t);
}

function adTreeGetSelected(id) {
    const t = adTreeEnsure(id);
    return t ? Array.from(t.selected.values()) : [];
}

function populateDropdowns() {
    const ouSelect = document.getElementById('tpl-ou-select');
    if(ouSelect) {
        ouSelect.innerHTML = `<option value="">-- Oder OU aus AD-Liste wählen --</option>` + adData.ous.map(ou => adOption(ou.dn, `${ou.name} (${ou.dn})`)).join('');
    }
    const offSrc = document.getElementById('off-cfg-source');
    if(offSrc) {
        adTreeSetItems('off-cfg-source', adData.ous);
    }
    const offTgt = document.getElementById('off-cfg-target');
    if(offTgt) {
        offTgt.innerHTML = `<option value="">-- Ziel-OU für Deaktivierte wählen --</option>` + adData.ous.map(ou => adOption(ou.dn, `${ou.name} (${ou.dn})`)).join('');
    }
    const delOu = document.getElementById('del-cfg-ou');
    if(delOu) {
        const keep = delOu.value;
        delOu.innerHTML = `<option value="">-- OU der deaktivierten Konten wählen --</option>` + adData.ous.map(ou => adOption(ou.dn, `${ou.name} (${ou.dn})`)).join('');
        delOu.value = keep;
    }
    const pwdSrc = document.getElementById('pwdreset-cfg-source');
    if(pwdSrc) {
        adTreeSetItems('pwdreset-cfg-source', adData.ous);
    }
    
    const umSrc = document.getElementById('usermgmt-cfg-source');
    const umTgt = document.getElementById('usermgmt-cfg-target');
    const umGrp = document.getElementById('usermgmt-cfg-groupou');
    if(umSrc) adTreeSetItems('usermgmt-cfg-source', adData.ous);
    if(umTgt) adTreeSetItems('usermgmt-cfg-target', adData.ous);
    if(umGrp) adTreeSetItems('usermgmt-cfg-groupou', adData.ous);

    const groupSelect = document.getElementById('tpl-groups');
    if(groupSelect) {
        adTreeSetItems('tpl-groups', adData.groups);
    }
    const managerSelect = document.getElementById('tpl-manager-select');
    if(managerSelect) {
        managerSelect.innerHTML = `<option value="">-- Oder Manager aus AD-Benutzern wählen --</option>` + (adData.users || []).map(u => adOption(u.dn, `${u.name} (${u.dn})`)).join('');
    }
    const countrySelect = document.getElementById('tpl-country-select');
    if(countrySelect) {
        const defaultCountries = ["Deutschland", "Österreich", "Schweiz"];
        const combinedCountries = Array.from(new Set([...defaultCountries, ...(adData.countries || [])]));
        countrySelect.innerHTML = `<option value="">-- Land aus AD / Liste wählen --</option>` + combinedCountries.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
    }
}

function renderInfraView() {
    document.getElementById('infra-ous').innerHTML = adData.ous.map(ou => `<li class="px-3 py-2.5 bg-slate-950/60 rounded-xl border border-slate-800/80 truncate"><i class="fa-solid fa-folder text-amber-300/80 mr-2"></i><strong class="text-slate-100 font-semibold">${nt(ou.name)}</strong><span class="block text-[11px] text-slate-500 font-mono truncate mt-0.5">${nt(ou.dn)}</span></li>`).join('');
    document.getElementById('infra-groups').innerHTML = adData.groups.map(g => `<li class="px-3 py-2.5 bg-slate-950/60 rounded-xl border border-slate-800/80 truncate"><i class="fa-solid fa-user-group text-emerald-300/80 mr-2"></i><strong class="text-slate-100 font-semibold">${nt(g.name)}</strong><span class="block text-[11px] text-slate-500 font-mono truncate mt-0.5">${nt(g.dn)}</span></li>`).join('');
}

async function loadTemplates() {
    const res = await fetch('/api/templates');
    if(res.ok) {
        templates = await res.json();
        templates.sort((a, b) => (a.name || '').localeCompare(b.name || '', undefined, {sensitivity: 'base'}));
        
        document.getElementById('hire-template').innerHTML = templates.map(tpl => adOption(tpl.id, tpl.name)).join('');
        // no template: say so and do not offer a button that can only fail
        const none = templates.length === 0;
        const noneHint = document.getElementById('hire-no-templates');
        if(noneHint) noneHint.classList.toggle('hidden', !none);
        const submitBtn = document.getElementById('btn-submit-onboard');
        if(submitBtn && submitBtn._idle) submitBtn._idle.disabled = none;  // busy: applies when it is done
        else if(submitBtn) submitBtn.disabled = none;
        applyMailMode();
        
        let tplHtml = "";
        templates.forEach(tpl => {
            let adminButtons = '';
            if(currentUserRole === "Administrator") {
                adminButtons = `
                    <button data-on-click="openTemplateModal(${Number(tpl.id)})" class="px-3 py-1.5 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 rounded-lg text-xs font-medium transition-all">Bearbeiten</button>
                    <button data-on-click="duplicateTemplate(${Number(tpl.id)})" class="px-3 py-1.5 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 rounded-lg text-xs font-medium transition-all">Duplizieren</button>
                    <button data-on-click="deleteTemplate(${Number(tpl.id)})" class="px-3 py-1.5 bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 rounded-lg text-xs font-medium transition-all">Löschen</button>
                `;
            } else {
                adminButtons = `<span class="text-xs text-slate-500 italic">Nur lesen</span>`;
            }

            const mail = TPL_MAIL_LABELS[tpl.mailMode] || TPL_MAIL_LABELS.required;
            const groupCount = (tpl.groups || []).length;
            tplHtml += `
                <div class="card p-5 flex flex-wrap gap-4 justify-between items-center">
                    <div class="min-w-0 space-y-2">
                        <h4 class="font-bold text-slate-100 text-[15px]">${nt(tpl.name)}</h4>
                        <div class="flex flex-wrap gap-1.5 text-xs">
                            <span class="tpl-tag"><i class="fa-solid ${mail.icon}"></i> ${esc(mail.text)}</span>
                            <span class="tpl-tag"><i class="fa-solid fa-user-group"></i> ${groupCount === 1 ? '1 Gruppe' : groupCount + ' Gruppen'}</span>
                            ${tpl.createHomeFolder ? '<span class="tpl-tag"><i class="fa-solid fa-folder-plus"></i> Basisordner</span>' : ''}
                        </div>
                        <div class="text-xs text-slate-400 truncate">Benutzername <span class="font-mono text-slate-300">${nt(tpl.naming)}</span> in <span class="font-mono text-slate-300">${nt(tpl.ouDn)}</span></div>
                    </div>
                    <div class="flex gap-2 shrink-0">${adminButtons}</div>
                </div>
            `;
        });
        document.getElementById('template-list').innerHTML = tplHtml || `<div class="card p-6 text-center text-sm text-slate-400 italic">${currentUserRole === "Administrator" ? 'Noch keine Templates angelegt. Mit „Neues Template“ das erste anlegen.' : 'Noch keine Templates angelegt. Templates legen Administratoren an.'}</div>`;
        previewTemplateInfo();
    }
}

const TPL_MAIL_LABELS = {
    required: {icon: 'fa-at', text: 'E-Mail Pflicht'},
    optional: {icon: 'fa-at', text: 'E-Mail optional'},
    exchange: {icon: 'fa-server', text: 'Exchange-Postfach'},
    cloud: {icon: 'fa-cloud', text: 'Microsoft 365'}
};

function previewTemplateInfo() {
    const tplId = document.getElementById('hire-template').value;
    const tpl = templates.find(item => item.id == tplId);
    applyMailMode();
    if(!tpl) return;
    document.getElementById('prev-ou').textContent = tpl.ouDn;
    document.getElementById('prev-naming').textContent = tpl.naming;
    document.getElementById('prev-pwd-mode').textContent = tpl.pwdMode === 'random' ? 'Zufallspasswort' : 'Festes Standardpasswort';
    document.getElementById('prev-never-expire').textContent = tpl.pwdNeverExpires ? 'Ja' : 'Nein';
    
    const groupDns = tpl.groups || [];
    if(groupDns.length === 0) {
        document.getElementById('prev-groups').textContent = tr('Keine Gruppen zugewiesen');  // the element is translate="no"
    } else {
        const groupNames = groupDns.map(dn => {
            const found = adData.groups.find(g => g.dn.toLowerCase() === dn.toLowerCase());
            return found ? found.name : dn.split(',')[0].replace('CN=', '');
        });
        document.getElementById('prev-groups').textContent = groupNames.join(', ');
    }
}

function togglePwdMode() {
    const mode = document.getElementById('tpl-pwd-mode').value;
    document.getElementById('static-pwd-box').classList.toggle('hidden', mode !== 'static');
}

// One random key per form fill: if the answer to "create" is lost and the form is sent again, the server returns the
// account it already created instead of creating a second one (TIM.TEST2). New key after success and on reset.
function newOnboardKey() {
    const bytes = new Uint8Array(16);
    const c = (typeof crypto !== 'undefined' && crypto && crypto.getRandomValues) ? crypto : null;
    if(c) c.getRandomValues(bytes);
    else for(let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}
let onboardKey = newOnboardKey();

function resetOnboardingForm() {
    onboardKey = newOnboardKey();
    document.getElementById('hire-fn').value = '';
    document.getElementById('hire-ln').value = '';
    document.getElementById('hire-mail').value = '';
    ['hire-fn', 'hire-ln', 'hire-mail'].forEach(clearFieldError);
    if(document.getElementById('hire-template').options.length > 0) {
        document.getElementById('hire-template').selectedIndex = 0;
    }
    previewTemplateInfo();
}

// Home folder as in RSAT: "Local path" or "Connect <drive> to"
function fillHomeDriveOptions(extra) {
    const sel = document.getElementById('tpl-homedrive');
    const letters = [];
    for(let c = 68; c <= 90; c++) letters.push(String.fromCharCode(c) + ':');
    if(extra && !letters.includes(extra)) letters.unshift(extra);
    sel.innerHTML = letters.map(l => `<option value="${l}">${l}</option>`).join('');
}

function setHomeDriveForm(drive) {
    const m = /^([A-Za-z]):?$/.exec(String(drive || '').trim());
    const letter = m ? m[1].toUpperCase() + ':' : '';
    fillHomeDriveOptions(letter);
    document.getElementById('tpl-homedrive').value = letter || 'Z:';
    document.getElementById('tpl-home-mode-connect').checked = !!letter;
    document.getElementById('tpl-home-mode-local').checked = !letter;
    toggleHomeMode();
}

function toggleHomeMode() {
    document.getElementById('tpl-homedrive').disabled = !document.getElementById('tpl-home-mode-connect').checked;
}

function openTemplateModal(id) {
    if(currentUserRole !== "Administrator") return alert("Keine Berechtigung.");
    const opener = this;
    loadMailDetect();
    const fields = ['initials', 'displayname', 'description', 'office', 'telephone', 'website', 'street', 'pobox', 'postalcode', 'city', 'state', 'country', 'homephone', 'pager', 'mobile', 'fax', 'ipphone', 'notes', 'title', 'dept', 'company', 'manager', 'profile', 'script', 'homedir'];

    if(id) {
        const item = templates.find(x => x.id === id);
        document.getElementById('modal-title').textContent = "Template bearbeiten";
        document.getElementById('tpl-edit-id').value = item.id;
        document.getElementById('tpl-name').value = item.name || '';
        document.getElementById('tpl-naming').value = item.naming || '%LASTNAME%%FIRSTNAME%[3]';
        document.getElementById('tpl-ou').value = item.ouDn || '';
        document.getElementById('tpl-pwd-mode').value = item.pwdMode || 'random';
        document.getElementById('tpl-mail-mode').value = MAIL_MODES.includes(item.mailMode) ? item.mailMode : 'required';
        document.getElementById('tpl-static-pwd').value = item.staticPwd || '';
        document.getElementById('tpl-force-change').checked = item.forceChange !== false;
        document.getElementById('tpl-never-expire').checked = item.pwdNeverExpires === true;
        
        const mapData = {
            initials: item.initials,
            displayname: item.displayName,
            description: item.description,
            office: item.office,
            telephone: item.telephone,
            website: item.website,
            street: item.street,
            pobox: item.pobox,
            postalcode: item.postalCode,
            city: item.city,
            state: item.state,
            country: item.country,
            homephone: item.homePhone,
            pager: item.pager,
            mobile: item.mobile,
            fax: item.fax,
            ipphone: item.ipPhone,
            notes: item.notes,
            title: item.title,
            dept: item.department,
            company: item.company,
            manager: item.manager,
            profile: item.profilePath,
            script: item.scriptPath,
            homedir: item.homeDirectory
        };

        fields.forEach(f => {
            const el = document.getElementById('tpl-' + f);
            if(el) el.value = mapData[f] || '';
        });

        setHomeDriveForm(item.homeDrive);
        document.getElementById('tpl-home-create').checked = !!item.createHomeFolder;
        togglePwdMode();
        
        adTreeSetSelected('tpl-groups', item.groups || []);
    } else {
        document.getElementById('modal-title').textContent = "Template erstellen";
        document.getElementById('tpl-edit-id').value = "";
        document.getElementById('tpl-name').value = "";
        document.getElementById('tpl-naming').value = "%LASTNAME%%FIRSTNAME%[3]";
        document.getElementById('tpl-ou').value = "";
        document.getElementById('tpl-pwd-mode').value = "random";
        document.getElementById('tpl-mail-mode').value = "required";
        document.getElementById('tpl-static-pwd').value = "";  // never the password of the template edited before
        document.getElementById('tpl-force-change').checked = true;
        document.getElementById('tpl-never-expire').checked = false;
        
        fields.forEach(f => {
            const el = document.getElementById('tpl-' + f);
            if(el) el.value = '';
        });
        setHomeDriveForm('');
        document.getElementById('tpl-home-create').checked = false;
        togglePwdMode();
        
        adTreeSetSelected('tpl-groups', []);
    }
    openModal('template-modal', opener);  // after filling in: the first field (name) gets the focus
}

function closeTemplateModal() { closeModal('template-modal'); }

// A double click must not save the same new template twice
function saveTemplateFromModal() { return guarded('template-save', _saveTemplateFromModal); }

async function _saveTemplateFromModal() {
    try {
        const idVal = document.getElementById('tpl-edit-id').value;
        const groups = adTreeGetSelected('tpl-groups');

        const getVal = (elId) => {
            const el = document.getElementById(elId);
            return el ? el.value : '';
        };

        const data = {
            id: idVal ? parseInt(idVal) : null,
            name: getVal('tpl-name'),
            naming: getVal('tpl-naming').toUpperCase(),
            ouDn: getVal('tpl-ou'),
            pwdMode: getVal('tpl-pwd-mode'),
            mailMode: getVal('tpl-mail-mode'),
            // only a template with a static password keeps one (no known password in templates.json otherwise)
            staticPwd: getVal('tpl-pwd-mode') === 'static' ? getVal('tpl-static-pwd') : '',
            forceChange: document.getElementById('tpl-force-change') ? document.getElementById('tpl-force-change').checked : true,
            pwdNeverExpires: document.getElementById('tpl-never-expire') ? document.getElementById('tpl-never-expire').checked : false,
            initials: getVal('tpl-initials'),
            displayName: getVal('tpl-displayname'),
            description: getVal('tpl-description'),
            office: getVal('tpl-office'),
            telephone: getVal('tpl-telephone'),
            website: getVal('tpl-website'),
            street: getVal('tpl-street'),
            pobox: getVal('tpl-pobox'),
            postalCode: getVal('tpl-postalcode'),
            city: getVal('tpl-city'),
            state: getVal('tpl-state'),
            country: getVal('tpl-country'),
            homePhone: getVal('tpl-homephone'),
            pager: getVal('tpl-pager'),
            mobile: getVal('tpl-mobile'),
            fax: getVal('tpl-fax'),
            ipPhone: getVal('tpl-ipphone'),
            notes: getVal('tpl-notes'),
            title: getVal('tpl-title'),
            department: getVal('tpl-dept'),
            company: getVal('tpl-company'),
            manager: getVal('tpl-manager'),
            profilePath: getVal('tpl-profile'),
            scriptPath: getVal('tpl-script'),
            homeDirectory: getVal('tpl-homedir'),
            homeDrive: document.getElementById('tpl-home-mode-connect').checked ? getVal('tpl-homedrive') : '',
            createHomeFolder: document.getElementById('tpl-home-create').checked,
            groups: groups
        };

        if(!data.name) return alert("Bitte mindestens einen Namen für das Template angeben.");

        const res = await fetch('/api/templates', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) });
        if(res.ok) {
            closeTemplateModal();
            alert(`Template „${data.name}“ gespeichert.`);
            await refreshAllLdapData();
        } else {
            const err = await res.json().catch(() => ({}));
            alert("Fehler beim Speichern: " + (detailText(err.detail) || "Unbekannter Fehler"));
        }
    } catch(e) {
        alert("Fehler im Formular: " + e.message);
    }
}

async function duplicateTemplate(id) {
    const res = await fetch('/api/templates/' + id + '/duplicate', { method: 'POST' });
    if(res.ok) {
        alert("Template kopiert.");
        await refreshAllLdapData();
    } else {
        const err = await res.json().catch(() => ({}));
        alert(detailText(err.detail) || "Fehler beim Duplizieren.");
    }
}

async function deleteTemplate(id) {
    const tpl = templates.find(item => item.id == id);
    if(!confirm(tpl ? `Template „${tpl.name}“ wirklich löschen?` : "Template wirklich löschen?")) return;
    const res = await fetch('/api/templates/' + id, { method: 'DELETE' });
    if(res.ok) {
        alert("Template gelöscht.");
        await refreshAllLdapData();
    } else {
        const err = await res.json().catch(() => ({}));
        alert(detailText(err.detail) || "Fehler beim Löschen.");
    }
}

// Error text of a response: FastAPI sends a list of objects for invalid input (was shown as "[object Object]")
function detailText(detail) {
    if(Array.isArray(detail)) return detail.map(d => (d && d.msg) ? String(d.msg) : String(d)).join('; ');
    if(detail && typeof detail === 'object') return detail.msg ? String(detail.msg) : '';
    return detail ? String(detail) : '';
}

// ---------------------------------------------------------------
// Buttons that start something: no second start while it runs (guarded) and a visible busy state on the button
// ---------------------------------------------------------------
// The original content is kept as nodes (not as HTML): its texts keep their German original, so switching the
// language afterwards still translates the button
function setButtonBusy(btn, on, text) {
    if(!btn) return;
    if(on) {
        if(!btn._idle) btn._idle = {nodes: btn.childNodes ? [...btn.childNodes] : null, html: btn.innerHTML, disabled: !!btn.disabled};
        btn.disabled = true;
        if(btn.setAttribute) btn.setAttribute('aria-busy', 'true');
        btn.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin mr-1" aria-hidden="true"></i> <span>' + esc(text) + '</span>';
    } else if(btn._idle) {
        const idle = btn._idle;
        btn._idle = null;
        if(idle.nodes && btn.replaceChildren) btn.replaceChildren(...idle.nodes); else btn.innerHTML = idle.html;
        btn.disabled = idle.disabled;
        if(btn.setAttribute) btn.setAttribute('aria-busy', 'false');
    }
}
function busyRun(key, btnId, text, fn) {
    return guarded(key, async () => {
        const btn = document.getElementById(btnId);
        setButtonBusy(btn, true, text);
        try { return await fn(); } finally { setButtonBusy(btn, false); }
    });
}

// Missing input is marked at the field (aria-invalid and a hint below it), the first one gets the focus.
// The hint element is <id>-error next to the field.
function setFieldError(id, message) {
    const field = document.getElementById(id);
    const hint = document.getElementById(id + '-error');
    if(field && field.setAttribute) {
        field.setAttribute('aria-invalid', 'true');
        if(hint) field.setAttribute('aria-describedby', id + '-error');
    }
    if(hint) { hint.textContent = message; hint.classList.remove('hidden'); }
}
function clearFieldError(id) {
    const field = typeof id === 'string' ? document.getElementById(id) : id;
    if(!field) return;
    const key = field.id || id;
    if(field.removeAttribute) { field.removeAttribute('aria-invalid'); field.removeAttribute('aria-describedby'); }
    const hint = document.getElementById(key + '-error');
    if(hint) { hint.textContent = ''; hint.classList.add('hidden'); }
}
// problems = [[id, message], ...]; returns true if there is none
function showFieldErrors(ids, problems) {
    ids.forEach(clearFieldError);
    problems.forEach(([id, message]) => setFieldError(id, message));
    const first = problems.length ? document.getElementById(problems[0][0]) : null;
    if(first && first.focus) first.focus();
    return problems.length === 0;
}

function submitOnboard() { return busyRun('onboard', 'btn-submit-onboard', 'Wird angelegt …', _submitOnboard); }
async function _submitOnboard() {
    const fn = document.getElementById('hire-fn').value.trim();
    const ln = document.getElementById('hire-ln').value.trim();
    const mail = document.getElementById('hire-mail').value.trim();

    const mailMode = currentMailMode();
    const problems = [];
    if(!fn) problems.push(['hire-fn', 'Bitte den Vornamen eingeben.']);
    if(!ln) problems.push(['hire-ln', 'Bitte den Nachnamen eingeben.']);
    if(mailMode === 'required' && !mail) problems.push(['hire-mail', 'Bitte die E-Mail-Adresse eingeben.']);
    if(!showFieldErrors(['hire-fn', 'hire-ln', 'hire-mail'], problems)) return;

    const data = {
        firstName: fn,
        lastName: ln,
        customMail: (mailMode === 'exchange' || mailMode === 'cloud') ? '' : mail,
        templateId: parseInt(document.getElementById('hire-template').value),
        requestKey: onboardKey
    };

    const res = await fetch('/api/onboard', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) });
    const result = await res.json().catch(() => ({}));
    if(res.ok) {
        onboardKey = newOnboardKey();  // the next submit is a new account (the same form again only after an error)
        lastCreatedUser = {
            sam: result.samAccountName,
            upn: result.upn,
            mail: result.mail,
            pwd: result.generatedPassword
        };
        resultFrom = 'onboard';
        document.getElementById('res-title').textContent = "Mitarbeiter erfolgreich angelegt!";
        document.getElementById('res-sam').textContent = result.samAccountName;
        document.getElementById('res-upn').textContent = result.upn;
        document.getElementById('res-mail').textContent = result.mail || '-';
        document.getElementById('res-pwd').textContent = result.generatedPassword;
        if (result.warnings && result.warnings.length) setTimeout(() => alert("Hinweis:\n" + result.warnings.join("\n")), 300);
        openModal('result-modal');

        await refreshAllLdapData();
    } else {
        alert("Fehler beim Anlegen: " + (detailText(result.detail) || "Unbekannter Fehler"));
    }
}

// The result window serves onboarding and password reset: closing it after a password reset must not empty a
// half-filled onboarding form (code audit 2026-11b)
let resultFrom = '';
function closeResultModal() {
    closeModal('result-modal');
    if(resultFrom === 'onboard') resetOnboardingForm();
    resultFrom = '';
}

function copyToClipboard() {
    const textToCopy = `${tr('Benutzername:')} ${lastCreatedUser.sam}\nUPN: ${lastCreatedUser.upn}\n${lastCreatedUser.mail ? tr('E-Mail:') + ' ' + lastCreatedUser.mail + '\n' : ''}${tr('Passwort:')} ${lastCreatedUser.pwd}`;
    navigator.clipboard.writeText(textToCopy).then(() => {
        alert("Zugangsdaten in die Zwischenablage kopiert!");
    }).catch(err => {
        alert("Fehler beim Kopieren: " + err);
    });
}

function generatePDF() {
    const printWindow = window.open('', '_blank');
    if (!printWindow) {  // Pop-up blocker: otherwise the function aborts without a message
        alert(tr('Das Fenster zum Drucken wurde blockiert. Bitte Pop-ups für diese Seite erlauben.'));
        return;
    }
    const T = (text) => esc(tr(text));
    const htmlContent = `<!DOCTYPE html>
        <html lang="${uiLang}">
        <head>
            <meta charset="UTF-8">
            <title>${T('Zugangsdaten')} - ${esc(lastCreatedUser.sam)}</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 40px; color: #1e293b; line-height: 1.6; }
                .header { border-bottom: 2px solid #0284c7; padding-bottom: 15px; margin-bottom: 25px; display: flex; justify-content: space-between; align-items: center; }
                .header h1 { margin: 0; color: #0284c7; font-size: 22px; }
                .badge { background: #f1f5f9; padding: 6px 12px; font-size: 12px; border-radius: 6px; font-family: monospace; }
                .box { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px; margin-bottom: 25px; }
                .row { margin-bottom: 12px; display: flex; }
                .label { width: 160px; font-weight: bold; color: #475569; }
                .value { font-family: monospace; font-size: 15px; color: #0f172a; }
                .pwd { font-size: 18px; color: #b45309; font-weight: bold; background: #fef3c7; padding: 2px 6px; border-radius: 4px; }
                .footer { margin-top: 40px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 15px; }
            </style>
        </head>
        <body>
            <div class="header">
                <h1>${T('Mitarbeiter Zugangsdaten (Netzwerk / Passwort)')}</h1>
                <div class="badge">SAMONBOARDING v__APP_VERSION__</div>
            </div>
            <p>${T('Nachfolgend finden Sie Ihre Zugangsdaten für das Netzwerk und die IT-Dienste.')}</p>
            <div class="box">
                <div class="row"><div class="label">${T('Benutzername:')}</div><div class="value">${esc(lastCreatedUser.sam)}</div></div>
                <div class="row"><div class="label">${T('Benutzerprinzipal (UPN):')}</div><div class="value">${esc(lastCreatedUser.upn)}</div></div>
                <div class="row"><div class="label">${T('E-Mail-Adresse:')}</div><div class="value">${esc(lastCreatedUser.mail || '-')}</div></div>
                <div class="row"><div class="label">${T('Passwort:')}</div><div class="value pwd">${esc(lastCreatedUser.pwd)}</div></div>
            </div>
            <p><strong>${T('Wichtiger Hinweis:')}</strong> ${T('Bitte ändern Sie Ihr Passwort bei der nächsten Anmeldung an einem Unternehmenscomputer oder Dienst.')}</p>
            <div class="footer">
                ${T('Generiert am')} ${new Date().toLocaleDateString(uiLang === 'en' ? 'en-GB' : 'de-DE')} ${T('um')} ${new Date().toLocaleTimeString(uiLang === 'en' ? 'en-GB' : 'de-DE')} ${T('Uhr')} • ${T('Vertrauliche IT-Information')}
            </div>
        </body>
        </html>`;
    printWindow.document.write(htmlContent);
    printWindow.document.close();
    // Print from here: the new window inherits the page's CSP, an inline script there would be blocked
    printWindow.focus();
    printWindow.print();
}

function submitOnboarding() { submitOnboard(); }
