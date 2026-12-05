# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""UI language (German/English).

The application is written in German. For English, tr() translates texts via samonboarding/web/i18n.json:
'exact' (whole text) and 'patterns' (texts with placeholders {0}, {1} ...). A placeholder is AD data by default
and stays as it is unless it is a whole message itself; 'textSlots' lists the placeholders that receive fixed texts
of the program (labels, reasons, error messages), which are translated like any other text. The UI in the browser
uses the same file and rules. On the server, only emails are translated; the language comes from the UI via the
X-UI-Lang header.
"""

import contextvars
import json
import logging
import re

from .config import WEB_DIR

log = logging.getLogger(__name__)
_lang = contextvars.ContextVar("ui_lang", default="de")
_cache = {}


def dictionary():
    if "data" not in _cache:
        try:
            data = json.loads((WEB_DIR / "i18n.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            log.warning("i18n.json nicht lesbar (%s) - nur Deutsch", e)
            data = {}
        _cache["data"] = {
            "exact": dict(data.get("exact") or {}),
            "patterns": list(data.get("patterns") or []),
            "textSlots": dict(data.get("textSlots") or {}),
        }
    return _cache["data"]


# Longer texts are only looked up exactly: the lazy groups of the patterns backtrack polynomially (seconds for
# 10,000 characters), and no message of the program with placeholders is that long
MAX_PATTERN = 1000


def _compiled():
    if "patterns" not in _cache:
        out = []
        slots = dictionary()["textSlots"]
        for de, en in dictionary()["patterns"]:
            parts = re.split(r"\{(\d+)\}", str(de))
            src, order, lits = "^", [], []
            for i, part in enumerate(parts):
                if i % 2:
                    src += r"([\s\S]+?)"
                    order.append(int(part))
                else:
                    src += re.escape(part)
                    lits.append(part)
            text = frozenset(int(s) for s in slots.get(de, ()))
            out.append((re.compile(src + "$"), str(en), order, lits, text, len("".join(lits))))
        out.sort(key=lambda p: -p[5])
        _cache["patterns"] = out
    return _cache["patterns"]


def _may_match(lits, text):
    """Cheap check before the regular expression: the fixed parts appear in order (most patterns fail here)."""
    if len(lits) == 1:
        return text == lits[0]
    if not text.startswith(lits[0]) or not text.endswith(lits[-1]):
        return False
    pos = len(lits[0])
    for lit in lits[1:-1]:
        at = text.find(lit, pos + 1)
        if at < 0:
            return False
        pos = at + len(lit)
    return len(text) - len(lits[-1]) > pos


def _sentence(text):
    """A whole message (not a short word that could just as well be a name)."""
    return bool(re.search(r"[.!?…]$", text)) or len(text.split()) >= 4


def set_lang(value):
    return _lang.set("en" if str(value or "").lower().startswith("en") else "de")


def reset_lang(token):
    _lang.reset(token)


def current_lang():
    return _lang.get()


def _core(text, depth, data=False):
    """data=True: a value inside a sentence (placeholder, list item, part of a line) - translated only if it is a
    whole message itself, never a short exact entry such as "Neu" or "Benutzer" (an account or template name)."""
    exact = dictionary()["exact"]
    if text in exact:
        return exact[text] if not data or _sentence(text) else None
    if depth > 3:
        return None
    if len(text) <= MAX_PATTERN:
        for regex, en, order, lits, text_slots, _w in _compiled():
            if not _may_match(lits, text):
                continue
            m = regex.match(text)
            if not m:
                continue
            values = {}
            for pos, idx in enumerate(order):
                raw = m.group(pos + 1)
                t = _core(raw, depth + 1, idx not in text_slots)
                values[idx] = raw if t is None else t
            return re.sub(r"\{(\d+)\}", lambda g, values=values: values.get(int(g.group(1)), ""), en)
    return _fallback(text, depth, data)


def _fallback(text, depth, data=False):
    """Composite lines: '- item', 'A · B', 'name: message' (the left part stays if unknown). List items and the
    parts of a line inside a sentence are data."""
    inner = data or depth > 0
    if text.startswith("- "):
        rest = _core(text[2:], depth + 1, True)
        return None if rest is None else "- " + rest
    if " · " in text:
        parts = text.split(" · ")
        done = [_core(p, depth + 1, True) for p in parts]
        if any(d is not None for d in done):
            return " · ".join(p if d is None else d for p, d in zip(parts, done, strict=True))
    if ": " in text:
        left, right = text.split(": ", 1)
        r = _core(right, depth + 1, inner)
        if r is not None:
            lt = _core(left, depth + 1, inner)
            return (left if lt is None else lt) + ": " + r
    return None


def tr(text, lang=None):
    """Translates a text into English if the language is English; otherwise unchanged."""
    if (lang or _lang.get()) != "en" or text is None:
        return text
    text = str(text)
    if not re.search(r"[A-Za-zÄÖÜäöüß]", text):
        return text
    if "\n" in text:
        return "\n".join(tr(line, "en") for line in text.split("\n"))
    # leading/trailing whitespace without a regular expression (linear also for long runs of spaces)
    core = text.strip()
    if not core:
        return text
    start = text.index(core[0])
    lead, trail = text[:start], text[start + len(core) :]
    out = _core(core, 0)
    return text if out is None else lead + out + trail
